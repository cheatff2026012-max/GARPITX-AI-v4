#!/usr/bin/env node
"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const scrypt = promisify(crypto.scrypt);

const HOST = process.env.HOST || "0.0.0.0";
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, "public");
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const APP_VERSION = "4.0.0";
const SESSION_TTL = 8 * 60 * 60 * 1000;
const ANILIST_ENDPOINT = "https://graphql.anilist.co";
const animeCache = new Map();
const ANIME_CACHE_MS = 10 * 60 * 1000;
const ANIME_STALE_MS = 6 * 60 * 60 * 1000;
const MAX_UPSTREAM_CONCURRENCY = 4;
let upstreamActive = 0, upstreamFailures = 0, upstreamOpenUntil = 0;
const REMEMBER_TTL = 30 * 24 * 60 * 60 * 1000;
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1";
const secureCookie = COOKIE_SECURE ? "; Secure" : "";
const AUTO_BAN_MS = Math.max(60_000, Number(process.env.AUTO_BAN_MINUTES || 30) * 60 * 1000);
const MAX_BODY = 256 * 1024;
const MAX_ACTIVE = Number(process.env.MAX_ACTIVE || 180);
const TRUST_PROXY = process.env.TRUST_PROXY === "1"; // enable only behind a proxy that overwrites forwarding headers
const IP_LIMITS = { windowMs: 60_000, burst: 150, refillPerSecond: 2.5 };
const API_LIMITS = { windowMs: 60_000, burst: 70, refillPerSecond: 1.15 };
const buckets = new Map();
const blockedIPs = new Map();
let activeRequests = 0;
const sessions = new Map();
const attempts = new Map();
const abuseStrikes = new Map();

fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: {} }, null, 2));

function readDB() {
  try {
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    if (!db.users || typeof db.users !== "object") db.users = {};
    return db;
  } catch {
    return { users: {} };
  }
}
let db = readDB();
let writeQueue = Promise.resolve();
function persist() {
  writeQueue = writeQueue.then(async () => {
    const tmp = DB_FILE + ".tmp";
    await fs.promises.writeFile(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
    await fs.promises.rename(tmp, DB_FILE);
  });
  return writeQueue;
}
const json = (res, status, payload, headers={}) => {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "SAMEORIGIN",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    ...headers
  });
  res.end(JSON.stringify(payload));
};
function cookieMap(req) {
  return Object.fromEntries((req.headers.cookie || "").split(";").map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf("="); return [v.slice(0,i), decodeURIComponent(v.slice(i+1))];
  }));
}
function sessionFor(req) {
  const token = cookieMap(req).garpitx_session;
  if (!token) return null;
  const key = crypto.createHash("sha256").update(token).digest("hex");
  const session = sessions.get(key);
  if (!session || session.expires < Date.now()) { sessions.delete(key); return null; }
  session.expires = Date.now() + SESSION_TTL;
  return { key, ...session };
}
function setSession(res, user, remember=false) {
  const token = crypto.randomBytes(32).toString("base64url");
  const key = crypto.createHash("sha256").update(token).digest("hex");
  sessions.set(key, { email: user.email, expires: Date.now() + SESSION_TTL });
  const cookies = [`garpitx_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL/1000}${secureCookie}`];
  if (remember) {
    const persistent = crypto.randomBytes(48).toString("base64url");
    user.rememberTokenHash = crypto.createHash("sha256").update(persistent).digest("hex");
    user.rememberExpires = Date.now() + REMEMBER_TTL;
    cookies.push(`garpitx_remember=${encodeURIComponent(persistent)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${REMEMBER_TTL/1000}${secureCookie}`);
  } else {
    delete user.rememberTokenHash;
    delete user.rememberExpires;
    cookies.push(`garpitx_remember=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie}`);
  }
  res.setHeader("Set-Cookie", cookies);
}
function restoreRemembered(req, res) {
  const token = cookieMap(req).garpitx_remember;
  if (!token) return null;
  const hash = crypto.createHash("sha256").update(token).digest("hex");
  const user = Object.values(db.users).find(u => u.rememberTokenHash && u.rememberExpires > Date.now() && u.rememberTokenHash === hash);
  if (!user) return null;
  // Rotate the persistent credential on use to limit replay value.
  setSession(res, user, true);
  persist().catch(err => console.error("[GARPITX] remember persist:", err));
  return user;
}
function clearSession(res, sess, user) {
  if (sess) sessions.delete(sess.key);
  if (user) { delete user.rememberTokenHash; delete user.rememberExpires; persist().catch(err => console.error("[GARPITX] logout persist:", err)); }
  res.setHeader("Set-Cookie", [
    `garpitx_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie}`,
    `garpitx_remember=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie}`
  ]);
}
async function body(req, limit=MAX_BODY) {
  const chunks = []; let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error("Data terlalu besar."), { status: 413 });
    chunks.push(chunk);
  }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); }
  catch { throw Object.assign(new Error("Format JSON tidak valid."), { status: 400 }); }
}
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // same-origin clients may omit Origin
  try {
    const u = new URL(origin);
    return u.host === req.headers.host && (u.protocol === "http:" || u.protocol === "https:");
  } catch { return false; }
}
function rateKey(req, email) { return `${clientIP(req)}:${String(email||"").toLowerCase()}`; }
function checkRate(req, email) {
  const key = rateKey(req, email), now = Date.now(), old = attempts.get(key) || [];
  const recent = old.filter(t => now - t < 15*60*1000);
  if (recent.length >= 5) return false;
  recent.push(now); attempts.set(key, recent); return true;
}
function clientIP(req) {
  if (TRUST_PROXY) {
    const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    const net = require("node:net");
    if (forwarded && net.isIP(forwarded)) return forwarded;
  }
  return req.socket.remoteAddress || "unknown";
}
function consumeBucket(map, key, config) {
  const now = Date.now();
  const item = map.get(key) || { tokens: config.burst, updated: now };
  item.tokens = Math.min(config.burst, item.tokens + ((now - item.updated) / 1000) * config.refillPerSecond);
  item.updated = now;
  if (item.tokens < 1) { map.set(key, item); return false; }
  item.tokens -= 1; map.set(key, item); return true;
}
function enforceTraffic(req, res) {
  const ip = clientIP(req), now = Date.now();
  const blockedUntil = blockedIPs.get(ip) || 0;
  if (blockedUntil > now) {
    res.setHeader("Retry-After", String(Math.ceil((blockedUntil-now)/1000)));
    json(res, 403, { error: "IP sementara diblokir karena pola traffic mencurigakan." });
    return false;
  }
  if (blockedUntil) blockedIPs.delete(ip);
  const api = req.url.startsWith("/api/");
  const config = api ? API_LIMITS : IP_LIMITS;
  if (!consumeBucket(buckets, `${ip}:${api ? "api" : "web"}`, config)) {
    // Escalate repeated over-limit activity to a short temporary block.
    const strikeKey = `${ip}:strikes`;
    const strikes = (abuseStrikes.get(strikeKey) || []).filter(t => now-t < 2*60*1000);
    strikes.push(now); abuseStrikes.set(strikeKey, strikes);
    if (strikes.length >= 3) {
      blockedIPs.set(ip, now + AUTO_BAN_MS);
      const banLine = `${new Date(now).toISOString()} GARPITX_SECURITY_BAN ip=${ip} duration=${AUTO_BAN_MS/1000}s reason=rate_limit_violations\n`;
      console.warn(`[SECURITY] temporary IP ban ${ip} for ${AUTO_BAN_MS/60000}m after ${strikes.length} rate-limit violations`);
      fs.appendFile(path.join(DATA_DIR, "security.log"), banLine, { mode: 0o600 }, err => { if (err) console.error("[SECURITY] log write failed:", err.message); });
      res.setHeader("Retry-After", String(AUTO_BAN_MS/1000));
      json(res, 403, { error: "IP diblokir sementara karena terdeteksi mengirim traffic berlebihan." });
      return false;
    }
    res.setHeader("Retry-After", "60");
    json(res, 429, { error: "Batas permintaan tercapai. Tunggu sebelum mencoba lagi." });
    return false;
  }
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [k,v] of buckets) if (now-v.updated > 10*60*1000) buckets.delete(k);
  for (const [k,v] of blockedIPs) if (v <= now) blockedIPs.delete(k);
  for (const [k,v] of attempts) if (Array.isArray(v) && v.every(t => now-t > 20*60*1000)) attempts.delete(k);
  for (const [k,v] of abuseStrikes) if (v.every(t => now-t > 10*60*1000)) abuseStrikes.delete(k);
  // Bound in-memory maps against unbounded key churn from spoofed/source IPs.
  for (const map of [buckets, attempts, abuseStrikes]) if (map.size > 12000) {
    const entries = [...map.entries()].slice(0, Math.ceil(map.size - 10000));
    for (const [key] of entries) map.delete(key);
  }
  if (blockedIPs.size > 5000) for (const [key] of [...blockedIPs.entries()].slice(0, blockedIPs.size - 4000)) blockedIPs.delete(key);
}, 60_000).unref();

function publicUser(user) { return { email: user.email, name: user.name, createdAt: user.createdAt }; }
function validEmail(v) { return typeof v === "string" && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }
function cleanList(v, max=80) {
  if (!Array.isArray(v)) return [];
  return [...new Set(v.filter(x => typeof x === "string" && x.length <= 120))].slice(0,max);
}
function cleanProgress(v={}) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return {};
  const out = {};
  for (const [key,value] of Object.entries(v).slice(0,80)) {
    if (typeof key === "string" && key.length <= 120 && Number.isInteger(value) && value >= 0 && value <= 500) out[key] = value;
  }
  return out;
}
function cleanPreferences(v={}) {
  const themes = ["midnight","sakura","ocean","emerald","sunset","light"];
  const colors = /^#[0-9a-fA-F]{6}$/;
  const avatar = typeof v.avatar === "string" && (v.avatar.startsWith("data:image/jpeg;base64,") || v.avatar.startsWith("data:image/png;base64,") || v.avatar.startsWith("data:image/webp;base64,")) && /^[A-Za-z0-9+/=]+$/.test(v.avatar.split(",")[1] || "") && v.avatar.length <= 220000 ? v.avatar : "";
  return {
    theme: themes.includes(v.theme) ? v.theme : "midnight",
    accent: typeof v.accent === "string" && colors.test(v.accent) ? v.accent : "#9875ff",
    density: v.density === "compact" ? "compact" : "comfortable",
    motion: v.motion !== false,
    displayName: typeof v.displayName === "string" ? v.displayName.trim().slice(0,30) : "",
    bio: typeof v.bio === "string" ? v.bio.trim().slice(0,120) : "",
    avatar
  };
}
function sendStatic(req, res) {
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, `http://${req.headers.host}`).pathname); }
  catch { return json(res,400,{error:"URL tidak valid."}); }
  if (pathname === "/") pathname = "/index.html";
  const full = path.resolve(PUBLIC, "." + pathname);
  if (!full.startsWith(PUBLIC + path.sep) && full !== path.join(PUBLIC,"index.html")) return json(res,403,{error:"Akses ditolak."});
  fs.stat(full,(err,stat)=>{
    if (err || !stat.isFile()) return json(res,404,{error:"Halaman tidak ditemukan."});
    const ext = path.extname(full).toLowerCase();
    const types = {".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"text/javascript; charset=utf-8",".json":"application/json; charset=utf-8",".svg":"image/svg+xml",".png":"image/png",".jpg":"image/jpeg",".ico":"image/x-icon"};
    res.writeHead(200,{
      "Content-Type":types[ext]||"application/octet-stream",
      "X-Content-Type-Options":"nosniff",
      "Referrer-Policy":"strict-origin-when-cross-origin",
      "X-Frame-Options":"SAMEORIGIN",
      "Permissions-Policy":"camera=(), microphone=(), geolocation=()",
      "Cross-Origin-Resource-Policy":"same-origin",
      "Content-Security-Policy":"default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://s4.anilist.co https://s1.anilist.co; media-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=3600"
    });
    fs.createReadStream(full).pipe(res);
  });
}
async function anilistRequest(query, variables={}) {
  if (upstreamOpenUntil > Date.now()) throw new Error("AniList sementara dalam mode pemulihan.");
  if (upstreamActive >= MAX_UPSTREAM_CONCURRENCY) throw new Error("Antrean katalog sedang penuh.");
  upstreamActive++;
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 9000);
  try {
    const r = await fetch(ANILIST_ENDPOINT, {
      method: "POST", signal: controller.signal,
      headers: { "Content-Type": "application/json", "Accept": "application/json", "User-Agent": "GARPITX-ANIME/4.0" },
      body: JSON.stringify({ query, variables })
    });
    if (!r.ok) throw new Error(`AniList API merespons ${r.status}`);
    const payload = await r.json();
    if (payload.errors?.length) throw new Error("AniList API mengembalikan error.");
    upstreamFailures = 0; upstreamOpenUntil = 0;
    return payload.data;
  } catch (err) {
    upstreamFailures++;
    if (upstreamFailures >= 5) upstreamOpenUntil = Date.now() + 30_000;
    throw err;
  } finally {
    clearTimeout(timer); upstreamActive = Math.max(0, upstreamActive - 1);
  }
}
function normalizeAniList(m) {
  const title = m.title?.english || m.title?.romaji || m.title?.native || "Untitled";
  return {
    id: m.id, title, genre: Array.isArray(m.genres) ? m.genres.slice(0,8) : [],
    year: m.seasonYear || m.startDate?.year || "—", status: String(m.status || "UNKNOWN").replaceAll("_"," "),
    rating: m.averageScore ? (m.averageScore/10).toFixed(1) : "—", episodes: m.episodes ? `${m.episodes} episode` : "Jumlah episode belum tersedia",
    desc: String(m.description || "Sinopsis belum tersedia.").replace(/<[^>]*>/g," ").replace(/\s+/g," ").trim().slice(0,1200),
    cover: m.coverImage?.extraLarge || m.coverImage?.large || "", banner: m.bannerImage || "",
    siteUrl: m.siteUrl || "https://anilist.co", colors: "linear-gradient(145deg,#17142b,#44336e 55%,#15111f)", mark: "✦"
  };
}
async function route(req,res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const p = url.pathname;
  if (req.method === "GET" && p === "/api/anime") {
    const search = (url.searchParams.get("search") || "").trim().slice(0,80);
    const page = Math.max(1, Math.min(20, Number(url.searchParams.get("page") || 1)));
    const allowedSorts = new Set(["POPULARITY_DESC","TRENDING_DESC","SCORE_DESC","START_DATE_DESC"]);
    const requestedSort = String(url.searchParams.get("sort") || "POPULARITY_DESC").toUpperCase();
    const sort = allowedSorts.has(requestedSort) ? requestedSort : "POPULARITY_DESC";
    const key = `${search.toLowerCase()}:${page}:${sort}`, cached = animeCache.get(key);
    if (cached && cached.expires > Date.now()) return json(res,200,{source:"AniList",cached:true,stale:false,...cached.data},{"Cache-Control":"public, max-age=60"});
    const query = `query ($page:Int,$perPage:Int,$search:String,$sort:[MediaSort]) { Page(page:$page,perPage:$perPage) { media(type:ANIME,sort:$sort,search:$search,isAdult:false) { id title { romaji english native } description(asHtml:false) episodes status averageScore seasonYear startDate { year } genres coverImage { large extraLarge } bannerImage siteUrl } } }`;
    try {
      const data = await anilistRequest(query,{page,perPage:30,search:search || null,sort:[sort]});
      const result = {items:(data.Page.media || []).map(normalizeAniList)};
      animeCache.set(key,{expires:Date.now()+ANIME_CACHE_MS,staleUntil:Date.now()+ANIME_STALE_MS,data:result});
      return json(res,200,{source:"AniList",cached:false,stale:false,...result},{"Cache-Control":"public, max-age=60"});
    } catch (err) {
      console.error("[AniList]",err.message);
      if (cached && cached.staleUntil > Date.now()) return json(res,200,{source:"AniList",cached:true,stale:true,...cached.data},{"Cache-Control":"public, max-age=30"});
      return json(res,502,{error:"Katalog AniList sedang tidak dapat dijangkau. Coba beberapa saat lagi."});
    }
  }
  if (req.method === "GET" && /^\/api\/anime\/\d+$/.test(p)) {
    const id = Number(p.split("/").pop());
    const key = `id:${id}`, cached = animeCache.get(key);
    if (cached && cached.expires > Date.now()) return json(res,200,{source:"AniList",cached:true,...cached.data});
    const query = `query ($id:Int) { Media(id:$id,type:ANIME) { id title { romaji english native } description(asHtml:false) episodes status averageScore seasonYear startDate { year } genres coverImage { large extraLarge } bannerImage siteUrl } }`;
    try {
      const data = await anilistRequest(query,{id});
      if (!data.Media) return json(res,404,{error:"Anime tidak ditemukan."});
      const result = {item:normalizeAniList(data.Media)};
      animeCache.set(key,{expires:Date.now()+ANIME_CACHE_MS,staleUntil:Date.now()+ANIME_STALE_MS,data:result});
      return json(res,200,{source:"AniList",...result});
    } catch (err) { console.error("[AniList]",err.message); if (cached && cached.staleUntil > Date.now()) return json(res,200,{source:"AniList",cached:true,stale:true,...cached.data}); return json(res,502,{error:"Detail anime sedang tidak tersedia."}); }
  }

  if (req.method === "GET" && p === "/api/health") return json(res,200,{ok:true,app:"GARPITX ANIME",version:APP_VERSION,catalogSource:"AniList GraphQL API",uptime:Math.floor(process.uptime()),activeRequests,blockedIPCount:blockedIPs.size,apiStatus:upstreamOpenUntil>Date.now()?"recovering":upstreamActive>=MAX_UPSTREAM_CONCURRENCY?"busy":"available",time:new Date().toISOString()});
  if (p.startsWith("/api/") && req.method !== "GET" && !sameOrigin(req)) return json(res,403,{error:"Origin tidak diizinkan."});
  if (req.method === "GET" && p === "/api/auth/me") {
    let sess=sessionFor(req), user=sess && db.users[sess.email];
    if (!user) user = restoreRemembered(req, res);
    return json(res,200,{user:user?publicUser(user):null});
  }
  if (req.method === "POST" && p === "/api/auth/register") {
    const b=await body(req,8192), email=String(b.email||"").trim().toLowerCase(), name=String(b.name||"").trim(), password=String(b.password||"");
    if (!validEmail(email)) return json(res,400,{error:"Masukkan alamat email yang valid."});
    if (name.length<2 || name.length>30) return json(res,400,{error:"Nama pengguna harus 2–30 karakter."});
    if (password.length<8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) return json(res,400,{error:"Kata sandi minimal 8 karakter dan memuat huruf serta angka."});
    if (!checkRate(req,email)) return json(res,429,{error:"Terlalu banyak percobaan. Coba lagi 15 menit."});
    if (db.users[email]) return json(res,409,{error:"Email sudah terdaftar."});
    const salt=crypto.randomBytes(16).toString("hex");
    const hash=await scrypt(password,salt,64);
    db.users[email]={email,name,salt,hash:hash.toString("hex"),createdAt:new Date().toISOString(),state:{favorites:[],watchlist:[],history:[],lastWatched:null,preferences:cleanPreferences(),progress:{}}};
    await persist(); setSession(res,db.users[email], false);
    return json(res,201,{user:publicUser(db.users[email])});
  }
  if (req.method === "POST" && p === "/api/auth/login") {
    const b=await body(req,8192),email=String(b.email||"").trim().toLowerCase(),password=String(b.password||"");
    if (!validEmail(email) || !checkRate(req,email)) return json(res,429,{error:"Email/kata sandi salah atau terlalu banyak percobaan."});
    const user=db.users[email];
    let valid=false;
    if (user && user.salt && user.hash) {
      const candidate=await scrypt(password,user.salt,64);
      const expected=Buffer.from(user.hash,"hex");
      valid=expected.length===candidate.length && crypto.timingSafeEqual(expected,candidate);
    }
    if (!valid) return json(res,401,{error:"Email atau kata sandi tidak cocok."});
    attempts.delete(rateKey(req,email)); setSession(res,user, b.remember === true); await persist();
    return json(res,200,{user:publicUser(user)});
  }
  if (req.method === "POST" && p === "/api/auth/logout") {
    const sess=sessionFor(req), user=sess && db.users[sess.email];
    clearSession(res,sess,user); return json(res,200,{ok:true});
  }
  const sess=sessionFor(req), user=sess && db.users[sess.email];
  if (req.method === "GET" && p === "/api/state") {
    if (!user) return json(res,401,{error:"Silakan login kembali."});
    const st=user.state||{};
    return json(res,200,{favorites:cleanList(st.favorites),watchlist:cleanList(st.watchlist),history:cleanList(st.history,30),lastWatched:typeof st.lastWatched==="string"?st.lastWatched:null,preferences:cleanPreferences(st.preferences),progress:cleanProgress(st.progress)});
  }
  if (req.method === "PUT" && p === "/api/state") {
    if (!user) return json(res,401,{error:"Silakan login kembali."});
    const b=await body(req);
    user.state={
      favorites:cleanList(b.favorites),
      watchlist:cleanList(b.watchlist),
      history:cleanList(b.history,30),
      lastWatched:typeof b.lastWatched==="string"&&b.lastWatched.length<=120?b.lastWatched:null,
      preferences:cleanPreferences(b.preferences),
      progress:cleanProgress(b.progress)
    };
    await persist(); return json(res,200,{ok:true});
  }
  if (p.startsWith("/api/")) return json(res,404,{error:"API tidak ditemukan."});
  if (req.method !== "GET" && req.method !== "HEAD") return json(res,405,{error:"Metode tidak didukung."});
  return sendStatic(req,res);
}
const server=http.createServer((req,res)=>{
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (activeRequests >= MAX_ACTIVE) {
    res.setHeader("Connection", "close");
    return json(res, 503, { error: "Server sedang sibuk. Coba kembali sebentar lagi." });
  }
  activeRequests++;
  let released = false;
  const release = () => { if (!released) { released = true; activeRequests = Math.max(0, activeRequests-1); } };
  res.on("finish", release); res.on("close", release);
  res.setHeader("X-Request-Id", crypto.randomBytes(8).toString("hex"));
  if (!enforceTraffic(req,res)) { release(); return; }
  route(req,res).catch(err=>{
    console.error("[GARPITX]",err);
    if (!res.headersSent) json(res,err.status||500,{error:err.status?err.message:"Terjadi kesalahan server."});
    else res.destroy();
  });
});
server.maxConnections = Number(process.env.MAX_CONNECTIONS || 220);
server.maxRequestsPerSocket = 100;
server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;
server.timeout = 20_000;
server.listen(PORT,HOST,()=>console.log(`\nGARPITX ANIME v${APP_VERSION} berjalan: http://${HOST}:${PORT}\nTekan Ctrl+C untuk menghentikan server.\n`));
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[GARPITX] ${signal}: graceful shutdown dimulai`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGINT",()=>shutdown("SIGINT"));
process.on("SIGTERM",()=>shutdown("SIGTERM"));
