# GARPITX ANIME 2.0 — Security & DDoS Notes

## Kontrol aplikasi
- Password scrypt dengan salt unik.
- Session cookie HttpOnly, SameSite=Strict; opsi remember-me memakai token acak 384-bit, hash SHA-256 disimpan server-side, cookie HttpOnly, expiry 30 hari, rotasi token saat pemulihan sesi.
- Login rate limit berdasarkan IP + email.
- Per-IP token bucket untuk web/API. Setelah 3 pelanggaran rate-limit dalam 2 menit, IP diblokir 30 menit dan dicatat ke log server.
- Batas koneksi, request aktif, ukuran payload, header/request/keep-alive timeout.
- Origin check untuk mutasi API dan security headers.
- Ban otomatis dicatat ke `data/security.log`; contoh Fail2ban tersedia di `deploy/` untuk ban firewall OS pada Linux.
- Ban map dan rate-limit maps dibatasi ukurannya untuk mengurangi memory exhaustion.

## Batasan ban otomatis
Ban berjalan di memori proses Node: restart akan menghapus ban, dan multi-worker tidak berbagi daftar blokir. IP address bisa berubah/dibagi (CGNAT), sehingga threshold dibuat berbasis pelanggaran rate limit, bukan memblokir hanya karena satu lonjakan. Jangan memakai mekanisme ini sebagai satu-satunya pertahanan. Untuk penegakan di edge, gunakan WAF/CDN/firewall dengan rule/rate limit yang sesuai.

## Deployment publik
1. Node bind ke `127.0.0.1:3000`.
2. Nginx expose HTTPS 443 dan redirect HTTP 80 ke HTTPS.
3. CDN/WAF/DDoS protection di depan Nginx; aktifkan managed WAF, bot protection, dan rate limit pada `/api/auth/*` serta `/api/*`.
4. Firewall origin hanya izinkan IP CDN/proxy dan akses administrasi yang diperlukan.
5. `TRUST_PROXY=1` hanya jika Nginx/proxy tepercaya menimpa `X-Forwarded-For`; jangan percaya header forwarding dari klien langsung.
6. Untuk trafik publik, gunakan database dan session store persisten/terpusat, backup, monitoring, serta alert CPU/RAM/bandwidth/5xx.

## Ingat saya
Token remember-me berlaku hingga 30 hari dan disimpan sebagai hash pada file database. Logout membatalkan token yang tersimpan pada akun. Jangan gunakan di perangkat bersama. Penghapusan cookie atau penggantian browser mengharuskan login ulang.

**Tidak ada jaminan kebal 100% DDoS.** Proteksi volumetrik harus dilakukan di jaringan/CDN/provider sebelum trafik mencapai server aplikasi.
