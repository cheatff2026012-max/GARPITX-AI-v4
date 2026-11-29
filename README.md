# GARPITX ANIME 4.0 — CINEMATIC EDITION

Anime discovery platform with account profiles, favorites, watchlist, history, episode progress, and live catalogue metadata from AniList's official GraphQL API.

## New in 4.0
- Cinematic dark interface with neon-violet/cyan accents and responsive catalogue cards.
- Server hardening: byte-based JSON limits, security headers, IP validation for trusted proxy forwarding, graceful shutdown.
- AniList upstream concurrency cap, timeout, circuit breaker, 10-minute cache, and stale-if-error fallback up to six hours.
- Catalogue sorting support: popularity, trending, score, and start date.
- Existing authentication, remember-me, profile, favorites, watchlist, history, progress, and anti-abuse controls retained.
- Docker and Render deployment files retained.

## Run locally
Node.js 18+. Windows: run `start.bat`, then open `http://127.0.0.1:3000`. macOS/Linux: `chmod +x start.sh && ./start.sh`.

## Public deployment
Follow [PUBLIC_DEPLOY.md](PUBLIC_DEPLOY.md). Push this folder's contents to a Git repository and connect it to Render. This package does not publish a live URL by itself.

## API endpoints
- `GET /api/health`
- `GET /api/anime?search=...&sort=POPULARITY_DESC`
- `GET /api/anime/:id`
- `POST /api/auth/register`
- `POST /api/auth/login` (`remember: true|false`)
- `GET /api/auth/me`
- `POST /api/auth/logout`
- `GET /api/state`
- `PUT /api/state`

Supported sort values: `POPULARITY_DESC`, `TRENDING_DESC`, `SCORE_DESC`, `START_DATE_DESC`.

## Production notes
JSON database and in-memory sessions are single-instance only. Do not horizontally scale this version; migrate to PostgreSQL and Redis first. Use the included Render persistent disk. Application IP bans are not network-layer DDoS protection. AniList is independent; GARPITX ANIME is not affiliated with or endorsed by AniList. The app does not host copyrighted episode streams.
