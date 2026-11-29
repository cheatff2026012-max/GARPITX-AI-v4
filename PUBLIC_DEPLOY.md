# GARPITX ANIME 4.0 — Public deployment

## Render + Docker
1. Extract the ZIP.
2. Push the contents of `GARPITX_ANIME_LOCAL/` to the root of a GitHub repository.
3. In Render, select **New → Blueprint**, connect the repository, and apply `render.yaml`.
4. Wait for deployment; test `https://YOUR-SERVICE.onrender.com/api/health`.
5. Add a custom domain in Render if you own one.

The Blueprint uses a persistent disk mounted at `/var/data`. Persistent disks require an eligible paid Render plan. Keep one instance: JSON data and in-memory sessions are not multi-instance storage.

## Security
- Render ingress terminates HTTPS; `COOKIE_SECURE=1` enables Secure cookies.
- `TRUST_PROXY=1` is intended only behind the managed ingress that supplies `X-Forwarded-For`.
- Keep provider WAF/DDoS protection enabled. In-app IP bans are application-layer abuse controls only.
- Never commit secrets to Git.

## AniList API
The backend proxies public read-only GraphQL requests to `https://graphql.anilist.co`. It applies an upstream concurrency cap, timeout, circuit breaker, ten-minute cache, and stale fallback. No API key is required for public catalogue queries.
Docs: https://docs.anilist.co/guide/graphql/

Metadata does not grant streaming rights. The app does not provide copyrighted video streams.
