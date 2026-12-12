# Changelog

## 0.1.0

- Allowlistowane widoki `lockerless` (ops, secrets, audit, stale, grants, tokens, ssh, hw-*).
- Strona + JSON API (`/api/commands`, `/api/run/<name>`), cache 20 s.
- Bez shella: stałe argv, limity czasu i rozmiaru, błędy jako kody (`CONTENT-*`).
- Domyślnie tylko loopback; `CONTENT_ALLOW_LAN=1` otwiera sieć lokalną.
