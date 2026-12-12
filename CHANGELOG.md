# Changelog

## 0.2.0

- Token dostępu dla LAN: `CONTENT_TOKEN` + nagłówek `X-Content-Token`. Sam
  `CONTENT_ALLOW_LAN=1` już nie wystarcza — bez tokenu żądanie z sieci lokalnej
  jest odrzucane (`CONTENT-ACCESS-002`), a zły nagłówek daje `CONTENT-ACCESS-003`.
- Audyt odczytów: każdy `GET /api/run/<name>` dopisuje wpis do
  `~/.local/state/content/audit.jsonl` (kto, który widok, dostęp, status, czy to
  widok wrażliwy), a odrzucone żądania są zapisywane jako `denied`.
- Nowy endpoint `GET /api/audit?limit=N` (loopback lub z tokenem) zwraca ostatnie
  wpisy; log rotuje się do `audit.jsonl.1` po przekroczeniu `CONTENT_AUDIT_MAX_BYTES`.
- `GET /api/commands` publikuje politykę dostępu (`access`) i oznacza widoki
  wrażliwe (`sensitive`: `secrets`, `tokens`, `grants`, `ssh*`, `audit`).

## 0.1.0

- Allowlistowane widoki `lockerless` (ops, secrets, audit, stale, grants, tokens, ssh, hw-*).
- Strona + JSON API (`/api/commands`, `/api/run/<name>`), cache 20 s.
- Bez shella: stałe argv, limity czasu i rozmiaru, błędy jako kody (`CONTENT-*`).
- Domyślnie tylko loopback; `CONTENT_ALLOW_LAN=1` otwiera sieć lokalną.
