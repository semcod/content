# Content — skarbiec lockerless jako treść

Osobna usługa (nie część Portal Hub): uruchamia **allowlistowane** polecenia
`lockerless` i publikuje ich wynik pod własnym adresem — jako stronę i jako JSON.

```
GET /                 strona z listą widoków i treścią wybranego
GET /api/commands     katalog widoków (nazwa, argv, typ) + stan CLI
GET /api/run/<name>   wynik jednego widoku (JSON, cache 20 s)
GET /healthz          liveness
```

## Widoki

| Widok | Polecenie | Typ |
| --- | --- | --- |
| `ops` | `lockerless ops` | json |
| `secrets` | `lockerless list` | json |
| `audit` | `lockerless audit` | json |
| `stale` | `lockerless stale` | json |
| `grants` | `lockerless grants` | json |
| `tokens` | `lockerless tokens` | json |
| `ssh` | `lockerless ssh ls` | json |
| `ssh-table` | `lockerless ssh ls --table` | text |
| `hw-info` | `lockerless hw info` | json |
| `hw-mode` | `lockerless hw mode` | json |
| `hw-list` | `lockerless hw list` | text |

Każdy widok to **stała lista argumentów** w kodzie. Nie ma parametru, który
wstawiłby cokolwiek do shella — dodanie widoku to zmiana kodu i test.

## Uruchomienie

```bash
cd /home/tom/github/semcod/content
uv pip install -e .          # albo PYTHONPATH=src
content list                 # co jest publikowane
content run secrets          # jeden widok w terminalu
content serve                # strona + API na http://127.0.0.1:18882/
```

| Zmienna | Domyślnie | Znaczenie |
| --- | --- | --- |
| `CONTENT_LOCKERLESS` | `lockerless` | ścieżka do CLI (domyślnie z `PATH`) |
| `CONTENT_PORT` / `CONTENT_BIND` | `18882` / `127.0.0.1` | adres usługi |
| `CONTENT_TIMEOUT` | `25` | limit czasu jednego polecenia |
| `CONTENT_MAX_BYTES` | `262144` | limit wyjścia (potem „… obcięte”) |
| `CONTENT_CACHE_SECONDS` | `20` | cache widoków (strona odświeża co 30 s) |
| `CONTENT_ALLOW_LAN` | `0` | `1` = widoki także z sieci lokalnej |

## Bezpieczeństwo

- **Allowlista** — nieznana nazwa kończy się `CONTENT-UNKNOWN-001`, nic nie jest uruchamiane.
- **Bez shella** — `subprocess.run([bin, *argv])`, żadnego `shell=True`.
- **Domyślnie tylko loopback** — nazwy wpisów w skarbcu są danymi wrażliwymi;
  dostęp z LAN wymaga świadomego `CONTENT_ALLOW_LAN=1`.
- **Limity** — czas (`CONTENT_TIMEOUT`) i rozmiar (`CONTENT_MAX_BYTES`), błędy
  wracają jako `ok:false` z kodem, nigdy jako wyjątek.
- Zablokowany klucz sprzętowy (`ESP32KEY-LOCKED`) jest pokazywany jako treść
  odpowiedzi, nie jako awaria usługi.

## Testy

```bash
python3 -m pytest      # allowlista, brak CLI, timeout, parsowanie JSON, limit wyjścia
```
