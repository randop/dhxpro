```
⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
⬛⬛⬛⬛⬛⏺️⬛⏺️⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
⬛⬛⬛⬛⬛⏺️⬛⏺️⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
⬛⬛⏺️⏺️⏺️⏺️⬛⏺️⏺️⏺️⏺️⬛⏺️⬛⬛⬛⏺️⬛⏺️⏺️⏺️⏺️⬛⏺️⏺️⏺️⬛⏺️⏺️⏺️⏺️⬛⬛
⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⬛⏺️⬛⬛⏺️⬛⬛
⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⏺️⬛⬛⬛⏺️⬛⬛⬛⏺️⏺️⏺️⏺️⬛⏺️⬛⬛⬛⏺️⬛⬛⏺️⬛⬛
⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⏺️⬛⬛⬛⬛⏺️⬛⬛⬛⏺️⬛⬛⏺️⬛⬛
⬛⬛⏺️⏺️⏺️⏺️⬛⏺️⬛⬛⏺️⬛⏺️⬛⬛⬛⏺️⬛⏺️⬛⬛⬛⬛⏺️⬛⬛⬛⏺️⏺️⏺️⏺️⬛⬛
⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛⬛
```


## HTTP management API

The daemon can start a small HTTP/1.1 management API on `127.0.0.1:8080`.
Set `DHXPRO_API_TOKEN` to a secret of at least 32 bytes to enable it; requests
require `Authorization: Bearer <token>`. `DHXPRO_API_BIND` overrides the
loopback-only default. Protect non-loopback deployments with TLS and an
authenticated reverse proxy. The API delegates all reads and mutations to the existing version-1
Unix control socket; reservation and lease listings use the control client's
io_uring streaming implementation. It never opens the FeOxDB store itself.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness check |
| `GET` | `/v1/status` | Runtime and storage summary |
| `GET` | `/v1/reservations` | Reservation records |
| `POST` | `/v1/reservations` | Create `{ "mac", "subnet", "ip", "hostname?" }` |
| `PUT` | `/v1/reservations/{mac}` | Update `{ "subnet", "ip", "hostname?" }` |
| `POST` | `/v1/reservations/{mac}/enable` | Enable `{ "subnet" }` |
| `POST` | `/v1/reservations/{mac}/disable` | Disable `{ "subnet" }` |
| `DELETE` | `/v1/reservations/{mac}/{subnet}` | Remove reservation |
| `GET` | `/v1/leases` | Lease records |

Requests are limited to 64 KiB and use JSON. The API closes each HTTP
connection after one response. For example, `curl -H "Authorization: Bearer $DHXPRO_API_TOKEN" http://127.0.0.1:8080/v1/status`.
