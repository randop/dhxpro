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
loopback-only default. For non-loopback deployments, put the API behind an
authenticated TLS reverse proxy and restrict direct listener access to the
proxy (for example, with a firewall). Protect the proxy-to-listener connection
with encryption and peer authentication whenever it crosses an untrusted
network. The API delegates all reads and mutations to the existing version-1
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

Requests are limited to 64 KiB and must be received within five seconds of
acceptance. The API handles up to eight connections at a time and closes each
connection after one response or after 60 seconds. Listings return chunked
JSON arrays; discard a listing if the HTTP transfer is incomplete.

```sh
printf 'Authorization: Bearer %s\n' "$DHXPRO_API_TOKEN" |
    curl --header @- http://127.0.0.1:8080/v1/status
```
