# API Contracts — Control Plane `/api/v1`

Base URL: `https://api.example.com/api/v1` (TLS required).
Content type: `application/json` for request and response. Max body 64 KB.
Auth: `Authorization: Bearer <access JWT>` unless stated. Access tokens live 15 minutes. Refresh tokens live 30 days and rotate on every use.

## Error envelope

```json
{ "error": { "code": "validation_error", "message": "device name is required", "field": "name", "request_id": "c0ffee" } }
```

| HTTP | code | when |
|---|---|---|
| 400 | `invalid_json` / `validation_error` | malformed or invalid body |
| 401 | `unauthorized` / `token_expired` / `device_revoked` | missing or invalid credentials |
| 403 | `forbidden` | resource belongs to another user |
| 404 | `not_found` | unknown resource, also used to hide other users' IDs |
| 409 | `conflict` | duplicate email or device key already registered |
| 429 | `rate_limited` | `Retry-After` header set |
| 503 | `gateway_unavailable` / `gateway_error` | a gateway agent cannot apply the peer change |

Rate limits per IP and per user: `register` 5 per 15 min; `login` 10 per 15 min plus per-account lockout after 5 failures; `refresh` 30 per min; `devices` 30 per min; `vpn/*` 20 per min; `servers` 120 per min.

---

## Auth

### POST /auth/register
Request: `{ "email": "a@b.com", "password": "at least 12 characters", "display_name": "Ana" }`
201: `{ "user": {"id","email","display_name","role"}, "access_token": "...", "refresh_token": "...", "expires_in": 900 }`

### POST /auth/login
Request: `{ "email", "password", "device": { "name": "Ana laptop", "platform": "windows", "public_key": "<base64 32 bytes>" } }`
`device` is optional. When present the server creates or updates that device and returns `device_id` plus `device_token`, an opaque credential bound to that device and stored hashed in `devices.device_token_hash`.
200: `{ "user": {...}, "access_token", "refresh_token", "expires_in": 900, "device_id": "...", "device_token": "..." }`
401 `invalid_credentials` on bad email or password, same shape for unknown email.
423 `account_locked` after 5 failed attempts for 15 minutes.

### POST /auth/refresh
Request: `{ "refresh_token": "..." }`
200: `{ "access_token", "refresh_token", "expires_in": 900 }`
Rotating: the old refresh token is marked `replaced_by`. Reuse of an already rotated token revokes the whole session family and returns `401 token_reused`.

### Device authentication
Protected endpoints accept the user access token. VPN and config endpoints additionally require `X-Device-Token: <token>` matching the addressed device. The device token must belong to the same user as the access token and to a non-revoked device, otherwise `401 device_revoked` or `403 forbidden`.

---

## Servers

### GET /servers
200:
```json
{ "servers": [ {
  "id": "…", "slug": "sg-01", "name": "Singapore", "country_code": "SG", "city": "Singapore",
  "endpoint": "203.0.113.10", "port": 51820, "status": "online",
  "load_percent": 24, "latency_ms": 38, "capacity": {"max_peers": 250, "active_peers": 61},
  "last_health_at": "2026-02-01T10:00:00Z"
} ] }
```
Only `status_field = 'active'` servers are returned to regular users. Public keys, subnets and agent URLs are not included here.

### GET /servers/{id}/health
200: `{ "id", "status": "online|degraded|offline|maintenance", "load_percent", "latency_ms", "active_peers", "max_peers", "last_health_at" }`
404 if unknown. Degraded means the gateway agent answered but one of its checks failed: wireguard interface, nftables table, DNS or forwarding.

---

## Devices

### POST /devices
Request: `{ "name": "Ana laptop", "platform": "windows", "public_key": "<base64 X25519 pubkey>" }`
201: `{ "device": { "id","name","platform","public_key","created_at","last_seen_at" }, "device_token": "..." }`
- `public_key` must decode to exactly 32 bytes.
- A request body that contains a `private_key` field is rejected with 400 `validation_error` and recorded in the audit log. The backend never accepts or stores client private keys.
- Re-registering an existing `(user, public_key)` returns 200 with the existing device and a new device token.

### GET /devices
200: `{ "devices": [ { id, name, platform, public_key, peers: [ { server_id, server_name, assigned_ip, state } ], last_seen_at, created_at } ] }`
Only the caller's devices.

### DELETE /devices/{id}
Revokes the device and removes its peers from every gateway, then marks rows revoked and returns 204.
403 if the device belongs to another user, 404 if unknown.

---

## VPN

### POST /vpn/connect
Request: `{ "device_id": "…", "server_id": "…" }`
Unknown fields are rejected, so the client keeps its retry state locally.

Server flow:
1. Load device, which must belong to the caller and not be revoked, and server, which must be active and online.
2. Suspend the device's peer on any other server by removing it from that gateway.
3. Allocate or reuse the `server_peers` row, allocating an IP inside the server subnet when new.
4. Call the gateway agent `PUT /v1/peers/{public_key}` with allowed IP and preshared key.
5. Mark peer active, store `session_id`, and return the config envelope.

200:
```json
{
  "session_id": "…",
  "server": { "id", "name", "country_code", "city", "endpoint", "port" },
  "config": {
    "address": "10.80.0.5/32",
    "dns": ["10.80.0.1"],
    "mtu": 1420,
    "peer_public_key": "<gateway pubkey>",
    "preshared_key": "<base64 32 bytes>",
    "endpoint": "203.0.113.10:51820",
    "allowed_ips": ["0.0.0.0/0", "::/0"],
    "persistent_keepalive": 25
  },
  "egress_ip": "203.0.113.10",
  "convergence_urls": ["https://ifconfig.co/ip", "https://api.ipify.org"]
}
```
Errors: 404 `not_found` for unknown device or server, 409 `server_full`, 503 `gateway_unavailable`, 403 `forbidden`.
The response never contains a private key. `preshared_key` is the only symmetric secret and it is unique per peer.

### POST /vpn/disconnect
Request: `{ "device_id": "…", "session_id": "…" }`
200: `{ "disconnected": true, "revoked_peer": true }`
The peer row keeps its reserved IP but is disabled on the gateway and marked `locked_at`, so a rapid reconnect reuses the same address.

### GET /vpn/config/{device_id}
Returns the same `config` envelope for the device's currently active session. 404 `no_active_session` when none. Used by the client to rebuild the tunnel after an app restart with its locally held private key.

---

## Admin, role = admin, every call audited

- `POST /admin/servers` — register a gateway `{ slug, name, country_code, city, hostname, endpoint, port, subnet, gateway_ip, dns_servers, public_key, agent_url, agent_cert_fp, egress_ip }` → 201. `agent_cert_fp` is verified against the live agent certificate on first contact.
- `POST /admin/servers/{id}/status` — `{ status: "online|degraded|offline|maintenance", status_field: "active|disabled" }` → 200.
- `POST /admin/servers/{id}/health-sync` — force a health poll → 200 `{ health }`.

---

## Gateway agent API, mTLS only, never public

Served by `gateway-agent` on `https://10.80.0.1:9443` for Singapore and `https://10.81.0.1:9443` for USA.
Auth: client certificate signed by the VPN CA with CN `control-plane`. The agent verifies the chain and the CN allow-list. Every request also carries an HMAC-SHA256 of the body using a shared per-gateway secret and timestamp, for defence in depth.

```
GET    /v1/health                      -> { interface, public_key, up, peers_active, load_percent, subnet, egress_ip, checks: { wireguard, nftables, dns, forwarding } }
PUT    /v1/peers/{public_key}          body { allowed_ip, preshared_key, description? }  -> 201 created, 200 updated
DELETE /v1/peers/{public_key}          -> 204, idempotent
GET    /v1/peers                       -> { peers: [ { public_key, allowed_ip, last_handshake_at, rx_bytes, tx_bytes } ] }
POST   /v1/peers/{public_key}/lock     -> 200, disables the peer without deleting its record
```

Every operation is validated: `public_key` and `preshared_key` are exactly 32 bytes base64; `allowed_ip` is a single host address inside the gateway's own subnet and not the gateway IP; the peer list on disk at `/etc/wireguard/wg0.conf` is rewritten atomically under a lock file.

## Client tunnel config, assembled locally

The desktop main process combines the server envelope with its local private key:

```ini
[Interface]
PrivateKey = local only, never logged and never transmitted
Address = 10.80.0.5/32
DNS = 10.80.0.1
MTU = 1420

[Peer]
PublicKey = gateway public key
PresharedKey = from the connect response
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
```

The file is written with owner-only ACLs to the app data directory and deleted on disconnect. The private key never appears in logs, crash reports or telemetry.
