# Testing Guide

Every suite runs offline except the backend integration test, which needs a
throwaway PostgreSQL database.

## What covers which requirement

| Requirement | Where it is tested |
|---|---|
| Authentication (register, login, refresh rotation, JWT) | `backend/internal/api/integration_test.go`, `backend/internal/auth/auth_test.go` |
| Rate limiting | `integration_test.go::TestRateLimitLogin`, `internal/ratelimit/limiter_test.go` |
| Private keys never reach the server | `integration_test.go` (POST device with `private_key` is rejected), `desktop/tests/config.test.ts` |
| Peer provisioning and IP allocation | `integration_test.go`, `internal/model/validate_test.go` |
| VPN connect / disconnect / switch location | `integration_test.go` with a fake gateway that records peer add/remove |
| Device revocation cuts peers | `integration_test.go` |
| Gateway agent auth (mTLS + HMAC, replay, peer validation) | `gateway/agent/internal/agent/server_test.go` |
| Kill switch policy, arm/disarm, crash recovery | `helper/internal/firewall/killswitch_test.go` |
| Tunnel management and status verification | `helper/internal/wireguard/tunnel_test.go` |
| DNS leak protection | tunnel config pins `DNS` to the gateway (`desktop/tests/config.test.ts`); gateway unbound binds the VPN IP only (`gateway/install/setup-dns.sh`); after connect the client resolves a public name through the tunnel and records the result in `verified.dns` (`desktop/electron/net/probe.ts` + `tunnel/controller.ts`) |
| IPv6 leak prevention | `config.test.ts` drops `::/0` from `AllowedIPs` when IPv6 blocking is on; kill switch blocks outbound IPv6 by profile policy |
| Server switching, automatic reconnection, gateway failure detection | `desktop/electron/tunnel/controller.ts` (state machine, reconnect with backoff, egress probe, handshake staleness) exercised through `desktop/tests/*` plus manual runs; the API side is covered by `integration_test.go` |
| Gateway installer idempotency and syntax | `gateway/install/verify-gateway.sh` (bash -n, shellcheck, subnet checks) |
| Key generation (WireGuard-compatible X25519) | `desktop/tests/keys.test.ts` |
| Display formatting | `desktop/tests/format.test.ts` |

## Commands

Backend (Go 1.24+):

```bash
cd backend
go vet ./...
go test ./...
```

The integration test reads `AEGIS_TEST_DATABASE_URL` (default
`postgres://postgres:postgres@127.0.0.1:5432/aegis_test?sslmode=disable`). It
skips if the database is unreachable, and refuses to run against a database
whose name does not contain `test` because it recreates the schema.

Gateway agent:

```bash
cd gateway/agent
go vet ./...
go test ./...
```

Windows helper (Linux/macOS hosts run only the platform-independent packages;
the service files carry a `windows` build tag):

```bash
cd helper
go vet ./...
go test ./...
```

Desktop:

```bash
cd desktop
npm run typecheck
npm test
```

Gateway installers (any Linux host, no root needed):

```bash
bash gateway/install/verify-gateway.sh
bash gateway/install/test-upstream-fields.sh
```

`test-upstream-fields.sh` checks that a provider config is read correctly before
a chained tunnel is built from it: comments that repeat a key are ignored, a
dual-stack `Address` yields the IPv4 entry, an absent key yields nothing, and an
IPv6-only address is rejected instead of producing a bad tunnel.

## Local development stack (no WireGuard, no firewall changes)

`scripts/dev/start-local.ps1` runs the whole product on one Windows machine:
the control plane, both gateway agents, the helper in `dev` mode, Vite and the
Electron window. The gateways and the helper use their development dataplanes,
which accept peers and report health for real but never create an interface or
touch firewall policy, so no administrator rights are needed.

```powershell
# from desktop/
npm run stack:start       # build everything and open the app
npm run stack:restart     # reuse the built binaries
npm run stack:stop
```

Logs and process ids live in `%TEMP%\aegis-dev`. The API listens on
`http://127.0.0.1:18080/api/v1`.

With the stack running, two checks drive the real code paths:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\smoke-test.ps1  # API + gateways
cd desktop; npm run test:stack                                       # desktop tunnel stack
```

`npm run test:stack` runs `desktop/tests/tunnel.integration.test.ts`, which
signs up with a fresh WireGuard keypair, connects to Singapore, switches to the
United States and disconnects through the same `ApiClient`, `HelperClient` and
`TunnelController` the app uses. It is skipped unless `AEGIS_STACK_TEST=1`.

## Manual verification on a real Windows machine

Automated tests cannot open a real WireGuard tunnel on the build host. Verify
these by hand before shipping a release:

1. Install the official WireGuard for Windows client, then install
   `AegisVPN-Setup-<version>.exe` (elevated). `sc query AegisVpnHelper` shows
   `RUNNING`.
2. Sign in, register the device, connect to Singapore. The UI shows CONNECTING
   then CONNECTED only after the handshake and egress probe succeed.
3. On the gateway run `sudo wg show wg0` and confirm the peer appears with a
   recent handshake.
4. Open a browser and check the exit IP matches `PUBLIC_ENDPOINT` for Singapore.
5. Switch to United States from the app: the Singapore peer disappears from
   `wg show`, the USA peer appears, and the exit IP changes.
6. Kill switch: while connected, stop the tunnel service
   (`sc stop WireGuardTunnel$aegis`) or disconnect at the gateway. Traffic must
   stop (no leak), the app transitions to reconnecting/error, and after
   reconnect traffic resumes.
7. DNS leak: `nslookup ifconfig.me` while connected must be answered by the
   gateway IP (`10.80.0.1` / `10.81.0.1`).
8. IPv6 leak: `curl -6 https://ifconfig.co` must fail while connected.
9. Crash recovery: kill `aegis-helper.exe` while connected with the kill switch
   armed, then restart the service. The firewall policy is restored.
10. Gateway failure: stop `wg-quick@wg0` on the gateway. The client detects the
    stale handshake and either reconnects or reports the failure.
