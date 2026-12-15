# Implementation Plan

Nine phases, each ending with something verifiable. Tests run at every phase, not only at the end. No simulated tunnels anywhere: a connected state requires a real WireGuard handshake.

| Phase | Scope | Deliverables | Done when |
|---|---|---|---|
| 1 | Project structure + desktop UI | Monorepo layout, Electron + Vite + React + TS + Tailwind + Zustand, design tokens, dashboard, server picker, settings | `npm run build` in `desktop/` passes, UI renders states (disconnected, connecting, connected, error), window opens against the real IPC layer |
| 2 | Go control plane + auth | config, migrations, Argon2id, JWT/refresh rotation, device auth, rate limit, audit, devices CRUD, servers list | `go test ./...` green; API serves register/login/refresh/devices/servers against PostgreSQL |
| 3 | Singapore gateway | `gateway/install-gateway.sh` (idempotent), wg0 10.80.0.0/24, nftables NAT + firewall, unbound DNS, forwarding, MTU 1420, systemd, `gateway-agent` with mTLS | Script dry-run passes shellcheck-style review; agent health returns all checks ok; peer add/remove works and persists |
| 4 | USA gateway | Same installer parameterised for `us-01`, 10.81.0.0/24 | Same checks pass with the second profile |
| 5 | Native desktop WireGuard integration | `tunnel/` supervisor: X25519 keygen, config writer with restrictive ACLs, WireGuard for Windows tunnel service (`wireguard.exe /installtunnelservice`), handshake verification, egress-IP verification, teardown | Tunnel state only reports `connected` after handshake + egress IP + DNS checks pass; disconnect removes the service |
| 6 | Server selection + switching | server list with ping/load/status, switch = disconnect → connect with suspend on previous gateway, reconnect policy | Switching between SG and US suspends the old peer, activates the new one |
| 7 | Kill switch + leak protection | Windows firewall/WFP rules, Linux nftables rules, IPv6 block, DNS lock, fail-closed semantics, crash-safe arming | Tests prove traffic is blocked between arm and tunnel-up, and after tunnel failure |
| 8 | Monitoring + tests | Go unit + integration tests, gateway tests, desktop tests (vitest) for state machine / kill switch / reconnect, health polling, deployment guide, troubleshooting guide | All suites green; guides complete |
| 9 | Windows production build | electron-builder NSIS installer, code signing hooks, auto-update off by default, privileged helper note | Installer builds on Windows and passes a smoke install |

## Repository layout

```
vpn/
  docs/            architecture, database, API contracts, plan, deployment, troubleshooting
  backend/         Go control plane (api binary + migrate binary)
    cmd/api, cmd/migrate
    internal/      config store auth servers devices peers vpn gateway audit httpx ratelimit
    migrations/
  gateway/         gateway-agent (Go) + install-gateway.sh + profiles (sg-01, us-01)
  desktop/         Electron + React + TS + Tailwind + Zustand
    electron/      main, preload, ipc, tunnel, firewall, net, store
    src/           features/dashboard, features/servers, features/auth, features/settings, shared/
```

## Order of work

1. Docs (this set).
2. Desktop scaffold and UI for phase 1 (fast feedback on design).
3. Backend modules, tests, run locally against PostgreSQL.
4. Gateway installer + agent; validate with `bash -n` and unit tests of the generated config.
5. Wire the desktop tunnel supervisor to the real WireGuard service and the control plane.
6. Kill switch, leak protection, switching, reconnect.
7. Test suites, deployment + troubleshooting guides.
8. Windows packaging.

## Verification strategy

- **Backend**: `go test ./...` with a real PostgreSQL (integration tagged, skipped if `TEST_DATABASE_URL` unset) plus pure unit tests for IP allocation, token rotation, validation and rate limiting. `go vet` clean.
- **Gateway**: agent unit tests for peer parsing/validation; `bash -n` for all scripts; idempotency review (every step guarded).
- **Desktop**: TypeScript strict build, ESLint, vitest for the tunnel state machine, reconnect policy, kill switch rule generation and IPC validators; manual UI run through the real Electron app.
- **End-to-end**: connect flow verified against a locally running control plane; tunnel activation verified only where a WireGuard driver is present (Windows host), otherwise reported explicitly as untested in that environment.
