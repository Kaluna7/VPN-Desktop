# Aegis VPN — Multi-Location Desktop VPN

A production-oriented WireGuard desktop VPN with two initial locations,
Singapore (`10.80.0.0/24`) and the United States (`10.81.0.0/24`).

| Part | Stack | Directory |
|---|---|---|
| Desktop client | Electron, React, TypeScript, Tailwind CSS, Zustand, electron-builder | `desktop/` |
| Control plane | Go, REST, PostgreSQL, pgx, JWT, argon2id | `backend/` |
| Gateway agent | Go, mTLS + HMAC, drives WireGuard and nftables | `gateway/agent/` |
| Gateway installers | Bash, Ubuntu 24.04, WireGuard, nftables, unbound, systemd | `gateway/install/` |
| Windows helper | Go Windows service, named pipe RPC, WireGuard for Windows, kill switch | `helper/` |
| Documentation | Architecture, schema, API, plan, deployment, testing, troubleshooting | `docs/` |

## Layout

```
docs/        ARCHITECTURE, DATABASE, API, PLAN, DEPLOYMENT, TESTING, TROUBLESHOOTING
backend/     Go control plane (cmd/api, internal/*, migrations)
gateway/
  agent/     gateway agent (cmd/aegis-agent, internal/*)
  install/   idempotent installers + singapore.env, usa.env, verify-gateway.sh
helper/      privileged Windows helper service (cmd/aegis-helper, internal/*)
desktop/
  electron/  main process: api, vault, wg keys+config+helper, tunnel controller, ipc, probe
  src/       renderer: features/{auth,dashboard,servers,settings,shell}, shared/ui, store, lib
  shared/    types and validation shared by main and renderer
  tests/     vitest unit tests
  build/     NSIS hooks
```

## Security model in short

- Each device generates an X25519 keypair locally; only the public key is ever
  sent to the control plane. A request that includes `private_key` is rejected
  and audited.
- The control plane issues a signed tunnel config for an active session only:
  `Address`, `DNS`, `MTU`, peer public key, preshared key and endpoint. It never
  sees or stores a client private key.
- The Electron renderer has no Node access (context isolation, sandbox, no
  remote module). Every IPC channel validates its input with zod, and the
  privileged helper only executes a fixed set of RPC operations, never a caller
  supplied command line.
- The Windows helper drives the official WireGuard for Windows tunnel service
  and enforces a fail-closed kill switch with Windows Firewall: while armed the
  default outbound policy is block and the only allowed packets are the tunnel
  interface, the gateway endpoint (UDP), DHCP and loopback.
- The client shows CONNECTED only after the handshake exists and an egress probe
  through the tunnel returns the registered gateway egress IP; otherwise the
  tunnel is torn down and the real error is shown.
- Control plane to gateway calls use mutual TLS with a pinned certificate
  fingerprint plus an HMAC signature over method, path and body. Gateway agents
  never expose peer operations without both.
- Passwords use argon2id, refresh tokens are hashed and rotated with reuse
  detection, device access requires a per-device token, and sensitive
  administrative actions are written to `audit_log`.

## Quick start (development)

Requirements: Go 1.24+, Node 20+, PostgreSQL 14+ (Docker works), Linux for the
gateway installers.

1. Control plane

   ```bash
   createdb aegis
   cd backend
   export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/aegis?sslmode=disable'
   export JWT_SIGNING_KEY='change-me-to-a-long-random-string-at-least-32-chars'
   export GATEWAY_CA_FILE=/path/gateway-ca.crt
   export GATEWAY_CLIENT_CERT_FILE=/path/client.crt
   export GATEWAY_CLIENT_KEY_FILE=/path/client.key
   export GATEWAY_HMAC_SECRET='same secret as AGENT_HMAC_SECRET on the gateways'
   go run ./cmd/api
   ```

2. Gateway (on each VPS, Ubuntu 24.04)

   ```bash
   cd gateway/install
   cp singapore.env my.env   # fill in the CHANGE_ME values
   sudo ./install-gateway.sh my.env
   ```

3. Desktop client

   ```bash
   cd desktop
   npm ci
   npm run dev:all      # renderer dev server + Electron main
   npm run dist:win     # Windows installer in desktop/release
   ```

   To talk to a deployed control plane instead of the local stack, put
   `AEGIS_API_URL=https://your-host/api/v1` in `desktop/.env` (gitignored) and
   start the app with `npm start`; `AEGIS_API_URL` in the environment still wins.

Tests and verification commands are in `docs/TESTING.md`; deployment steps are in
`docs/DEPLOYMENT.md`; failure cases are in `docs/TROUBLESHOOTING.md`.
