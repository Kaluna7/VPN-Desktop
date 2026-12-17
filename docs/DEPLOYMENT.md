# Deployment Guide

Three pieces to run in production:

| Piece | Where | Binary |
|---|---|---|
| Control plane (API) | One Linux host behind HTTPS | `backend/cmd/api` |
| Gateway agent | Singapore and USA VPS (Ubuntu 24.04) | `gateway/agent/cmd/aegis-agent` |
| Desktop client | Windows 10/11 x64 | `desktop` (NSIS installer) |

Order: gateways first, then the control plane pointed at them, then the client.

## 1. Gateways (Singapore and USA)

Each gateway is one Ubuntu 24.04 server with a public IPv4 address and a second
physical NIC name you know (`ip -br link`).

1. Copy the `gateway/` directory to the server (scp or git).
2. Copy the location env file and fill in the placeholders:
   - `singapore.env` -> subnet `10.80.0.0/24`, gateway `10.80.0.1`
   - `usa.env` -> subnet `10.81.0.0/24`, gateway `10.81.0.1`
   - `PUBLIC_ENDPOINT` = the server's public IPv4
   - `AGENT_HMAC_SECRET` = `openssl rand -hex 32` (same value on the control plane)
   - `EGRESS_IFACE` = the public NIC (usually `eth0` or `ens3`)
   - `CONTROL_PLANE_ALLOW` = the control plane IP with `/32`
3. Run the installer **as root**:

   ```bash
   sudo ./install-gateway.sh singapore.env
   sudo ./install-gateway.sh usa.env
   ```

   The installer is idempotent: it installs `wireguard-tools`, `nftables`,
   `unbound`, enables IP forwarding, writes `/etc/wireguard/wg0.conf`,
   `/etc/nftables.d/aegis.nft`, `/etc/unbound/unbound.conf.d/aegis.conf`,
   hardens SSH, builds and installs the agent, mints the gateway CA plus server
   and control-plane client certificates, and writes
   `/etc/aegis-agent/registration.json`.
4. Verify on the server:

   ```bash
   sudo wg show wg0
   sudo nft list table inet aegis
   sudo systemctl status aegis-agent wg-quick@wg0 nftables unbound
   curl -sk https://127.0.0.1:9443/healthz   # TLS client auth required for API calls
   ```

5. Collect for the control plane host (mode 600 there):
   `/etc/aegis-agent/ca.crt`, `/etc/aegis-agent/client.crt`, `/etc/aegis-agent/client.key`.

What the gateway enforces:

- UDP `51820` WireGuard only; SSH rate limited; the agent port `9443` accepts
  only the control plane CIDR and requires a client certificate signed by the
  gateway CA **and** an HMAC signature per request.
- Forwarding rules drop traffic that arrives on `wg0` and leaves on `wg0`
  (no peer-to-peer pivoting), and drop any forwarding to the VPN subnet itself.
- NAT masquerades `10.80.0.0/24` (SG) or `10.81.0.0/24` (US) out of `EGRESS_IFACE`.
- Unbound listens on `10.80.0.1` / `10.81.0.1` only, so DNS queries from peers
  are answered by the gateway and cannot leak to the local ISP resolver.
- MTU 1420 on `wg0`, which fits inside the 1500 byte physical MTU without
  fragmentation.
- `aegis-health.timer` runs every 30 s: it re-applies nftables when the table is
  missing and restarts `wg-quick@wg0` if the interface has gone away.

### 1.1 One host, a second location through an upstream tunnel

One server can serve a second country by exiting that location's subnet through
an upstream WireGuard provider instead of its own uplink. The client still
terminates on your gateway, so peer provisioning, addressing and revocation stay
yours; only the exit hop changes.

Setup on a host that already runs a gateway (`install-gateway.sh` has created the
CA, the server certificate and the agent binary):

1. Put the provider's `.conf` on the server with mode `600`
   (e.g. `/root/aegis/proton-sg.conf`). Its private key never leaves the host.

   A host that runs `aegis-singapore-install.path` then finishes the job without
   another command: the path unit starts a oneshot service when the file
   appears, and `install-singapore-when-ready.sh` waits for the copy to settle,
   checks that the file really is a WireGuard provider config, sets mode `600`
   and calls `add-chained-location.sh`. A failed check stops before any
   interface, firewall or resolver change.

   Use `PathChanged=`, not `PathExists=`. `PathExists=` keeps firing as soon as
   the service goes inactive and the install loops on itself; with
   `PathChanged=` it fires once, when the copy lands. The wrapper also disarms
   the watcher after a successful install so a host that was armed with
   `PathExists=` stops on its own.

   ```ini
   # /etc/systemd/system/aegis-singapore-install.path
   [Unit]
   Description=Install the Singapore location when its upstream config appears

   [Path]
   PathChanged=/root/aegis/proton-sg.conf
   Unit=aegis-singapore-install.service

   [Install]
   WantedBy=multi-user.target
   ```

   ```ini
   # /etc/systemd/system/aegis-singapore-install.service
   [Unit]
   Description=Add the Singapore chained gateway location
   After=network-online.target wg-quick@wg0.service
   Wants=network-online.target

   [Service]
   Type=oneshot
   ExecStart=/root/aegis/scripts/install-singapore-when-ready.sh
   StandardOutput=journal
   StandardError=journal
   ```

   `systemctl enable --now aegis-singapore-install.path` arms it, and
   `journalctl -u aegis-singapore-install.service` shows the run.

   The scripts under `/root/aegis/scripts` are copies of this directory, so
   copy the whole set again after changing an installer here; the oneshot unit
   calls the copy, not the repository. A host that still holds an older copy
   rejects the upstream interface name `wgup-sg` because its validator only
   allowed `[a-z0-9_]`; widen the class and rerun, the run is idempotent:

   ```bash
   cp -a /root/aegis/scripts /root/aegis/scripts.bak.$(date +%s)
   sed -i 's/\[a-z0-9_\]/[a-z0-9_-]/g' /root/aegis/scripts/*.sh
   /root/aegis/scripts/install-singapore-when-ready.sh
   ```
2. Copy `singapore-chained.env`, fill in the `CHANGE_ME` values and run:

   ```bash
   sudo ./add-chained-location.sh singapore-chained.env
   ```

   The installer creates the location's interface (`10.80.0.1/24`, port 51821,
   MTU 1280, since every packet is wrapped twice), builds the upstream tunnel,
   rewrites `/etc/nftables.conf` with the rules of **both** gateways, adds a
   resolver instance (`unbound-<slug>.service`) and an agent instance
   (`aegis-agent-<slug>.service`) on a free port, and writes
   `/etc/aegis-agent-<slug>/registration.json`. It ends by sending a signed
   health request to the new agent and fails if that agent does not answer.

   Only the chaining part can be run on its own; it reads the provider file and
   writes its own tunnel with `Table = off` so the host's default route is never
   touched:

   ```bash
   sudo CHAIN_IFACE=wgup-sg CHAIN_SOURCE_CONF=/root/aegis/proton-sg.conf \
        CHAIN_CLIENT_SUBNET=10.80.0.0/24 CHAIN_DNS=10.2.0.1 \
        ./setup-upstream-chain.sh
   ```

   It adds `ip rule from 10.80.0.0/24 lookup 200`, a default route in table `200`
   via the upstream interface, and a /32 route to the provider resolver, and it
   refuses to report success until the upstream peer has answered a handshake.

   Interface names may hold a hyphen, which is why the chained tunnel is called
   `wgup-sg`: `upstream-fields.sh` holds the check (`wg_iface_valid`) used by
   both scripts, so it must sit next to them on the host. Names that would break
   a systemd unit name or a quoted nftables match are refused before anything is
   written.
3. Leave `EGRESS_IP` empty when the provider exit address can rotate: the client
   then verifies that the exit answers the probe instead of pinning one address.

Verify:

```bash
sudo wg show wgup-sg
sudo wg show wgsg
curl -4 -s --interface 10.80.0.1 https://ipinfo.io/json   # must report the target country
dig +short @10.80.0.1 ifconfig.me   # needs dnsutils; run from a client namespace
```

## 2. Control plane

Requirements: PostgreSQL 14+ (16 tested), and a TLS terminating proxy in front
(Host this behind Caddy, nginx or a cloud load balancer; never expose plain HTTP).

```bash
createdb aegis
export DATABASE_URL='postgres://aegis:password@127.0.0.1:5432/aegis?sslmode=require'
export JWT_SIGNING_KEY="$(openssl rand -base64 48)"
export GATEWAY_CA_FILE=/etc/aegis/control-plane/gateway-ca.crt
export GATEWAY_CLIENT_CERT_FILE=/etc/aegis/control-plane/client.crt
export GATEWAY_CLIENT_KEY_FILE=/etc/aegis/control-plane/client.key
export GATEWAY_HMAC_SECRET='same value as AGENT_HMAC_SECRET on both gateways'
cd backend && go build -o /usr/local/bin/aegis-api ./cmd/api
/usr/local/bin/aegis-api
```

On start it applies the embedded migrations (`schema_migrations` records each
one) and begins polling gateway health every `HEALTH_INTERVAL` (default 30 s).
It refuses to start without `JWT_SIGNING_KEY` (>= 32 chars) and the gateway
mTLS files.

Put a systemd unit around it:

```ini
[Unit]
Description=Aegis VPN control plane
After=network-online.target postgresql.service

[Service]
EnvironmentFile=/etc/aegis/api.env
ExecStart=/usr/local/bin/aegis-api
Restart=always
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
```

`/etc/aegis/api.env` holds the variables above with mode `600`.

### Register the two gateways

Registration needs an administrator access token. Bootstrap the first admin:

```bash
psql "$DATABASE_URL" -c "UPDATE users SET role='admin' WHERE email='you@example.com'"
```

Then post each gateway's `/etc/aegis-agent/registration.json`:

```bash
curl -X POST https://api.example.com/api/v1/admin/servers \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @registration.json
curl -X POST https://api.example.com/api/v1/admin/servers/$SERVER_ID/health-sync \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN"
```

Both gateways should now answer `GET /api/v1/servers` with `status: "online"`.
Set `CORS_ALLOW_ORIGIN` only if a browser client is added later; the desktop
client does not need it.

## 3. Desktop client (Windows)

Build the installer on a Windows machine with Go and Node 20+:

```powershell
cd desktop
npm ci
npm run dist:win
```

This builds the helper service (`helper/cmd/aegis-helper`, `-H=windowsgui`), the
renderer, the Electron main process, then produces
`desktop/release/AegisVPN-Setup-<version>.exe`.

The app icon lives in `desktop/build/icon.ico`. Code signing is left to the
release environment: set `CSC_LINK` and `CSC_KEY_PASSWORD` there and
electron-builder signs both the app and the installer.

One known Windows quirk: electron-builder unpacks its `winCodeSign` tools
archive on first run, and 7-Zip fails if it may not create the two macOS
symlinks inside it (`Cannot create symbolic link ... darwin\10.12\lib`). Run
the build once in an elevated shell, or turn on Developer Mode, or pre-extract
the archive as described in `docs/TROUBLESHOOTING.md`. Nothing else in the build
is affected.

The NSIS installer runs elevated and registers the `AegisVpnHelper` Windows
service automatically (`aegis-helper.exe install`), sets it to start
automatically, then starts it. Uninstalling removes the service and restores the
firewall if the kill switch was left armed.

The installer bundles **WireGuard for Windows** (the official MSI, fetched and
checksum-verified by `scripts/build/fetch-wireguard-msi.ps1`) and installs it
silently when it is missing, so a fresh machine needs no separate download. The
helper drives `wireguard.exe` and `wg.exe` from `%ProgramFiles%\WireGuard` and
reports a clear error if they are absent.

The API URL is resolved at startup in this order: `AEGIS_API_URL` from the
environment, then a config file, then a default: the deployed control plane for
an installed app (`DEPLOYED_API_URL` in `desktop/electron/config.ts`), or
`http://127.0.0.1:8080/api/v1` for a checkout. The config file is `desktop/.env` in a checkout
(not committed, `.env` is gitignored) and `aegis.env` next to the executable, or
in Electron's `userData` folder, for a packaged build. Either way the client then
starts against the deployed control plane with no environment variable:

```bash
cd desktop && npm start        # builds and launches, reads desktop/.env
```

Set it per run with `AEGIS_API_URL=https://vpn.example.com/api/v1 npm start` when
you need to override the file. In production it must be the HTTPS URL of the
control plane.

### 3.1 Desktop client (macOS)

macOS needs no WireGuard installation either: the app ships `aegis-helper` and
`wireguard-go` itself and drives them directly (no WireGuard app, no wg-quick).
Build the installer on a Mac with Go 1.22+, Node 20+ and the Xcode command line
tools:

```bash
cd desktop
npm ci
npm run dist:mac
```

`npm run dist:mac` first runs `scripts/build/build-mac-helper.sh`, which builds
both macOS helper pieces as universal binaries (Intel and Apple silicon) into
`desktop/resources/helper`, then produces `AegisVPN-<version>-arm64.dmg` (Apple
silicon) under `desktop/release`. Drag the app to Applications; the first
Connect asks for the Mac password once and installs the helper described below.
`npm run dist:mac:all` also builds the Intel variant and `.pkg` installers, which
register the helper during installation.

The same build runs in GitHub Actions on every push to `main`
(`.github/workflows/build-macos.yml`, also startable by hand with
`workflow_dispatch`): it runs the typecheck and the unit tests, builds the
dmg unsigned (`CSC_IDENTITY_AUTO_DISCOVERY=false`), installs it on the runner to
check that the helper starts and gives the network back, and uploads it as the
`AegisVPN-macOS-arm64` artifact, downloadable from the run page or with
`gh run download`. Signed builds only need the release identity added to the
workflow (`CSC_LINK`, `CSC_KEY_PASSWORD`, and an installer identity for the
pkg).

The pkg runs `desktop/build/mac/postinstall` as root at the end of installation.
It calls `aegis-helper install`, which

- copies `aegis-helper` and `wireguard-go` into `/usr/local/libexec/aegis-vpn`,
- writes the LaunchDaemon `/Library/LaunchDaemons/com.aegisvpn.helper.plist`
  (`RunAtLoad` and `KeepAlive`, so it survives reboots and crashes),
- loads it with `launchctl bootstrap system`.

The helper then serves the desktop client on `/var/run/aegis-vpn-helper.sock`,
the macOS counterpart of the Windows named pipe, with the same fixed operation
list. Tunnels are `wireguard-go utun` processes configured over the wg UAPI
socket; addresses, routes and DNS are set the way `wg-quick` does on darwin, and
the DNS values of each network service are saved so they are restored on
disconnect.

The kill switch is a pf ruleset: everything outbound is dropped except loopback,
DHCP, the gateway endpoint and the tunnel interface. It is armed before the
tunnel starts and applied as soon as the utun interface appears, then released
when the client disconnects, when the app quits, when a tunnel attempt fails and
by a 60 second watchdog when no client talks to the helper.

Gateway endpoint routes and DNS need root; that is why all of this lives in the
helper and not in the app. Signing and notarisation happen in the release
environment (`CSC_LINK`, `CSC_KEY_PASSWORD`, `APPLE_ID`/`APPLE_APP_SPECIFIC_PASSWORD`
or `notarytool` credentials); an unsigned pkg still installs on a development Mac
after right-clicking it open.

### 3.2 Running the client on the control-plane host (remote display)

When no Windows machine is at hand, the client also runs on the server itself:
Xvfb gives it a virtual display, x11vnc shares it and noVNC puts it in a browser.
The same trick works for any headless Linux box. The client can then sign in and
list the gateways, but connecting a tunnel still needs the Windows helper (the
named pipe `\\.\pipe\aegis-vpn-helper` and WireGuard for Windows), so Connect
reports a helper error there.

```bash
apt-get install -y xvfb x11vnc openbox novnc websockify fonts-dejavu-core \
  fonts-liberation libgtk-3-0 libnss3 libasound2 libgbm1 libxss1 libxtst6 \
  libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 \
  libxcomposite1 libxdamage1 libxfixes3 libxrandr2 xdg-utils libsecret-1-0
cd /path/to/repo/desktop && npm ci && npm run build   # Node 22: Vite loads
                                                      # @tailwindcss/vite as ESM
```

- `scripts/remote/run-desktop.sh` (installed as `/root/aegis/scripts/run-desktop.sh`)
  starts `Xvfb :99`, `openbox`, `x11vnc` on 127.0.0.1:5900 and Electron with
  `--no-sandbox` (Chromium refuses its own sandbox as root).
- `scripts/remote/aegis-desktop.service` and `aegis-novnc.service` keep both
  halves running across reboots; the second runs
  `websockify --web /usr/share/novnc 127.0.0.1:6080 127.0.0.1:5900` and keeps
  the display on loopback.
- Caddy publishes it: `handle_path /vnc/*` with `basicauth` behind the same
  HTTPS host as the API, so no extra port is opened. Open
  `https://<host>/vnc/vnc.html` and connect; the page reaches `/vnc/websockify`.
- Set `AEGIS_API_URL` in `run-desktop.sh` to the public HTTPS API URL.

## 4. Operational checklist

- Certificates: gateway server/client certs are valid 10 years; rotate the CA
  before expiry and restart `aegis-agent`.
- Backups: `pg_dump` the control plane database daily. The database holds
  password hashes, refresh token hashes, device public keys, peer records and
  the audit log; it never holds a client private key.
- Stale devices: an hourly job removes peers of devices not seen for
  `DEVICE_STALE_AFTER` (default 30 days) from the gateways.
- Rate limits are in-process (per IP). Run one API instance, or replace
  `internal/ratelimit` with a Redis backed limiter before scaling out.

## A gateway on a shared host, with its own HTTPS relay (Malaysia, my-1)

`install-gateway.sh` rewrites the whole nftables ruleset, which would wipe the
rules of Docker and other services on a shared host. The Malaysia gateway
(`187.127.97.94`, Kuala Lumpur) is therefore set up by hand and touches only
what is its own:

| Piece | Where |
|---|---|
| WireGuard `wgmy`, `10.82.0.1/24`, UDP 51820 | `/etc/wireguard/wgmy.conf`, `wg-quick@wgmy` |
| Resolver for clients only, on `10.82.0.1` (DNS over TLS) | `/etc/unbound/unbound.conf.d/aegis-vpn.conf`; `unbound-resolvconf` masked so the host resolver is untouched |
| NAT and IPv6 drop for `10.82.0.0/24` | table `inet aegis` in `/etc/aegis/aegis.nft` (no `flush ruleset`) |
| Accept rules in the host chains `VPS-IN` and `DOCKER-USER` (clients reach the internet, never Docker networks; agent port only from the control plane) | `/usr/local/sbin/aegis-host-net`, `aegis-host-net.service` |
| Agent, certificate signed by the existing gateway CA on the control plane host | `/etc/aegis-agent/`, `aegis-agent.service` |
| HTTPS relay next to the gateway | `aegis-relay.service` on `127.0.0.1:8790`, Caddy site `aegis-relay.187.127.97.94.sslip.io` |

`aegis-relay` (`backend/cmd/aegis-relay`) accepts a relay only after the API
confirms, with the client's own tokens (`GET /api/v1/vpn/config/{device_id}`),
that the device has a live session on this gateway; then it forwards to the
local WireGuard port. The server row carries
`relay_url = https://aegis-relay.187.127.97.94.sslip.io/relay` (migration
`002_relay_url.sql`), so a client on a network that drops WireGuard data goes
there in one hop instead of through the control plane.
