# Troubleshooting Guide

## Desktop client

**The Connect button shows an error about the helper service.**
The `AegisVpnHelper` Windows service is not running. Check:

```powershell
sc query AegisVpnHelper
```

If it is missing, run an elevated shell in `desktop\resources\helper`:

```powershell
.\aegis-helper.exe install
```

If it fails with "WireGuard for Windows is not installed", install the official
WireGuard for Windows client; the helper drives `wireguard.exe` / `wg.exe`.

**The client never reaches CONNECTED.**
By design the UI only shows CONNECTED after the tunnel is verified: the helper
reports the tunnel and handshake, and the egress probe through the tunnel
returns the gateway's expected egress IP. If any check fails the tunnel is torn
down and the state goes back to idle. Look at the last error shown in the app;
common causes:

| Error | Cause | Fix |
|---|---|---|
| `handshake_timeout` | UDP `51820` blocked on the path, or gateway down | check `wg show wg0` on the gateway; open UDP 51820 at the provider firewall |
| `egress_mismatch` | traffic left a different IP than registered | set `EGRESS_IP` in the gateway env and re-register, or fix routing |
| `egress_unverified` | tunnel came up but the probe could not confirm the exit IP | check outbound access from the client to `ipinfo.io` or the gateway's egress check |
| `no_device` | device has no local WireGuard key | sign out and sign in again (a keypair is generated per device) |
| `kill_switch_failed` | Windows Firewall refused the policy change | the connection was stopped; check the helper log in Event Viewer (Service Control Manager) |
| `helper_unavailable` | helper pipe not reachable | `sc query AegisVpnHelper`; start or reinstall the service |
| `wireguard_missing` | official WireGuard for Windows is not installed | install it so `%ProgramFiles%\WireGuard\wireguard.exe` exists |

## Build and packaging

**`npm run dist:win` fails with `Cannot create symbolic link ... darwin\10.12\lib\libcrypto.dylib`.**
electron-builder downloads its `winCodeSign` tool archive and 7-Zip cannot
create the two macOS symlinks in it without the symlink privilege. Pick one:

- run the build once from an elevated terminal, or
- enable Windows Developer Mode (Settings, System, For developers), or
- extract the archive by hand, skipping `darwin`, into
  `%LOCALAPPDATA%\electron-builder\Cache\winCodeSign\winCodeSign-2.6.0`:

```powershell
cd $env:LOCALAPPDATA\electron-builder\Cache\winCodeSign
New-Item -ItemType Directory -Force winCodeSign-2.6.0 | Out-Null
& "C:\Users\<you>\Desktop\VPN\desktop
ode_modules\7zip-bin\win\x64\7za.exe" x -y `
  -o"$PWD\winCodeSign-2.6.0" (Get-ChildItem *.7z | Select-Object -First 1).FullName -xr!darwin
```

The next build finds the cache and continues.
| `unauthorized` | access token invalid, expired, or refresh failed | sign in again; refresh tokens rotate and are single use |
| `tunnel_removed` / `handshake_stale` / `egress_changed` | the tunnel failed while connected | shown with the tunnel already torn down; auto reconnect retries when enabled |

**Nothing reaches the internet any more (kill switch left armed).**
While armed, the kill switch sets every profile to `blockinbound,blockoutbound`
and allows only the tunnel interface, the gateway endpoint (UDP), DHCP and
loopback. The original policy is saved to
`%ProgramData%\AegisVPN\killswitch.state.json` and restored by the helper.

Three things now release it on their own, so the machine cannot stay offline:

- quitting the app tears the tunnel down and disarms the kill switch;
- any terminal error (`error` state) releases it, because no tunnel is left to
  escape through;
- the helper service disarms it after 60 seconds without a client request,
  which covers a crashed or killed app.

For a machine that is already stuck, run one elevated command with the helper
installed by the current installer:

```powershell
& "${env:ProgramFiles}\Aegis VPN
esources\helper\aegis-helper.exe" repair
```

`repair` disarms the kill switch and removes a leftover `aegis` tunnel. On macOS
the equivalent is:

```bash
sudo /usr/local/libexec/aegis-vpn/aegis-helper repair
```

macOS keeps the ruleset in pf (`/var/run/aegis-vpn-helper.sock.pf`, state in
`/Library/Application Support/AegisVPN/killswitch.state.json`) and `repair`
reloads the system ruleset from `/etc/pf.conf` when the state is gone. Without
the helper binary at hand, the same recovery by hand:

```powershell
powershell -Command "Get-NetFirewallRule -Group 'Aegis VPN Kill Switch' | Remove-NetFirewallRule"
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
sc.exe delete WireGuardTunnel$aegis
```

Uninstalling the helper (`aegis-helper.exe uninstall`) also disarms the kill
switch so an uninstalled app never leaves the machine offline.

**WireGuard must be installed first.**
It does not have to be: the Aegis installer bundles the official WireGuard MSI
(`resources\wireguard\wireguard-amd64-<version>.msi`) and installs it silently
when `%ProgramFiles%\WireGuard\wireguard.exe` is missing. The MSI is fetched and
checksum-verified at build time by `scripts/build/fetch-wireguard-msi.ps1`, which
`npm run dist:win` runs first. Uninstalling Aegis leaves WireGuard in place,
since other software may use it.

**DNS still resolves to the local provider while connected.**
The tunnel config sets `DNS = <gateway IP>` and the kill switch blocks port 53
and 853 outside the tunnel. If Windows is caching answers, run
`ipconfig /flushdns`. In the app, DNS leak protection must stay on.

**IPv6 sites bypass the VPN.**
IPv6 leak protection is on by default: no IPv6 route is installed inside the
tunnel and outbound IPv6 is blocked by the kill switch. If you turn it off, the
client keeps the `::/0` route only when the server provides IPv6.

## Control plane

**Startup fails: `JWT_SIGNING_KEY must be set and at least 32 characters`.**
Set it in the environment or the systemd env file.

**Startup fails: `gateway mTLS material is required`.**
`GATEWAY_CA_FILE`, `GATEWAY_CLIENT_CERT_FILE`, `GATEWAY_CLIENT_KEY_FILE` and
`GATEWAY_HMAC_SECRET` must all be set. Copy `ca.crt`, `client.crt`, `client.key`
from each gateway's `/etc/aegis-agent/`.

**A server shows `degraded` or `offline`.**
`GET /api/v1/servers/:id/health` returns per check booleans
(`wireguard`, `nftables`, `dns`, `forwarding`). A gateway with `status: "offline"`
for more than one poll interval is either unreachable on TCP 9443 or rejected
the request (HMAC mismatch, expired or wrong client certificate). Check
`journalctl -u aegis-agent` on the gateway.

**429 rate_limited on login.**
The limiter is 10 requests per minute per IP with a burst of 10. Wait for the
`Retry-After` window.

**409 conflict listing `slug`, `subnet`, `endpoint` or `public_key`.**
Registration enforces uniqueness across gateways so two locations never share a
subnet or public key. Use a new slug/subnet for extra locations (e.g.
`10.82.0.0/24`).

**Config endpoint returns 404 `no_active_session`.**
The device has no active VPN session: call `POST /api/v1/vpn/connect` first. The
config is only issued for an active session of the owning device.

## Gateway

**`wg-quick@wg0` failed to start.**
`journalctl -u wg-quick@wg0 -n 50`. Run `sudo wg-quick up wg0` manually to read
the error. Common causes: port 51820 taken, existing `wg0`, or incorrect
`WG_GATEWAY_IP`.

**Peers are added but no handshake.**
Check that the provider firewall allows UDP 51820 and that the registered
`endpoint` is the public IP. `sudo wg show wg0 latest-handshakes` shows zero
timestamps for peers that never completed a handshake.

**Client traffic is dropped after connecting.**
Check NAT and forwarding:

```bash
sudo nft list table inet aegis
sudo sysctl net.ipv4.ip_forward
```

`net.ipv4.ip_forward` must be `1` (the installer writes it to
`/etc/sysctl.d/99-aegis.conf`). Confirm `EGRESS_IFACE` matches the public NIC.

**DNS timeouts from a peer.**
`sudo systemctl status unbound` and `sudo ss -lunpt | grep 53`. Unbound is bound
to the gateway VPN IP only; the nftables input chain allows UDP/TCP 53 on `wg0`.

**How to verify a gateway before registering it.**
From the control plane host:

```bash
curl --cacert gateway-ca.crt --cert client.crt --key client.key \
  https://<gateway-ip>:9443/healthz
```

The agent answers `/healthz` without HMAC; peer operations require the
signature. If the TLS handshake fails, the server certificate was not issued by
the CA you copied, or the certificate fingerprint registered in
`agent_cert_fp` does not match (the control plane pins it).

**Add or remove peers manually during an incident.**
Use the API (`POST /api/v1/vpn/connect` / `disconnect`) so the database and the
gateway stay in sync. On the gateway, `sudo wg show wg0` and `sudo wg set wg0
peer <key> remove` work but bypass the audit trail.

## Tests fail locally

- Backend integration tests need PostgreSQL and skip when it is unreachable.
  Override the database with `AEGIS_TEST_DATABASE_URL`; its name must contain
  `test` because the suite recreates the schema.
- Desktop tests run with `npm test` in `desktop/` (vitest).
- Gateway installer checks: `bash gateway/install/verify-gateway.sh`.

**The handshake works but no data arrives.**
Some networks drop WireGuard after its handshake. On macOS the app notices that
nothing came back and starts the tunnel again through the HTTPS relay
(`GET /api/v1/vpn/relay/{device_id}`, upgraded to `aegis-wireguard`), which only
forwards to the gateway of the device's own session. The helper log
`/Library/Logs/AegisVPN-helper.log` shows `using the HTTPS relay`, and the
gateway then lists the peer with a local endpoint.

## Imported configs

Locations > Import config adds a WireGuard `.conf` (for example one downloaded
from Proton) as a location of its own. The computer then connects straight to
that server, without an Aegis gateway. The config is stored encrypted on that
computer only.

- A config can also be stored on the server for one account: put the file in
  `PERSONAL_CONFIG_DIR/<user id>/` (mode 600). It then appears after sign-in, and
  it must never be committed: this repository is public.
- Use one config per computer: two devices with the same key disconnect each other.
- A direct config is never swapped for another server on its own. After the
  handshake the app waits up to 30 seconds for data (an IP check such as
  `https://api.ipify.org` through the tunnel). When only the 92 byte handshake
  answer came back it stops with `no_data` ("Handshake OK, but no data came
  back"); without a handshake it shows `handshake_timeout`. Switching to our
  gateway in the same country only happens with Settings > "Fall back to an
  Aegis server when a direct config fails" turned on (off by default).
- The macOS helper log `/Library/Logs/AegisVPN-helper.log` shows, per connect:
  `starting (direct) with endpoint=... address=... dns=... mtu=...` (never a
  private key), `interface address ... set`, `route to 1.1.1.1 goes through
  utunN`, `DNS set to ...`, the counters every 30 s (`received ... bytes` must
  keep growing), and `tunnel.remove "aegis": <reason>` for every close. A route
  check that names another interface means another VPN or a leftover tunnel
  holds the default route; the connect then fails instead of sending traffic
  with the wrong source address.
