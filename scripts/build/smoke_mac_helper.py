"""Talks to the installed macOS helper over its socket, like the app does."""
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

SOCKET = "/var/run/aegis-vpn-helper.sock"


def call(op, **params):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(60)
        conn.connect(SOCKET)
        conn.sendall(json.dumps({"id": "1", "op": op, "params": params}).encode() + b"\n")
        reply = json.loads(conn.makefile().readline())
    if not reply["ok"]:
        raise SystemExit(f"{op} failed: {reply.get('error')}")
    return reply.get("result")


def wait_for(what, check, seconds=25):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if check():
            return
        time.sleep(0.5)
    raise SystemExit(f"timed out: {what}")


def answers():
    try:
        return call("ping")["version"] >= 5
    except OSError:
        return False


def output(*args):
    return subprocess.run(args, capture_output=True, text=True).stdout


def online():
    try:
        return urllib.request.urlopen("https://api.github.com/zen", timeout=5).status == 200
    except OSError as error:
        # An HTTP error status is still an answer.
        return hasattr(error, "code")


def dns():
    names = [n for n in output("networksetup", "-listallnetworkservices").splitlines()[1:] if n and n[0] != "*"]
    return {name: output("networksetup", "-getdnsservers", name) for name in names}


def pf_enabled():
    return "Status: Enabled" in output("sudo", "pfctl", "-s", "info")


def keypair():
    """An X25519 key pair as raw bytes; the raw key is the last 32 of the DER."""
    run = lambda *args, **kw: subprocess.run(args, check=True, capture_output=True, **kw).stdout
    private = run("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
    public = run("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", input=private)
    return private[-32:], public[-32:]


def relay_rules():
    """A TCP connection opened before the kill switch rules must survive them."""
    with socket.create_connection(("api.github.com", 443), timeout=10) as raw:
        address = raw.getpeername()[0]
        conn = ssl.create_default_context().wrap_socket(raw, server_hostname="api.github.com")
        call("killswitch.arm", endpoint_ip=address, endpoint_port=51820, tunnel_name="aegis", relay_port=443)
        try:
            (private, _), (_, peer_public) = keypair(), keypair()
            encode = lambda data: base64.b64encode(data).decode()
            call("tunnel.install", name="aegis", config="\n".join([
                "[Interface]", f"PrivateKey = {encode(private)}", "Address = 10.80.0.3/32", "DNS = 10.80.0.1", "MTU = 1280",
                "", "[Peer]", f"PublicKey = {encode(peer_public)}", f"PresharedKey = {encode(os.urandom(32))}",
                "AllowedIPs = 0.0.0.0/0, ::/0", f"Endpoint = {address}:51820", "",
            ]))
            wait_for("relay rules", lambda: "no state" in output("sudo", "pfctl", "-sr"))
            time.sleep(1)
            conn.sendall(b"GET /zen HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: smoke\r\nConnection: close\r\n\r\n")
            if not conn.recv(1024).startswith(b"HTTP/1.1"):
                raise SystemExit("no answer on the relay's kind of connection")
        finally:
            call("tunnel.remove", name="aegis")
            call("killswitch.disarm")
    print("relay connection outside the tunnel: ok", flush=True)


def data():
    """Pings a live peer through the tunnel with the config the API sends."""
    address = "10.99.0.1"
    encode = lambda raw: base64.b64encode(raw).decode()
    (private, public), (peer_private, peer_public), psk = keypair(), keypair(), os.urandom(32)
    subprocess.run(["sudo", "ifconfig", "lo0", "alias", address + "/32"], check=True)
    peer = subprocess.Popen([os.environ["SMOKE_PEER"], "51899", peer_private.hex(), public.hex(), psk.hex()])
    try:
        time.sleep(1)
        call("killswitch.arm", endpoint_ip=address, endpoint_port=51899, tunnel_name="aegis")
        # The app lowers the MTU and installs again when no data gets through.
        relay = {"url": "http://127.0.0.1:51880/relay", "ip": "127.0.0.1", "access_token": "a", "device_token": "d"}
        for mtu, extra in ((1280, {}), (1220, {}), (1280, {"relay": relay})):
            # Through the relay the configured endpoint must not be used at all.
            endpoint = "192.0.2.1:9" if extra else f"{address}:51899"
            call("tunnel.install", name="aegis", **extra, config="\n".join([
                "[Interface]", f"PrivateKey = {encode(private)}", "Address = 10.80.0.3/32", "DNS = 10.80.0.1",
                f"MTU = {mtu}", "", "[Peer]", f"PublicKey = {encode(peer_public)}", f"PresharedKey = {encode(psk)}",
                "AllowedIPs = 0.0.0.0/0, ::/0", f"Endpoint = {endpoint}", "PersistentKeepalive = 25", "",
            ]))
            wait_for("kill switch rules", lambda: "block drop out all" in output("sudo", "pfctl", "-sr"))
            if subprocess.run(["ping", "-c", "3", "-t", "8", "1.1.1.1"]).returncode != 0:
                raise SystemExit(f"no data through the tunnel at MTU {mtu} {extra}")
    finally:
        call("tunnel.remove", name="aegis")
        call("killswitch.disarm")
        peer.kill()
    print("data through the tunnel: ok", flush=True)


def tunnel():
    service = next(iter(dns()))
    # Two servers: restoring them as one argument used to fail.
    subprocess.run(["sudo", "networksetup", "-setdnsservers", service, "1.1.1.1", "8.8.8.8"], check=True)
    before, pf_before = dns(), pf_enabled()
    if not online():
        raise SystemExit("no network before the test")

    # The kill switch released before a tunnel ever came up.
    call("killswitch.arm", endpoint_ip="192.0.2.1", endpoint_port=51820, tunnel_name="aegis")
    call("killswitch.disarm")
    print("early release: ok", flush=True)

    key = lambda: base64.b64encode(os.urandom(32)).decode()
    config = "\n".join([
        "[Interface]", f"PrivateKey = {key()}", "Address = 10.80.0.3/32", "DNS = 10.80.0.1", "MTU = 1280", "",
        "[Peer]", f"PublicKey = {key()}", f"PresharedKey = {key()}", "AllowedIPs = 0.0.0.0/0",
        # A documentation address: nobody answers, so nothing may get out.
        "Endpoint = 192.0.2.1:51820", "PersistentKeepalive = 25", "",
    ])
    call("killswitch.arm", endpoint_ip="192.0.2.1", endpoint_port=51820, tunnel_name="aegis")
    try:
        call("tunnel.install", name="aegis", config=config)
        wait_for("tunnel status", lambda: call("tunnel.status", name="aegis")["present"])
        wait_for("kill switch rules", lambda: "block drop out all" in output("sudo", "pfctl", "-sr"))
        wait_for("handshake packets", lambda: call("tunnel.status", name="aegis")["peers"][0]["tx_bytes"] > 0)
        route = output("route", "-n", "get", "192.0.2.1")
        if "utun" in route:
            raise SystemExit(f"the endpoint is routed into the tunnel: {route}")
        if online():
            raise SystemExit("traffic still leaves outside the tunnel")
        print("tunnel up, kill switch blocks: ok", flush=True)
    finally:
        call("tunnel.remove", name="aegis")
        call("killswitch.disarm")
    data()
    relay_rules()
    if dns() != before:
        raise SystemExit(f"DNS was not restored: {before} became {dns()}")
    if pf_enabled() != pf_before:
        raise SystemExit("pf was not put back to its previous state")
    wait_for("network after disconnect", online)
    print("network restored: ok", flush=True)


if sys.argv[1] == "ping":
    wait_for("helper answer", answers)
else:
    tunnel()
