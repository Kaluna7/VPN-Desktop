"""Talks to the installed macOS helper over its socket, like the app does."""
import base64
import json
import os
import socket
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
        return call("ping")["version"] >= 2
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
        if online():
            raise SystemExit("traffic still leaves outside the tunnel")
        print("tunnel up, kill switch blocks: ok", flush=True)
    finally:
        call("tunnel.remove", name="aegis")
        call("killswitch.disarm")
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
