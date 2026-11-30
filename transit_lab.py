"""Verify network boundaries, TLS identity and message integrity in disposable namespaces."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hmac
import json
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


SERVICE_NAME = "service.netswarm.test"
ROUTER_LINKS = {
    "admin": ("192.0.2.1", "192.0.2.2", "2001:db8:1::1", "2001:db8:1::2"),
    "guest": ("192.0.2.5", "192.0.2.6", "2001:db8:2::1", "2001:db8:2::2"),
    "service": ("192.0.2.9", "192.0.2.10", "2001:db8:3::1", "2001:db8:3::2"),
}
RULESET = """
table inet netswarm_transit {
    counter denied4 { }
    counter denied6 { }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname "admin0" oifname "service0" tcp dport 8443 accept
        iifname "guest0" oifname "service0" tcp dport 8080 accept
        iifname "guest0" oifname "service0" meta nfproto ipv4 tcp dport 8443 counter name denied4 drop
        iifname "guest0" oifname "service0" meta nfproto ipv6 tcp dport 8443 counter name denied6 drop
    }
}
"""

SERVER = r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import sys
from threading import Thread

class DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        body = b"netswarm-lab-health"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

plain = DualStackServer(("::", 8080), Health)
secure = DualStackServer(("::", 8443), Health)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(sys.argv[1], sys.argv[2])
secure.socket = context.wrap_socket(secure.socket, server_side=True)
Thread(target=plain.serve_forever, daemon=True).start()
Path(sys.argv[3]).touch()
secure.serve_forever()
'''

CLIENT = r'''
import http.client
import json
import socket
import ssl
import sys

address, port, cert, hostname, mode = sys.argv[1:]
def request():
    context = None if mode == "plain" else ssl.create_default_context(cafile=None if mode == "untrusted" else cert)
    try:
        with socket.create_connection((address, int(port)), timeout=0.7) as transport:
            peer = context.wrap_socket(transport, server_hostname=hostname) if context else transport
            with peer:
                peer.sendall(b"GET /health HTTP/1.0\r\nHost: service.netswarm.test\r\n\r\n")
                response = http.client.HTTPResponse(peer)
                response.begin()
                valid = response.status == 200 and response.read(64) == b"netswarm-lab-health"
                return {"outcome": "success" if valid else "unexpected_response", "tls": peer.version() if context else None}
    except ssl.SSLCertVerificationError as error:
        return {"outcome": "certificate_rejected", "verifyCode": error.verify_code}
    except TimeoutError:
        return {"outcome": "timeout"}
    except OSError:
        return {"outcome": "connection_error"}

print(json.dumps(request()))
'''


def command(*arguments, data=None):
    result = subprocess.run(arguments, input=data, text=True, capture_output=True, timeout=5)
    if result.returncode:
        raise ValueError(f"Не удалось подготовить пробный стенд. {result.stderr.strip()[-240:]}")
    return result.stdout


def delete_namespace(namespace):
    subprocess.run(["ip", "netns", "del", namespace], capture_output=True, timeout=3, check=True)


def stop_server(server):
    if server.poll() is not None:
        return
    server.terminate()
    try:
        server.wait(timeout=1)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait(timeout=2)


def create_network(stack):
    stamp = uuid4().hex[:9]
    spaces = {role: f"ns-transit-{stamp}-{role}" for role in (*ROUTER_LINKS, "router")}
    router = spaces["router"]
    for namespace in spaces.values():
        command("ip", "netns", "add", namespace)
        stack.callback(delete_namespace, namespace)
        command("ip", "-n", namespace, "link", "set", "lo", "up")

    for role, (gateway4, host4, gateway6, host6) in ROUTER_LINKS.items():
        node, link = spaces[role], role + "0"
        command("ip", "-n", router, "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", node)
        for namespace, device, address4, address6 in ((router, link, gateway4, gateway6), (node, "eth0", host4, host6)):
            command("ip", "-n", namespace, "link", "set", device, "up")
            command("ip", "-n", namespace, "addr", "add", address4 + "/30", "dev", device)
            command("ip", "-n", namespace, "-6", "addr", "add", address6 + "/64", "dev", device, "nodad")
        command("ip", "-n", node, "route", "add", "default", "via", gateway4)
        command("ip", "-n", node, "-6", "route", "add", "default", "via", gateway6)
    command("ip", "netns", "exec", router, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    command("ip", "netns", "exec", router, "nft", "-f", "-", data=RULESET)
    return spaces


def counter(router, name):
    raw = command("ip", "netns", "exec", router, "nft", "-j", "list", "counter", "inet", "netswarm_transit", name)
    values = [item["counter"]["packets"] for item in json.loads(raw)["nftables"] if "counter" in item]
    if len(values) != 1:
        raise ValueError("Счётчик правила nftables не найден.")
    return values[0]


def probe(namespace, address, port, cert, *, name=SERVICE_NAME, mode="trusted"):
    return json.loads(command("ip", "netns", "exec", namespace, "python3", "-B", "-c", CLIENT,
                              address, str(port), str(cert), name, mode))


def baseline(namespace, address, port, cert, *, mode="trusted"):
    # A fresh IPv6 link may need one discovery interval before the first connection.
    for attempt in range(1, 4):
        sample = probe(namespace, address, port, cert, mode=mode)
        if sample["outcome"] == "success":
            break
    return {**sample, "attempts": attempt}


def isolation_status(before, allow, deny, after, packets):
    if deny != "timeout":
        return "attention" if deny in {"success", "unexpected_response", "certificate_rejected"} else "unknown"
    return "pass" if before == allow == after == "success" and packets > 0 else "unknown"


def message_integrity():
    key, nonce = secrets.token_bytes(32), secrets.token_bytes(16)
    payload = b"netswarm-lab-message"
    tag = hmac.digest(key, nonce + payload, "sha256")
    seen = set()

    def verify(message):
        if not hmac.compare_digest(hmac.digest(key, nonce + message, "sha256"), tag):
            return "integrity_rejected"
        if nonce in seen:
            return "replay_rejected"
        seen.add(nonce)
        return "accepted"

    return {"original": verify(payload), "changed": verify(payload + b"!"), "repeat": verify(payload)}


def create_certificate(directory):
    cert, key, csr, bootstrap = (directory / name for name in ("cert.pem", "key.pem", "service.csr", "issuer.pem"))
    command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={SERVICE_NAME}",
            "-keyout", str(key), "-out", str(csr))
    command("openssl", "req", "-x509", "-key", str(key), "-in", str(csr), "-days", "1", "-out", str(bootstrap))
    (directory / "index").touch()
    (directory / "serial").write_text("01\n", encoding="ascii")
    config = directory / "openssl.cnf"
    config.write_text(f"""[ca]
default_ca = lab
[lab]
database = {directory / 'index'}
serial = {directory / 'serial'}
new_certs_dir = {directory}
default_md = sha256
policy = purpose
x509_extensions = service
[purpose]
commonName = supplied
[service]
subjectAltName = DNS:{SERVICE_NAME}
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
""", encoding="ascii")
    current = datetime.now(timezone.utc)
    # Give VM clock synchronization a small margin while keeping date checks enabled.
    begin = (current - timedelta(minutes=5)).strftime("%Y%m%d%H%M%SZ")
    end = (current + timedelta(hours=1)).strftime("%Y%m%d%H%M%SZ")
    command("openssl", "ca", "-selfsign", "-batch", "-notext", "-config", str(config), "-cert", str(bootstrap),
            "-keyfile", str(key), "-in", str(csr), "-out", str(cert), "-startdate", begin, "-enddate", end)
    return cert, key


def run():
    with ExitStack() as stack:
        spaces = create_network(stack)
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="netswarm-transit-")))
        cert, key = create_certificate(directory)
        ready = directory / "ready"
        server = subprocess.Popen(["ip", "netns", "exec", spaces["service"], "python3", "-B", "-c", SERVER,
                                   str(cert), str(key), str(ready)], stdout=subprocess.DEVNULL)
        stack.callback(stop_server, server)
        deadline = time.monotonic() + 3
        while not ready.exists() and server.poll() is None and time.monotonic() < deadline:
            time.sleep(0.04)
        if not ready.exists():
            raise ValueError("Тестовые HTTP- и HTTPS-службы не успели запуститься.")

        samples = []
        for family, address in ((4, ROUTER_LINKS["service"][1]), (6, ROUTER_LINKS["service"][3])):
            first = baseline(spaces["admin"], address, 8443, cert)
            public = baseline(spaces["guest"], address, 8080, cert, mode="plain")
            before = counter(spaces["router"], f"denied{family}")
            guest = probe(spaces["guest"], address, 8443, cert)
            after = counter(spaces["router"], f"denied{family}")
            last = probe(spaces["admin"], address, 8443, cert)
            wrong_name = probe(spaces["admin"], address, 8443, cert, name="other.netswarm.test")
            untrusted = probe(spaces["admin"], address, 8443, cert, mode="untrusted")
            samples.append(dict(family=family, adminBefore=first, guestHTTP=public, guestHTTPS=guest,
                                adminAfter=last, denyCounterBefore=before, denyCounterAfter=after,
                                wrongName=wrong_name, untrusted=untrusted))
        return {"samples": samples, "messageIntegrity": message_integrity()}


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(watched, interrupt)
    try:
        print(json.dumps(run()))
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        print(str(error) or "Прогон прерван.", file=sys.stderr)
        sys.exit(1)
