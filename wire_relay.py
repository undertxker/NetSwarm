"""Issue lab profiles and relay NetSwarm messages between authenticated devices."""

from contextlib import closing
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from threading import BoundedSemaphore
import time
from uuid import uuid4

import netwire as wire


MAX_AGENTS = 128
EVENT_LIMIT = 10000
OBSERVER = "mac"
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS states (
    agent TEXT PRIMARY KEY, seen REAL NOT NULL, heartbeat REAL NOT NULL, pid INTEGER NOT NULL, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, event_id TEXT NOT NULL,
    recipient TEXT, kind TEXT NOT NULL, occurred REAL NOT NULL, received REAL NOT NULL,
    request_id TEXT, value TEXT NOT NULL, UNIQUE(source, event_id)
);
CREATE INDEX IF NOT EXISTS inbox ON events(recipient, seq);
CREATE UNIQUE INDEX IF NOT EXISTS one_result_per_request ON events(source, recipient, request_id)
    WHERE kind = 'check_result';
"""


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def private_file(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def save_profile(path, value):
    private_file(path, (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def make_certificates(folder, host):
    openssl = shutil.which("openssl")
    if not openssl:
        raise wire.WireError("Для создания сертификатов нужен OpenSSL или LibreSSL.")
    try:
        ipaddress.ip_address(host)
        format_name = "IP"
    except ValueError:
        format_name = "DNS"
    (folder / "ca.cnf").write_text("""[req]
prompt = no
distinguished_name = name
x509_extensions = root
[name]
CN = NetSwarm lab trust root
[root]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
""", encoding="ascii")
    (folder / "relay-ext.cnf").write_text(f"""[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {format_name}:{host}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
""", encoding="ascii")
    commands = (
        ["req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "365",
         "-config", "ca.cnf", "-keyout", "ca.key", "-out", "ca.pem"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=NetSwarm relay",
         "-keyout", "relay.key", "-out", "relay.csr"],
        ["x509", "-req", "-in", "relay.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-sha256", "-days", "180",
         "-set_serial", "0x" + secrets.token_hex(16), "-extfile", "relay-ext.cnf", "-extensions", "server", "-out", "relay.pem"],
    )
    try:
        for command in commands:
            subprocess.run([openssl, *command], cwd=folder, capture_output=True, check=True, timeout=20)
    except subprocess.SubprocessError as error:
        detail = (getattr(error, "stderr", None) or b"").decode("utf-8", errors="replace").strip()
        raise wire.WireError("Не удалось создать сертификаты NetSwarm. " + (detail.splitlines()[-1] if detail else "")) from error


def initialize(output, host, port, definitions):
    host = wire.relay_host(host)
    if not wire.valid_port(port) or not 1 <= len(definitions) <= MAX_AGENTS:
        raise wire.WireError("Укажи порт от 1 до 65535 и от одного до 128 агентов.")
    agents = {}
    for definition in definitions:
        identity, separator, address = definition.partition("=")
        ipv4, colon, port_value = address.rpartition(":")
        if not (separator and colon and port_value.isascii() and port_value.isdecimal() and len(port_value) <= 5
                and wire.valid_id(identity)) or identity == OBSERVER or identity in agents:
            raise wire.WireError("Используй уникальные записи вида pc-a=192.168.1.20:18080. Имя mac зарезервировано.")
        target, target_port = wire.peer_target({"host": ipv4, "port": int(port_value)})
        if (target, target_port) in agents.values():
            raise wire.WireError("У каждого агента должен быть свой адрес тестовой службы.")
        agents[identity] = (target, target_port)

    output = output.expanduser().resolve()
    if output.exists():
        raise wire.WireError("Выбери новый каталог для профилей.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="netswarm-certs-", dir=output.parent) as temporary:
        folder = Path(temporary)
        make_certificates(folder, host)
        ca = (folder / "ca.pem").read_text(encoding="ascii")
        output.mkdir(mode=0o700)
        profiles = output / "profiles"
        profiles.mkdir(mode=0o700)
        registry = {}
        for identity in [*agents, OBSERVER]:
            role = "observer" if identity == OBSERVER else "agent"
            token = secrets.token_urlsafe(32)
            registry[identity] = {"role": role, "token_hash": token_hash(token)}
            profile = {"v": wire.VERSION, "id": identity, "role": role, "host": host, "port": port, "ca": ca, "token": token}
            if role == "agent":
                profile["peers"] = {name: {"host": peer_host, "port": peer_port} for name, (peer_host, peer_port) in agents.items()
                                    if name != identity}
            save_profile(profiles / (identity + ".json"), profile)
        private_file(output / "relay.key", (folder / "relay.key").read_bytes())
        private_file(output / "relay.pem", (folder / "relay.pem").read_bytes())
        save_profile(output / "relay.json", {"v": wire.VERSION, "port": port, "clients": registry})


def event_row(row):
    return {**json.loads(row[3]), "seq": row[0], "source": row[1], "received_at": row[2]}


class Relay:
    def __init__(self, database, registry):
        self.database = database
        self.registry = registry
        self.agents = sorted(name for name, entry in registry.items() if entry["role"] == "agent")
        with closing(self.open()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO metadata VALUES ('epoch', ?)", (uuid4().hex,))
            self.epoch, = db.execute("SELECT value FROM metadata WHERE key='epoch'").fetchone()

    def open(self):
        return sqlite3.connect(self.database, timeout=2)

    def authenticate(self, request):
        identity, token = request.get("id"), request.get("token")
        if not wire.valid_id(identity) or not wire.valid_id(token, wire.TOKEN):
            return None
        registered = self.registry.get(identity)
        expected = registered["token_hash"] if registered else "0" * 64
        verified = hmac.compare_digest(token_hash(token), expected)
        return registered["role"] if registered and verified else None

    def handle(self, request):
        try:
            if type(request.get("v")) is not int or request["v"] != wire.VERSION:
                return self.error("version")
            role = self.authenticate(request)
            operation = request.get("op")
            if role == "observer" and operation == "observe":
                return self.observe()
            if role == "agent" and operation == "exchange":
                return self.exchange(request["id"], request)
            return self.error("auth")
        except (wire.WireError, KeyError, TypeError):
            return self.error("format")
        except sqlite3.Error as error:
            print(f"NetSwarm relay: {error}", file=sys.stderr)
            return self.error("storage")

    @staticmethod
    def error(code):
        return {"v": wire.VERSION, "ok": False, "error": code}

    def exchange(self, source, request):
        after, epoch, outgoing = request.get("after"), request.get("epoch"), request.get("events")
        if (not wire.whole(after) or (epoch is not None and not wire.valid_id(epoch, wire.HEX_ID))
                or not isinstance(outgoing, list) or len(outgoing) > wire.MAX_BATCH):
            raise wire.WireError("Неверный пакет обмена.")
        after = after if epoch == self.epoch else 0
        events = [wire.validate_event(value) for value in outgoing]
        status = wire.snapshot(request["status"]) if request.get("status") is not None else None
        now = time.time()
        accepted, rejected = [], []
        with closing(self.open()) as db, db:
            if status is not None or events:
                db.execute("BEGIN IMMEDIATE")
            if status is not None:
                db.execute("""INSERT INTO states(agent, seen, heartbeat, pid, value) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(agent) DO UPDATE SET seen=excluded.seen, heartbeat=excluded.heartbeat,
                        pid=excluded.pid, value=excluded.value
                    WHERE states.heartbeat != excluded.heartbeat OR states.pid != excluded.pid""",
                           (source, now, status["heartbeat_at"], status["pid"], json.dumps(status)))
            for event in events:
                reason = self.store_event(db, source, event, now)
                if reason:
                    rejected.append({"event_id": event["event_id"], "reason": reason})
                else:
                    accepted.append(event["event_id"])
            if events:
                db.execute("DELETE FROM events WHERE seq <= (SELECT MAX(seq) FROM events) - ?", (EVENT_LIMIT,))
            rows = db.execute("""SELECT seq, source, received, value FROM events
                WHERE recipient = ? AND seq > ? AND (kind != 'check_request' OR occurred >= ?)
                ORDER BY seq LIMIT ?""", (source, after, now - wire.CHECK_TTL, wire.MAX_BATCH)).fetchall()
            online = [name for name, recent in db.execute("SELECT agent, value FROM states WHERE seen >= ?", (now - wire.PRESENCE_TTL,))
                      if name != source and name in self.agents and json.loads(recent)["lifecycle"] == "running"]
        return {"v": wire.VERSION, "ok": True, "epoch": self.epoch, "accepted": accepted, "rejected": rejected,
                "inbox": [event_row(row) for row in rows], "online": online}

    def store_event(self, db, source, event, now):
        recipient = event.get("to")
        kind, identifier = event["kind"], event["event_id"]
        prior = db.execute("SELECT value FROM events WHERE source = ? AND event_id = ?", (source, identifier)).fetchone()
        if prior:
            return None if json.loads(prior[0]) == event else "event_id_conflict"
        if recipient is not None and (recipient == source or recipient not in self.agents):
            return "unknown_recipient"
        if kind == "check_request" and event["at"] > now + 5:
            return "clock_ahead"
        if kind == "check_result":
            original = db.execute("SELECT 1 FROM events WHERE source = ? AND event_id = ? AND recipient = ? AND kind='check_request'",
                                  (recipient, event["request_id"], source)).fetchone()
            if not original:
                return "unknown_request"
            existing_result = db.execute("SELECT 1 FROM events WHERE source = ? AND recipient = ? AND request_id = ? AND kind='check_result'",
                                         (source, recipient, event["request_id"])).fetchone()
            if existing_result:
                return "duplicate_result"
        db.execute("""INSERT INTO events(source, event_id, recipient, kind, occurred, received, request_id, value)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (source, identifier, recipient, kind, event["at"], now,
                                               event.get("request_id"), json.dumps(event)))
        return None

    def observe(self):
        now = time.time()
        with closing(self.open()) as db:
            last_seen = {row[0]: (row[1], json.loads(row[2])) for row in db.execute("SELECT agent, seen, value FROM states")}
            rows = db.execute("SELECT seq, source, received, value FROM events ORDER BY seq DESC LIMIT 30").fetchall()
        records = []
        for name in self.agents:
            if name in last_seen:
                seen, latest = last_seen[name]
                records.append({"source": name, "connected": now - seen <= wire.PRESENCE_TTL,
                                "snapshot": {**latest, "schema": 1, "device": name, "heartbeat_at": seen,
                                             "heartbeat_ttl_s": wire.PRESENCE_TTL}})
            else:
                records.append({"source": name, "error": "Узел обмена ещё не получал состояние от этого агента."})
        return {"v": wire.VERSION, "ok": True, "records": records, "timeline": [event_row(row) for row in rows]}


class RelayServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"
    request_queue_size = 48

    def __init__(self, address, relay, context):
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.relay = relay
        self.context = context
        self.slots = BoundedSemaphore(32)
        super().__init__(address, RelayHandler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(wire.TIMEOUT)
            with self.server.context.wrap_socket(self.request, server_side=True) as channel:
                try:
                    request = wire.receive(channel)
                except wire.WireError:
                    wire.send(channel, Relay.error("format"))
                    return
                wire.send(channel, self.server.relay.handle(request))
        except (OSError, wire.WireError):
            pass


def serve(config, bind):
    config = config.expanduser().resolve()
    value = wire.read_config(config)
    registry = value.get("clients")
    if value.get("v") != wire.VERSION or not wire.valid_port(value.get("port")) or not isinstance(registry, dict):
        raise wire.WireError("Неверный серверный профиль NetSwarm.")
    if len(registry) > MAX_AGENTS + 1 or any(
        not wire.valid_id(name) or not isinstance(entry, dict) or entry.get("role") not in ("agent", "observer")
        or not wire.valid_id(entry.get("token_hash"), wire.TOKEN_HASH) for name, entry in registry.items()
    ):
        raise wire.WireError("Неверный список участников узла обмена.")
    address = str(ipaddress.ip_address(bind))
    context = wire.tls_context(server=True)
    context.load_cert_chain(config.parent / "relay.pem", config.parent / "relay.key")
    relay = Relay(config.parent / "relay.sqlite3", registry)
    with RelayServer((address, value["port"]), relay, context) as server:
        print(f"NetSwarm v{wire.VERSION} · {address} · TCP {value['port']}", flush=True)
        server.serve_forever()
