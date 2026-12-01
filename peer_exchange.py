"""Keep agent status and a durable message queue independent of local service checks."""

from contextlib import closing
import hashlib
import json
import sqlite3
from threading import Event, Thread
import time
from uuid import NAMESPACE_URL, uuid4, uuid5

import netwire as wire


POLL_INTERVAL = 2
QUEUE_LIMIT = 2048
PROBE_COOLDOWN = 5


class Outbox:
    def __init__(self, path):
        self.path = path
        with closing(self.open()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS outgoing (id TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS checkpoint (slot INTEGER PRIMARY KEY, epoch TEXT, cursor INTEGER NOT NULL);
                INSERT OR IGNORE INTO checkpoint VALUES (1, NULL, 0);
            """)

    def open(self):
        return sqlite3.connect(self.path, timeout=0.4)

    def enqueue(self, events):
        with closing(self.open()) as db, db:
            return self.store(db, events)

    @staticmethod
    def store(db, events):
        db.executemany("INSERT OR IGNORE INTO outgoing VALUES (?, ?)",
                       ((row["event_id"], json.dumps(row)) for row in events))
        excess, = db.execute("SELECT MAX(COUNT(*) - ?, 0) FROM outgoing", (QUEUE_LIMIT,)).fetchone()
        if excess:
            db.execute("DELETE FROM outgoing WHERE rowid IN (SELECT rowid FROM outgoing ORDER BY rowid LIMIT ?)", (excess,))
        return excess

    def pending(self):
        with closing(self.open()) as db:
            epoch, after = db.execute("SELECT epoch, cursor FROM checkpoint WHERE slot = 1").fetchone()
            events = [json.loads(value) for value, in db.execute("SELECT value FROM outgoing ORDER BY rowid LIMIT ?", (wire.MAX_BATCH,))]
        return epoch, after, events

    def acknowledge(self, ids):
        with closing(self.open()) as db, db:
            db.executemany("DELETE FROM outgoing WHERE id = ?", ((value,) for value in ids))

    def checked(self, epoch, seq, result=None):
        with closing(self.open()) as db, db:
            excess = self.store(db, [result]) if result is not None else 0
            db.execute("UPDATE checkpoint SET epoch = ?, cursor = ? WHERE slot = 1", (epoch, seq))
            return excess


def event(kind, **fields):
    return {"event_id": uuid4().hex, "kind": kind, "at": time.time(), **fields}


class AgentExchange:
    def __init__(self, profile, directory, probe, log):
        self.profile = profile
        self.client = wire.Client(profile)
        fingerprint = hashlib.sha256(profile.certificate.encode()).hexdigest()[:12]
        self.outbox = Outbox(directory / f"exchange-{profile.identity}-{fingerprint}.sqlite3")
        self.probe = probe
        self.log = log
        self.closing = Event()
        self.thread = Thread(target=self.run, name="NetSwarm exchange", daemon=True)
        self.status = None
        self.online_peers = set()
        self.health = None
        self.next_probe = {}
        self.connection = {"agent": profile.identity, "relay": profile.host, "status": "connecting"}

    def start(self):
        self.thread.start()

    def update(self, value):
        self.status = wire.snapshot(value)

    def close(self):
        self.closing.set()
        if self.thread.is_alive():
            self.thread.join(timeout=2)

    def record(self, kind, fields):
        if kind == "probe_health" and fields.get("measured") and self.health != fields["ok"]:
            self.health = fields["ok"]
            rows = [event("service_available" if self.health else "service_unavailable")]
            if not self.health and self.profile.peers:
                reachable = self.profile.peers.keys() & self.online_peers
                rows.append(event("check_request", to=min(reachable or self.profile.peers)))
        elif kind in wire.NOTICES and kind not in ("service_available", "service_unavailable"):
            rows = [event(kind)]
        else:
            return
        try:
            lost = self.outbox.enqueue(rows)
            if lost:
                self.log("exchange_queue_limit", removed=lost)
        except sqlite3.Error as error:
            self.log("exchange_storage_error", error=str(error))

    def check(self, source, message):
        if time.time() - message["at"] > wire.CHECK_TTL:
            return None
        target = self.profile.peers.get(source)
        if target is None:
            outcome = "unknown"
        elif time.monotonic() < self.next_probe.get(source, 0):
            outcome = "rate_limited"
        else:
            self.next_probe[source] = time.monotonic() + PROBE_COOLDOWN
            sample = self.probe(*target)
            outcome = ("reachable" if sample["ok"] else "unreachable") if sample["measured"] else "unknown"
        identifier = uuid5(NAMESPACE_URL, f"netswarm/v1/{source}/{message['event_id']}").hex
        if not self.closing.is_set():
            self.log("peer_check_performed", peer=source, request_id=message["event_id"], outcome=outcome)
        return event("check_result", event_id=identifier, to=source, request_id=message["event_id"], outcome=outcome)

    def poll(self, receive=True):
        epoch, after, events = self.outbox.pending()
        response = self.client.request("exchange", epoch=epoch, after=after, status=self.status, events=events)
        new_epoch = response["epoch"]
        if not wire.valid_id(new_epoch, wire.HEX_ID):
            raise wire.WireError("Неверный идентификатор узла обмена.")
        sent = {item["event_id"] for item in events}
        rejected = response["rejected"]
        ids = set(response["accepted"]) | {item["event_id"] for item in rejected}
        if ids != sent:
            raise wire.WireError("Узел обмена не подтвердил обработку пакета.")
        if ids:
            self.outbox.acknowledge(ids)
        if not receive:
            return
        for item in rejected:
            self.log("exchange_event_rejected", event_id=item["event_id"], reason=item["reason"])
        self.online_peers = set(response["online"]) & self.profile.peers.keys()
        cursor = after if epoch == new_epoch else 0
        if cursor == 0:
            self.outbox.checked(new_epoch, 0)
        for row in response["inbox"]:
            if self.closing.is_set():
                break
            source, seq = row["source"], row["seq"]
            message = wire.validate_event({key: value for key, value in row.items() if key not in ("source", "seq", "received_at")})
            if not wire.valid_id(source) or not wire.whole(seq, cursor + 1) or message.get("to") != self.profile.identity:
                raise wire.WireError("Получено сообщение с неверным адресатом или номером.")
            result = self.check(source, message) if message["kind"] == "check_request" else None
            lost = self.outbox.checked(new_epoch, seq, result)
            if lost:
                self.log("exchange_queue_limit", removed=lost)
            cursor = seq
            if message["kind"] == "check_result":
                self.log("peer_check_received", peer=source, request_id=message["request_id"], outcome=message["outcome"])

    def run(self):
        delay = POLL_INTERVAL
        previous = None
        while not self.closing.is_set():
            try:
                self.poll()
                status, error = "connected", None
                delay = POLL_INTERVAL
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as failure:
                status, error = "disconnected", str(failure)
                delay = min(delay * 2, 8)
            self.connection = {"agent": self.profile.identity, "relay": self.profile.host, "status": status, "error": error}
            if status != previous and not self.closing.is_set():
                self.log("exchange_" + status, error=error)
                previous = status
            self.closing.wait(delay)
        if previous == "connected" and self.status and self.status["lifecycle"] == "stopped":
            try:
                self.poll(receive=False)
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
                pass
