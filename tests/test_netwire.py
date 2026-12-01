from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest

import netwire
from peer_exchange import AgentExchange, Outbox, event
from wire_relay import Relay, token_hash


class FragmentedConnection:
    def __init__(self, frame):
        self.frame = bytearray(frame)

    def settimeout(self, _):
        pass

    def recv(self, size):
        size = min(size, 2)
        chunk = self.frame[:size]
        del self.frame[:size]
        return chunk


class FrameTests(unittest.TestCase):
    def test_reads_partial_header_and_utf8_body(self):
        message = {"v": 1, "message": "Проверка"}
        self.assertEqual(netwire.receive(FragmentedConnection(netwire.encode(message))), message)

    def test_rejects_oversized_and_ambiguous_frames(self):
        with self.assertRaises(netwire.WireError):
            netwire.receive(FragmentedConnection(netwire.HEADER.pack(netwire.MAX_FRAME + 1)))
        with self.assertRaises(netwire.WireError):
            netwire.decode(b'{"id":"pc-a","id":"pc-b"}')


class RelayTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.keys = {"pc-a": "a" * 43, "pc-b": "b" * 43, "pc-c": "c" * 43, "mac": "m" * 43}
        self.registry = {name: {"role": "observer" if name == "mac" else "agent", "token_hash": token_hash(key)}
                         for name, key in self.keys.items()}
        self.relay = Relay(self.folder / "relay.sqlite3", self.registry)

    def poll(self, source, events=(), **overrides):
        request = {"v": 1, "op": "exchange", "token": self.keys[source], "id": source, "events": list(events),
                   "epoch": self.relay.epoch, "after": 0, **overrides}
        return self.relay.handle(request)

    def test_delivery_is_addressed_retries_are_idempotent_and_reply_is_bound_to_request(self):
        request = event("check_request", to="pc-b")
        answer = event("check_result", to="pc-a", request_id=request["event_id"], outcome="unreachable")
        for _ in range(2):
            self.assertEqual(self.poll("pc-a", [request])["accepted"], [request["event_id"]])
        delivered, = self.poll("pc-b")["inbox"]
        self.assertEqual(delivered["source"], "pc-a")
        self.assertEqual(self.poll("pc-b", after=delivered["seq"])["inbox"], [])
        self.assertEqual(self.poll("pc-c", [answer])["rejected"][0]["reason"], "unknown_request")
        self.assertEqual(self.poll("pc-b", [answer])["accepted"], [answer["event_id"]])
        self.assertEqual(self.poll("pc-a")["inbox"][0]["outcome"], "unreachable")
        self.assertEqual(len(self.relay.observe()["timeline"]), 2)

    def test_expired_requests_stay_in_history_and_are_not_delivered(self):
        expired = event("check_request", to="pc-b", at=time.time() - netwire.CHECK_TTL - 1)
        self.assertEqual(self.poll("pc-a", [expired])["accepted"], [expired["event_id"]])
        self.assertEqual(self.poll("pc-b")["inbox"], [])
        self.assertEqual(self.relay.observe()["timeline"][0]["event_id"], expired["event_id"])

    def test_roles_and_fixed_message_shape(self):
        self.assertEqual(self.poll("mac")["error"], "auth")
        self.assertEqual(self.poll("pc-a", token=self.keys["pc-b"])["error"], "auth")
        self.assertEqual(self.poll("pc-a", op="observe")["error"], "auth")
        unexpectedly_addressed = event("check_request", to="pc-b", address="127.0.0.1")
        self.assertEqual(self.poll("pc-a", [unexpectedly_addressed])["error"], "format")
        self.assertEqual(self.relay.observe()["timeline"], [])

    def test_retransmitting_an_old_heartbeat_does_not_make_the_agent_fresh(self):
        status = {"lifecycle": "running", "pid": 123, "starts": 1, "heartbeat_at": 10, "target": "127.0.0.1:8080"}
        self.assertTrue(self.poll("pc-a", status=status)["ok"])
        with closing(self.relay.open()) as db, db:
            db.execute("UPDATE states SET seen = 10 WHERE agent='pc-a'")
        self.assertTrue(self.poll("pc-a", status=status)["ok"])
        first = self.relay.observe()["records"][0]
        self.assertFalse(first["connected"])
        self.assertEqual(first["snapshot"]["heartbeat_at"], 10)

    def test_result_and_checkpoint_survive_process_restart(self):
        path = self.folder / "agent.sqlite3"
        outbox = Outbox(path)
        report = event("check_result", to="pc-a", request_id="a" * 32, outcome="reachable")
        outbox.checked(self.relay.epoch, 12, report)
        recovered = Outbox(path)
        self.assertEqual(recovered.pending(), (self.relay.epoch, 12, [report]))
        recovered.acknowledge([report["event_id"]])
        self.assertEqual(recovered.pending(), (self.relay.epoch, 12, []))

    def test_peer_check_only_uses_address_in_the_local_profile(self):
        agent = AgentExchange.__new__(AgentExchange)
        agent.profile = netwire.Profile("pc-b", "agent", "relay", 18765, "x" * 43, "", {"pc-a": ("192.168.2.20", 18080)})
        agent.next_probe = {}
        agent.log = lambda *_, **__: None
        agent.closing = Event()
        seen = []

        def probe(host, port):
            seen.append((host, port))
            return {"ok": True, "measured": True}

        agent.probe = probe
        request = event("check_request", to="pc-b")
        self.assertEqual(agent.check("pc-c", request)["outcome"], "unknown")
        self.assertEqual(agent.check("pc-a", request)["outcome"], "reachable")
        self.assertEqual(agent.check("pc-a", request)["outcome"], "rate_limited")
        self.assertEqual(seen, [("192.168.2.20", 18080)])


if __name__ == "__main__":
    unittest.main()
