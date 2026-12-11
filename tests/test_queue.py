"""Tests for the bounded event queue (drop-oldest overflow policy)."""
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mini_wazuh.manager.queue import EventQueue


def _wait_until(predicate, timeout=2.0, step=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return False


class TestEventQueue(unittest.TestCase):
    def test_delivers_in_order(self):
        tmp = tempfile.mkdtemp(prefix="mw_q_")
        seen = []
        q = EventQueue(on_event=seen.append, maxsize=100)
        for i in range(50):
            q.submit({"n": i})
        self.assertTrue(_wait_until(lambda: len(seen) == 50))
        self.assertEqual([e["n"] for e in seen], list(range(50)))
        self.assertEqual(q.dropped, 0)

    def test_overflow_drops_oldest_and_counts(self):
        gate = threading.Event()
        seen = []
        q = EventQueue(on_event=lambda e: (gate.wait(), seen.append(e)),
                       maxsize=5)
        for i in range(20):
            q.submit({"n": i})          # worker blocked on first item
        q.stop()                         # unblock, let it drain
        gate.set()
        self.assertTrue(_wait_until(lambda: len(seen) == 5))
        # oldest 15 were dropped: we keep items 15..19
        self.assertEqual(q.dropped, 15)
        self.assertEqual([e["n"] for e in seen], [15, 16, 17, 18, 19])

    def test_depth_reflects_backlog(self):
        gate = threading.Event()
        q = EventQueue(on_event=lambda e: gate.wait(0.2), maxsize=10)
        for i in range(4):
            q.submit({"n": i})
        self.assertTrue(_wait_until(lambda: q.depth() <= 3))
        q.stop()

    def test_consumer_error_does_not_kill_worker(self):
        seen = []
        q = EventQueue(on_event=self._boom_factory(seen), maxsize=10)
        q.submit({"bad": True})
        q.submit({"good": 1})
        self.assertTrue(_wait_until(lambda: len(seen) == 1))
        self.assertEqual(seen[0]["good"], 1)
        q.stop()

    @staticmethod
    def _boom_factory(seen):
        def consume(event):
            if event.get("bad"):
                raise ValueError("boom")
            seen.append(event)
        return consume


if __name__ == "__main__":
    unittest.main()
