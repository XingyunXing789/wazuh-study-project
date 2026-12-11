"""Event queue: decouple reception speed from processing speed.

Real code: src/remoted/ pushes events into a queue; analysisd/engine
drains it at its own pace. That is what lets a manager survive bursts
from many agents: receiver threads never block on policy work.

Design:
  - bounded queue.Queue for a hard memory ceiling,
  - ONE worker thread runs the injected consumer (the pipeline),
  - overflow policy: drop the OLDEST backlog item (bounded memory, and
    heartbeats/logs are retry-able next cycle), never block receivers,
  - observable: depth() and dropped counter.

Educational simplification: real Wazuh uses an unbounded-ish queue with
multi-threaded analysisd; we choose drop-oldest because it is easy to
reason about and safe for our event types.
"""
import collections
import threading


class EventQueue:
    """Bounded FIFO with one worker thread and drop-oldest overflow."""

    def __init__(self, on_event, maxsize=1000):
        if on_event is None:
            raise ValueError("EventQueue needs a consumer callback")
        self._on_event = on_event
        self._capacity = maxsize
        self._q = collections.deque()
        self._cond = threading.Condition()
        self._closed = False
        self.dropped = 0
        self.processed = 0
        self._worker = threading.Thread(target=self._run, daemon=True)
        self._worker.start()

    # ---------- producer side (called by receiver threads) ----------
    def submit(self, event):
        """Enqueue one event; on overflow, drop the oldest instead of blocking."""
        with self._cond:
            if self._closed:
                return
            while len(self._q) >= self._capacity:
                self._q.popleft()
                self.dropped += 1
            self._q.append(event)
            self._cond.notify()

    def depth(self):
        with self._cond:
            return len(self._q)

    # ---------- consumer side (the single worker thread) ----------
    def _run(self):
        while True:
            with self._cond:
                while not self._q:
                    if self._closed:
                        return
                    self._cond.wait(timeout=1.0)
                event = self._q.popleft()
            try:
                self._on_event(event)
            except Exception as e:  # never let one bad event kill the worker
                print(f"[queue] consumer error ({e}) — event discarded")
            self.processed += 1

    def stop(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def stats(self):
        return {"depth": self.depth(), "capacity": self._capacity,
                "processed": self.processed, "dropped": self.dropped}
