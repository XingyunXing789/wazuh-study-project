"""Logcollector: read new lines from log files (tail -f style).

Real code: src/logcollector/ — the agent daemon that reads OS and
application logs and forwards them to the manager.

New in v2: supports multiple log files, keeping a separate read offset
per file, exactly like real logcollector keeps one "file" block per log.
"""
import os


class LogCollector:
    def __init__(self, log_files):
        self.log_files = [os.path.abspath(p) for p in log_files]
        self.offsets = {}        # {path: bytes already read}
        for path in self.log_files:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if not os.path.exists(path):
                open(path, "w", encoding="utf-8").close()
            self.offsets[path] = 0

    def collect_new_lines(self):
        """Return list of (path, line) for lines appended since last call."""
        collected = []
        for path in self.log_files:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self.offsets[path])
                    for line in f:
                        line = line.strip()
                        if line:
                            collected.append((path, line))
                    self.offsets[path] = f.tell()
            except FileNotFoundError:
                continue  # file removed at runtime; skip this cycle
        return collected
