"""Logcollector: read new lines from a log file (tail -f style).

Real code: src/logcollector/ — the agent daemon that reads OS and
application logs and forwards them to the manager.
"""
import os


class LogCollector:
    def __init__(self, log_path):
        self.log_path = log_path
        self.offset = 0          # how many bytes we already read
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        if not os.path.exists(self.log_path):
            open(self.log_path, "w", encoding="utf-8").close()

    def collect_new_lines(self):
        """Return list of new lines appended since the last call."""
        lines = []
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(self.offset)
            for line in f:
                line = line.strip()
                if line:
                    lines.append(line)
            self.offset = f.tell()
        return lines
