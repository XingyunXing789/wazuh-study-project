"""Syscheck: file integrity monitoring (FIM).

Real code: src/syscheckd/ — watches files/registries, hashes them and
reports who/what/when changed.

New in v2:
  - each entry also reports size and mtime (like real FIM attributes)
  - ignore_patterns: fnmatch-style globs, like real <ignore> entries in
    ossec.conf (e.g. "*.log", "*/temp/*")
  - multiple watched directories
"""
import fnmatch
import hashlib
import os


def sha256_of(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


class SyscheckScanner:
    def __init__(self, watch_dirs, ignore_patterns=None):
        self.watch_dirs = [os.path.abspath(d) for d in watch_dirs]
        for d in self.watch_dirs:
            os.makedirs(d, exist_ok=True)
        self.ignore_patterns = ignore_patterns or []
        self.last_state = {}     # {abs_path: {"sha256":..., "size":..., "mtime":...}}

    def _ignored(self, full_path):
        norm = full_path.replace("\\", "/")
        for pattern in self.ignore_patterns:
            if fnmatch.fnmatch(os.path.basename(full_path), pattern):
                return True
            if fnmatch.fnmatch(norm, pattern.replace("\\", "/")):
                return True
        return False

    def scan(self):
        """Scan watch_dirs, return events for changes since last scan."""
        events = []
        current = {}
        for watch_dir in self.watch_dirs:
            for root, _dirs, files in os.walk(watch_dir):
                for name in files:
                    full = os.path.join(root, name)
                    if self._ignored(full):
                        continue
                    try:
                        stat = os.stat(full)
                        info = {"sha256": sha256_of(full),
                                "size": stat.st_size,
                                "mtime": int(stat.st_mtime)}
                    except OSError:
                        continue
                    current[full] = info
                    rel = os.path.relpath(full, watch_dir)
                    prev = self.last_state.get(full)
                    if prev is None:
                        events.append({"action": "added", "file": rel, **info})
                    elif prev != info:
                        events.append({"action": "modified", "file": rel, **info})

        for full in self.last_state:
            if full not in current:
                events.append({"action": "deleted", "file": full,
                               "sha256": None, "size": None, "mtime": None})

        self.last_state = current
        return events
