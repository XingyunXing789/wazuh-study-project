"""Syscheck: file integrity monitoring (FIM).

Real code: src/syscheckd/ — watches files/registries, hashes them and
reports who/what/when changed. Here we hash files with SHA256 and
detect added / modified / deleted files between two scans.
"""
import hashlib
import os


def sha256_of(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


class SyscheckScanner:
    def __init__(self, watch_dir):
        self.watch_dir = os.path.abspath(watch_dir)
        os.makedirs(self.watch_dir, exist_ok=True)
        self.last_state = {}     # {relative_path: sha256}

    def scan(self):
        """Scan watch_dir, return events for changes since last scan."""
        events = []
        current = {}
        for root, _dirs, files in os.walk(self.watch_dir):
            for name in files:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, self.watch_dir)
                try:
                    current[rel] = sha256_of(full)
                except OSError:
                    continue

        for rel, digest in current.items():
            if rel not in self.last_state:
                events.append({"action": "added", "file": rel, "sha256": digest})
            elif self.last_state[rel] != digest:
                events.append({"action": "modified", "file": rel, "sha256": digest})

        for rel, _digest in self.last_state.items():
            if rel not in current:
                events.append({"action": "deleted", "file": rel, "sha256": None})

        self.last_state = current
        return events
