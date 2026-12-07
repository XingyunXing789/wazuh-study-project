"""'Encrypted' transport between agent and manager, with per-agent keys.

Real Wazuh encrypts agent-manager traffic with AES using keys handed out
at enrollment by wazuh-authd (src/os_auth/). We stay stdlib-only and
learn the *pattern* instead:

    frame:  [4-byte length][8-byte nonce][16-byte HMAC-SHA256][ciphertext]
    cipher: XOR with a SHA256 keystream (obfuscation, NOT real crypto)
    keys:   each agent gets its own key at enrollment; the manager tries
            all known keys to identify who is talking (like the real
            remoted does with agent keys).

This is obfuscation + integrity + identity, NOT real cryptography — see
README "Ideas for your own improvements" for the AES next step.
"""
import hashlib
import hmac
import os
import struct

KEY = b"mini-wazuh-demo-key"  # bootstrap key, only used for enrollment


def _as_bytes(key):
    """Keys may arrive as str (hex from enrollment) or bytes — normalize."""
    return key.encode("utf-8") if isinstance(key, str) else key


def _keystream(length, nonce, key):
    stream = b""
    counter = 0
    while len(stream) < length:
        stream += hashlib.sha256(key + nonce + str(counter).encode()).digest()
        counter += 1
    return stream[:length]


def encode(plain, key=KEY):
    key = _as_bytes(key)
    nonce = os.urandom(8)
    cipher = bytes(p ^ k for p, k in zip(plain, _keystream(len(plain), nonce, key)))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    return struct.pack(">I", len(cipher)) + nonce + tag + cipher


def decode(blob, key=KEY):
    key = _as_bytes(key)
    (length,) = struct.unpack(">I", blob[:4])
    nonce, tag, cipher = blob[4:12], blob[12:28], blob[28:28 + length]
    expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        raise ValueError("protocol: HMAC verification failed "
                         "(wrong key or tampered message)")
    return bytes(c ^ k for c, k in zip(cipher, _keystream(length, nonce, key)))


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("protocol: connection closed mid-message")
        buf += chunk
    return buf


def send(sock, plain, key=KEY):
    """Encode a plaintext bytes object with `key` and push it over the socket."""
    sock.sendall(encode(plain, key))


def recv(sock, key=KEY):
    """Read one framed message and return the decrypted plaintext bytes."""
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    rest = _recv_exact(sock, 24 + length)  # nonce(8) + tag(16) + cipher
    return decode(header + rest, key)      # decode expects the full blob


def recv_with_keys(sock, keys):
    """Read one frame, try every known key; returns (plain, matching_key).

    This is how the manager identifies agents: only the holder of the
    correct key can produce a valid HMAC. Raises ValueError when no key
    matches (unknown agent or tampered traffic).
    """
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    blob = header + _recv_exact(sock, 24 + length)
    for key in keys:
        try:
            return decode(blob, key), key
        except ValueError:
            continue
    raise ValueError("protocol: message did not match any known key "
                     "(unknown agent?)")
