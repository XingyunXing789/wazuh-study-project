"""Lightweight 'encrypted' transport between agent and manager.

Real Wazuh encrypts agent-manager traffic with AES using per-agent keys
negotiated at enrollment (see src/shared/ in the reference repo). We stay
stdlib-only and learn the *pattern* instead:

    encode:  XOR with a SHA256 keystream -> HMAC-SHA256 tag -> length-prefix frame
    decode:  verify HMAC first -> XOR back

This is obfuscation + integrity, NOT real cryptography — the point is to
understand the framing: [4-byte length][8-byte nonce][16-byte HMAC][ciphertext].
"""
import hashlib
import hmac
import os
import struct

KEY = b"mini-wazuh-demo-key"  # shared key; real Wazuh hands out per-agent keys


def _keystream(length, nonce):
    stream = b""
    counter = 0
    while len(stream) < length:
        stream += hashlib.sha256(KEY + nonce + str(counter).encode()).digest()
        counter += 1
    return stream[:length]


def encode(plain):
    nonce = os.urandom(8)
    cipher = bytes(p ^ k for p, k in zip(plain, _keystream(len(plain), nonce)))
    tag = hmac.new(KEY, nonce + cipher, hashlib.sha256).digest()[:16]
    return struct.pack(">I", len(cipher)) + nonce + tag + cipher


def decode(blob):
    (length,) = struct.unpack(">I", blob[:4])
    nonce, tag, cipher = blob[4:12], blob[12:28], blob[28:28 + length]
    expected = hmac.new(KEY, nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        raise ValueError("protocol: HMAC verification failed (tampered message?)")
    return bytes(c ^ k for c, k in zip(cipher, _keystream(length, nonce)))


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("protocol: connection closed mid-message")
        buf += chunk
    return buf


def send(sock, plain):
    """Encode a plaintext bytes object and push it over the socket."""
    sock.sendall(encode(plain))


def recv(sock):
    """Read one framed message and return the decrypted plaintext bytes."""
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    rest = _recv_exact(sock, 24 + length)  # nonce(8) + tag(16) + cipher
    return decode(header + rest)  # decode expects the full blob incl. header
