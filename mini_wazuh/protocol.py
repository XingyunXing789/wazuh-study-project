"""Transport between agent and manager: AES-256-GCM (optional) or XOR+HMAC.

Real Wazuh encrypts agent-manager traffic with AES using per-agent keys
handed out at enrollment (src/os_auth/, src/shared/). We mirror that:

  * If the `cryptography` package is installed -> real AES-256-GCM
    (authenticated encryption: confidentiality + integrity together).
  * Otherwise -> stdlib XOR keystream + HMAC-SHA256 tag (learning mode).
    This is obfuscation, NOT real cryptography — keep it only for study.

Wire format (self-describing, so both modes can coexist on the wire):
  v1: [0x01][4-byte len][nonce 8][HMAC 16][cipher]
  v2: [0x02][4-byte len][nonce 12][AES-GCM ciphertext incl. 16-byte tag]

Keys are issued per agent at enrollment; the manager identifies an agent
by which key verifies the frame (see manager/remoted.py).
"""
import hashlib
import hmac
import os
import struct

try:  # optional dependency: real authenticated encryption
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_AES = True
except ImportError:  # pragma: no cover - depends on the environment
    AESGCM = None
    HAS_AES = False

KEY = b"mini-wazuh-demo-key"  # bootstrap key, only used for enrollment


def describe():
    """Human-readable transport description for startup banners."""
    if HAS_AES:
        return "AES-256-GCM (authenticated encryption)"
    return ("XOR+HMAC stdlib mode (install 'cryptography' for real AES)")


def _as_bytes(key):
    """Keys may arrive as str (hex from enrollment) or bytes — normalize."""
    return key.encode("utf-8") if isinstance(key, str) else key


def _aes_key(key):
    """AES-256 needs exactly 32 bytes: derive with SHA-256."""
    return hashlib.sha256(_as_bytes(key)).digest()


def _keystream(length, nonce, key):
    stream = b""
    counter = 0
    while len(stream) < length:
        stream += hashlib.sha256(_as_bytes(key) + nonce
                                 + str(counter).encode()).digest()
        counter += 1
    return stream[:length]


def _encode_xor(plain, key):
    nonce = os.urandom(8)
    cipher = bytes(p ^ k for p, k in zip(plain, _keystream(len(plain),
                                                           nonce, key)))
    tag = hmac.new(_as_bytes(key), nonce + cipher,
                   hashlib.sha256).digest()[:16]
    return b"\x01" + struct.pack(">I", len(cipher)) + nonce + tag + cipher


def _encode_aes(plain, key):
    nonce = os.urandom(12)
    cipher = AESGCM(_aes_key(key)).encrypt(nonce, plain, None)
    return b"\x02" + struct.pack(">I", len(cipher)) + nonce + cipher


def encode(plain, key=KEY, mode=None):
    """Encode one message. mode: None (auto) | 'aes' | 'xor'."""
    chosen = mode or ("aes" if HAS_AES else "xor")
    if chosen == "aes":
        if not HAS_AES:
            raise ValueError("protocol: AES requested but the 'cryptography' "
                             "package is not installed")
        return _encode_aes(plain, key)
    return _encode_xor(plain, key)


def decode(blob, key=KEY):
    """Decode one framed message; the version byte chooses the algorithm."""
    version = blob[0:1]
    (length,) = struct.unpack(">I", blob[1:5])
    if version == b"\x02":
        if not HAS_AES:
            raise ValueError("protocol: received an AES frame but the "
                             "'cryptography' package is not installed")
        nonce, cipher = blob[5:17], blob[17:17 + length]
        return AESGCM(_aes_key(key)).decrypt(nonce, cipher, None)
    if version == b"\x01":
        nonce, tag, cipher = blob[5:13], blob[13:29], blob[29:29 + length]
        expected = hmac.new(_as_bytes(key), nonce + cipher,
                            hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("protocol: HMAC verification failed "
                             "(wrong key or tampered message)")
        return bytes(c ^ k for c, k in
                     zip(cipher, _keystream(length, nonce, key)))
    raise ValueError(f"protocol: unknown frame version {version!r}")


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("protocol: connection closed mid-message")
        buf += chunk
    return buf


def _recv_frame(sock):
    """Read one complete frame (version byte + length + payload)."""
    head = _recv_exact(sock, 5)
    version = head[0:1]
    (length,) = struct.unpack(">I", head[1:5])
    if version == b"\x02":
        rest = _recv_exact(sock, 12 + length)
    elif version == b"\x01":
        rest = _recv_exact(sock, 24 + length)
    else:
        raise ValueError(f"protocol: unknown frame version {version!r}")
    return head + rest


def send(sock, plain, key=KEY):
    """Encode a plaintext bytes object with `key` and push it over the socket."""
    sock.sendall(encode(plain, key))


def recv(sock, key=KEY):
    """Read one framed message and return the decrypted plaintext bytes."""
    return decode(_recv_frame(sock), key)


def recv_with_keys(sock, keys):
    """Read one frame, try every known key; returns (plain, matching_key).

    This is how the manager identifies agents: only the holder of the
    correct key can produce a valid tag. Raises ValueError when no key
    matches (unknown agent or tampered traffic).
    """
    blob = _recv_frame(sock)
    for key in keys:
        try:
            return decode(blob, key), key
        except Exception:  # ValueError (v1) or InvalidTag (AES-GCM v2)
            continue
    raise ValueError("protocol: message did not match any known key "
                     "(unknown agent?)")
