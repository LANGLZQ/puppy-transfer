"""加密传输（纯标准库）：X25519 密钥交换 + SHAKE-256 流加密 + HMAC 认证。

学 LocalSend 的 TLS 思路，但不依赖第三方库/证书工具：
- 每台设备有持久身份密钥，指纹 = 公钥 SHA-256 前 16 位十六进制，
  可在界面核对、收藏信任（防主动中间人）；
- 每次连接用临时密钥做前向保密，文件内容与文字都加密，
  同一 Wi-Fi 下别人抓包只能看到密文（防窃听）；
- 每帧 Encrypt-then-MAC（HMAC-SHA256），篡改会被发现并断开。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
from pathlib import Path

_P = 2 ** 255 - 19
_A24 = 121665
MAX_FRAME = 2 * 1024 * 1024
AVATARS = ["🐶", "🐱", "🦊", "🐰", "🐼", "🦁", "🐯", "🐸",
           "🐵", "🦉", "🐢", "🦄", "🐙", "🦋", "🐳", "🦜"]


def x25519(private: bytes, u: int = 9) -> bytes:
    """RFC 7748 X25519。private 32 字节，u 为对方公钥整数（默认基点）。"""
    k = bytearray(private)
    if len(k) != 32:
        raise ValueError("X25519 私钥必须是 32 字节")
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def _pub_int(pub: bytes) -> int:
    return int.from_bytes(pub, "little") & ((1 << 255) - 1)


def shared_secret(private: bytes, peer_pub: bytes) -> bytes:
    secret = x25519(private, _pub_int(peer_pub))
    if secret == b"\x00" * 32:
        raise ValueError("对方公钥无效")
    return secret


def hkdf(secret: bytes, info: bytes, length: int = 32,
         salt: bytes = b"puppy-transfer") -> bytes:
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def fingerprint_of(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def avatar_of(fingerprint: str) -> str:
    return AVATARS[int(fingerprint[:2], 16) % len(AVATARS)] if fingerprint \
        else "🐶"


def pretty_fingerprint(fingerprint: str) -> str:
    return "-".join(fingerprint[i:i + 4]
                    for i in range(0, len(fingerprint), 4))


class Identity:
    """设备身份：持久私钥 + 公钥指纹 + 头像。"""

    def __init__(self, private: bytes | None = None):
        self.private = private or secrets.token_bytes(32)
        self.public = x25519(self.private)
        self.fingerprint = fingerprint_of(self.public)
        self.avatar = avatar_of(self.fingerprint)


def default_identity_path() -> Path:
    return Path.home() / ".puppy-transfer" / "identity.json"


def load_or_create_identity(path: Path | None = None) -> Identity:
    path = Path(path) if path else default_identity_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Identity(bytes.fromhex(data["private"]))
    except (OSError, ValueError, KeyError):
        pass
    identity = Identity()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(
            {"private": identity.private.hex()}), encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass
    return identity


def _keystream(enc_key: bytes, counter: int, length: int) -> bytes:
    return hashlib.shake_256(
        b"puppy-transfer-enc-v1" + enc_key
        + counter.to_bytes(8, "big")).digest(length)


def _xor(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    return (int.from_bytes(data, "big")
            ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


class SecureChannel:
    """加密帧通道：[4B 长度][密文][32B HMAC]，计数器每帧递增防重放。"""

    def __init__(self, sock, send_enc: bytes, send_mac: bytes,
                 recv_enc: bytes, recv_mac: bytes):
        self.sock = sock
        self._send_enc, self._send_mac = send_enc, send_mac
        self._recv_enc, self._recv_mac = recv_enc, recv_mac
        self._send_ctr = 0
        self._recv_ctr = 0
        self._buffer = bytearray()

    def send_frame(self, data: bytes) -> None:
        if len(data) > MAX_FRAME:
            raise ValueError("帧太大")
        cipher = _xor(data, _keystream(self._send_enc, self._send_ctr,
                                        len(data)))
        tag = hmac.new(self._send_mac,
                       self._send_ctr.to_bytes(8, "big")
                       + struct.pack(">I", len(cipher)) + cipher,
                       hashlib.sha256).digest()
        self._send_ctr += 1
        self.sock.sendall(struct.pack(">I", len(cipher)) + cipher + tag)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buffer) < n:
            chunk = self.sock.recv(256 * 1024)
            if not chunk:
                raise ConnectionError("对方断开了连接")
            self._buffer += chunk
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def recv_frame(self) -> bytes:
        (length,) = struct.unpack(">I", self._read_exact(4))
        if length > MAX_FRAME:
            raise ConnectionError("帧长度异常，已断开")
        cipher = self._read_exact(length)
        tag = self._read_exact(32)
        expect = hmac.new(self._recv_mac,
                          self._recv_ctr.to_bytes(8, "big")
                          + struct.pack(">I", length) + cipher,
                          hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise ConnectionError("加密校验失败（数据被篡改或对方不可信），已断开")
        plain = _xor(cipher, _keystream(self._recv_enc, self._recv_ctr,
                                         length))
        self._recv_ctr += 1
        return plain

    # 与明文通道相同的接口
    def send_json(self, obj: dict) -> None:
        self.send_frame(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def recv_json(self) -> dict:
        return json.loads(self.recv_frame().decode("utf-8"))

    def send_bytes(self, data: bytes) -> None:
        self.send_frame(data)

    def recv_bytes(self, n: int) -> bytes:
        """读恰好 n 字节（跨帧拼接，帧边界与请求大小无关）。"""
        out = bytearray()
        while len(out) < n:
            if not hasattr(self, "_plain_buf"):
                self._plain_buf = bytearray()
            if self._plain_buf:
                take = min(n - len(out), len(self._plain_buf))
                out += self._plain_buf[:take]
                del self._plain_buf[:take]
            else:
                self._plain_buf += self.recv_frame()
        return bytes(out)


def session_keys(shared: bytes, transcript: bytes, initiator: bool):
    """派生双向 enc/mac 四把钥匙。initiator=发送方。"""
    material = hkdf(shared, b"session:" + hashlib.sha256(transcript).digest(),
                    length=128)
    c2s_enc, c2s_mac, s2c_enc, s2c_mac = (
        material[i:i + 32] for i in range(0, 128, 32))
    if initiator:
        return c2s_enc, c2s_mac, s2c_enc, s2c_mac
    return s2c_enc, s2c_mac, c2s_enc, c2s_mac


def proof_tag(shared_static: bytes, role: bytes, transcript: bytes) -> str:
    key = hkdf(shared_static, b"proof:" + role)
    return hmac.new(key, transcript, hashlib.sha256).hexdigest()
