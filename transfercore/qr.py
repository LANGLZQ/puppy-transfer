"""二维码生成（纯标准库，Byte 模式 / 纠错等级 M / 版本 1-6）。

学 LocalSend/PairDrop 的扫码连接：手机扫码直接打开网页（含 PIN），
不用手打 IP。固定掩码 0（合法二维码，省去惩罚评分），
矩阵已与 segno 库逐格比对验证（见测试说明）。
"""
from __future__ import annotations

import struct
import zlib

# version -> (总码字, 每块纠错码字, 块数, 对齐图案中心)
_TABLE = {
    1: (26, 10, 1, []),
    2: (44, 16, 1, [6, 18]),
    3: (70, 26, 1, [6, 22]),
    4: (100, 18, 2, [6, 26]),
    5: (134, 24, 2, [6, 30]),
    6: (172, 16, 4, [6, 34]),
}

# GF(256) 表（本原多项式 0x11d）
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(n: int) -> list[int]:
    poly = [1]
    for i in range(n):
        poly = _poly_mul(poly, [1, _EXP[i]])
    return poly


def _poly_mul(p: list[int], q: list[int]) -> list[int]:
    out = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            out[i + j] ^= _gf_mul(a, b)
    return out


def _rs_ecc(data: bytes, n_ecc: int) -> bytes:
    gen = _rs_generator(n_ecc)
    rem = [0] * n_ecc
    for byte in data:
        factor = byte ^ rem.pop(0)
        rem.append(0)
        for i in range(n_ecc):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return bytes(rem)


def _data_codewords(payload: bytes, version: int) -> bytes:
    total, n_ecc, n_blocks, _ = _TABLE[version]
    capacity = total - n_ecc * n_blocks
    bits: list[int] = []

    def put(value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)                 # Byte 模式
    put(len(payload), 8)           # 长度（版本 1-9 为 8 位）
    for byte in payload:
        put(byte, 8)
    put(0, min(4, capacity * 8 - len(bits)))       # 终止符
    while len(bits) % 8:
        bits.append(0)
    pads = [0xEC, 0x11]
    i = 0
    while len(bits) < capacity * 8:
        put(pads[i % 2], 8)
        i += 1
    out = bytearray()
    for j in range(0, len(bits), 8):
        byte = 0
        for bit in bits[j:j + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def _interleave(data: bytes, version: int) -> bytes:
    total, n_ecc, n_blocks, _ = _TABLE[version]
    block_len = len(data) // n_blocks
    blocks = [data[i * block_len:(i + 1) * block_len]
              for i in range(n_blocks)]
    eccs = [_rs_ecc(block, n_ecc) for block in blocks]
    out = bytearray()
    for i in range(block_len):
        for block in blocks:
            out.append(block[i])
    for i in range(n_ecc):
        for ecc in eccs:
            out.append(ecc[i])
    return bytes(out)


def _format_bits(mask: int) -> int:
    # 纠错等级 M = 0b00；BCH(15,5) 生成多项式 0x537，掩码 0x5412
    data = (0b00 << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | (rem & 0x3FF)) ^ 0x5412


def qr_matrix(text: str) -> list[list[bool]]:
    """返回二维码矩阵（True=黑），不含静区。太长抛 ValueError。"""
    payload = text.encode("utf-8")
    version = None
    for v in sorted(_TABLE):
        total, n_ecc, n_blocks, _ = _TABLE[v]
        if len(payload) <= total - n_ecc * n_blocks - 2:
            version = v
            break
    if version is None:
        raise ValueError("内容太长，生成不了二维码")
    size = version * 4 + 17
    modules = [[False] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_mod(x, y, dark, reserve=True):
        if 0 <= x < size and 0 <= y < size:
            modules[y][x] = dark
            if reserve:
                reserved[y][x] = True

    # 定位图案 + 分隔符
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                dist = max(abs(dx), abs(dy))
                set_mod(cx + dx, cy + dy, dist != 2 and dist != 4)
    # 对齐图案
    centers = _TABLE[version][3]
    for cy in centers:
        for cx in centers:
            if reserved[cy][cx]:
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_mod(cx + dx, cy + dy,
                            max(abs(dx), abs(dy)) != 1)
    # 时序图案
    for i in range(size):
        if not reserved[6][i]:
            set_mod(i, 6, i % 2 == 0)
        if not reserved[i][6]:
            set_mod(6, i, i % 2 == 0)
    # 格式信息预留 + 暗模块
    for i in range(9):
        reserved[8][i] = reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = reserved[size - 1 - i][8] = True
    set_mod(8, size - 8, True)

    # 数据位（掩码 0：(行+列) 偶数翻转）
    codewords = _interleave(_data_codewords(payload, version), version)
    bits = []
    for byte in codewords:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    bits += [0] * 7  # 余数位（版本 1-6 均为 7）
    idx = 0
    upward = True
    x = size - 1
    while x > 0:
        if x == 6:
            x -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for y in rows:
            for dx in (0, -1):
                xx = x + dx
                if not reserved[y][xx]:
                    bit = bits[idx] if idx < len(bits) else 0
                    idx += 1
                    if (y + xx) % 2 == 0:
                        bit ^= 1
                    modules[y][xx] = bool(bit)
        upward = not upward
        x -= 2

    # 格式信息
    fmt = _format_bits(0)
    for i in range(15):
        bit = bool((fmt >> i) & 1)
        # 左上：先纵向（x=8）再横向（y=8）
        if i < 6:
            modules[i][8] = bit
        elif i == 6:
            modules[7][8] = bit
        elif i == 7:
            modules[8][8] = bit
        elif i == 8:
            modules[8][7] = bit
        else:
            modules[8][14 - i] = bit
        # 右上横向 / 左下纵向副本
        if i < 8:
            modules[8][size - 1 - i] = bit
        else:
            modules[size - 15 + i][8] = bit
    modules[size - 8][8] = True  # 暗模块
    return modules


def qr_ascii(text: str) -> str:
    """终端半块字符二维码（带静区）。"""
    matrix = qr_matrix(text)
    border = 2
    size = len(matrix) + border * 2

    def dark(x, y):
        x -= border
        y -= border
        return 0 <= x < len(matrix) and 0 <= y < len(matrix) \
            and matrix[y][x]

    lines = []
    for y in range(0, size, 2):
        line = ""
        for x in range(size):
            top, bottom = dark(x, y), dark(x, y + 1)
            line += "█" if top and bottom else "▀" if top else \
                "▄" if bottom else " "
        lines.append(line)
    return "\n".join(lines)


def qr_png_bytes(text: str, scale: int = 8, border: int = 4) -> bytes:
    """生成 PNG 字节（纯标准库 zlib 写 PNG）。"""
    matrix = qr_matrix(text)
    n = len(matrix)
    dim = (n + border * 2) * scale
    raw = bytearray()
    for y in range(dim):
        raw.append(0)
        my = y // scale - border
        for x in range(dim):
            mx = x // scale - border
            dark = 0 <= mx < n and 0 <= my < n and matrix[my][mx]
            raw.append(0 if dark else 255)

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + \
            struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", dim, dim, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw)))
            + chunk(b"IEND", b""))


def qr_ppm_bytes(text: str, scale: int = 6, border: int = 4) -> bytes:
    """PPM 字节，tkinter PhotoImage 可直接显示。"""
    matrix = qr_matrix(text)
    n = len(matrix)
    dim = (n + border * 2) * scale
    raw = bytearray()
    for y in range(dim):
        my = y // scale - border
        for x in range(dim):
            mx = x // scale - border
            dark = 0 <= mx < n and 0 <= my < n and matrix[my][mx]
            raw += b"\x00\x00\x00" if dark else b"\xff\xff\xff"
    return f"P6\n{dim} {dim}\n255\n".encode() + bytes(raw)
