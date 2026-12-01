"""Значки трея по состоянию VPN (V4): из lanmap/tray.ico — tray-warn.ico (жёлтая точка) и tray-down.ico (красная).

Только стандартная библиотека: PNG внутри ICO разбирается и собирается заново (RGBA, 8 бит). Запуск:
    python tools/make_tray_icons.py
Готовые файлы лежат в git рядом с tray.ico — запускать нужно, только если сменился сам значок.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "lanmap"
COLORS = {"tray-warn.ico": (0xE8, 0xA3, 0x17), "tray-down.ico": (0xD9, 0x30, 0x25)}


def _chunks(data: bytes):
    pos = 8
    while pos < len(data):
        size, kind = struct.unpack(">I4s", data[pos:pos + 8])
        yield kind, data[pos + 8:pos + 8 + size]
        pos += 12 + size


def decode(png: bytes) -> tuple[int, int, list[bytearray]]:
    """PNG RGBA 8 бит → ширина, высота, строки пикселей (без фильтров)."""
    head = dict(_chunks(png))[b"IHDR"]
    width, height, depth, color = struct.unpack(">IIBB", head[:10])
    if (depth, color) != (8, 6):
        raise SystemExit("ожидается PNG RGBA 8 бит")
    raw = zlib.decompress(b"".join(body for kind, body in _chunks(png) if kind == b"IDAT"))
    stride, bpp = width * 4, 4
    rows, prev, pos = [], bytearray(stride), 0
    for _ in range(height):
        f, line = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1:
                line[i] = (line[i] + a) & 255
            elif f == 2:
                line[i] = (line[i] + b) & 255
            elif f == 3:
                line[i] = (line[i] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line
    return width, height, rows


def encode(width: int, height: int, rows: list[bytearray]) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + bytes(r) for r in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def dot(width: int, height: int, rows: list[bytearray], rgb) -> None:
    """Точка в правом нижнем углу (треть значка) с белой каймой; края сглажены."""
    r = width * 0.22
    cx, cy = width - r - 0.5, height - r - 0.5
    ring = max(1.0, width / 16)
    for y in range(height):
        for x in range(width):
            d = ((x + 0.5 - cx - 0.5) ** 2 + (y + 0.5 - cy - 0.5) ** 2) ** 0.5
            if d > r + ring + 0.5:
                continue
            color = rgb if d <= r else (255, 255, 255)
            cover = max(0.0, min(1.0, r + ring + 0.5 - d))
            i = x * 4
            px = rows[y]
            for k in range(3):
                px[i + k] = round(color[k] * cover + px[i + k] * (1 - cover))
            px[i + 3] = max(px[i + 3], round(255 * cover))


def make(src: bytes, rgb) -> bytes:
    count = struct.unpack("<HHH", src[:6])[2]
    images = []
    for n in range(count):
        entry = struct.unpack("<BBBBHHII", src[6 + 16 * n:22 + 16 * n])
        width, height, rows = decode(src[entry[7]:entry[7] + entry[6]])
        dot(width, height, rows, rgb)
        images.append((entry, encode(width, height, rows)))
    out = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    body = b""
    for entry, png in images:
        out += struct.pack("<BBBBHHII", *entry[:6], len(png), offset + len(body))
        body += png
    return out + body


def main() -> None:
    src = (ROOT / "tray.ico").read_bytes()
    for name, rgb in COLORS.items():
        (ROOT / name).write_bytes(make(src, rgb))
        print("готово:", ROOT / name)


if __name__ == "__main__":
    main()
