#!/usr/bin/env python3
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Generates packaging/RenkuDrop.rdef with a crisp native Haiku HVIF vector icon:
# 3D glossy ocean-blue droplet/badge with concentric LAN wave arcs and transfer arrow.

import math
import pathlib
import struct


def enc_coord(v: float) -> bytes:
    iv = int(round(v))
    assert -32 <= iv <= 95, f"coord out of range: {v}"
    return bytes([iv + 32])


def enc_float24(val: float) -> bytes:
    if val == 0.0:
        return b"\x00\x00\x00"
    bits = struct.unpack(">I", struct.pack(">f", float(val)))[0]
    sign = (bits >> 31) & 1
    exp = ((bits >> 23) & 0xFF) - 127 + 32
    mant = (bits >> 6) & 0x1FFFF
    if exp <= 0:
        return b"\x00\x00\x00"
    if exp > 63:
        exp = 63
    v24 = (sign << 23) | (exp << 17) | mant
    return bytes([(v24 >> 16) & 0xFF, (v24 >> 8) & 0xFF, v24 & 0xFF])


def style_rgb(r: int, g: int, b: int) -> bytes:
    return bytes([0x03, r, g, b])


def style_rgba(r: int, g: int, b: int, a: int) -> bytes:
    return bytes([0x01, r, g, b, a])


def style_linear_grad(x1: float, y1: float, x2: float, y2: float, stops) -> bytes:
    # Linear gradient transformed from unit segment (-64,0)-(64,0)
    dx, dy = x2 - x1, y2 - y1
    sx, sy = dx / 128.0, dy / 128.0
    tx, ty = (x1 + x2) / 2.0, (y1 + y2) / 2.0
    # Affine matrix [a, b, c, d, tx, ty]
    mat = (sx, sy, -sy, sx, tx, ty)
    out = bytearray([0x02, 0x00, 0x06, len(stops)])
    for m in mat:
        out.extend(enc_float24(m))
    for off, (r, g, b) in stops:
        out.extend([off, r, g, b])
    return bytes(out)


def path_poly(pts, closed: bool = True) -> bytes:
    # Haiku FlatIconFormat.h: PATH_FLAG_CLOSED = 1<<1 (0x02), PATH_FLAG_NO_CURVES = 1<<3 (0x08)
    flags = 0x08 | (0x02 if closed else 0x00)
    out = bytearray([flags, len(pts)])
    for x, y in pts:
        out.extend(enc_coord(x))
        out.extend(enc_coord(y))
    return bytes(out)


def circle_pts(cx: float, cy: float, r: float, n: int = 20):
    return [
        (cx + r * math.cos(2 * math.pi * i / n), cy + r * math.sin(2 * math.pi * i / n))
        for i in range(n)
    ]


def droplet_pts(cx: float, cy: float, rx: float, ry: float):
    # Clean BeOS-style water droplet silhouette (pointed top, lush circular belly)
    pts = [(cx, cy - ry * 1.18)]
    # Right descending shoulder into round bottom belly
    for deg in range(-55, 236, 15):
        rad = math.radians(deg)
        x = cx + rx * math.cos(rad)
        y = (cy + ry * 0.22) + (rx * 0.96) * math.sin(rad)
        pts.append((x, y))
    return pts


def shape_fill(style_idx: int, path_indices) -> bytes:
    out = bytearray([0x0A, style_idx, len(path_indices)])
    out.extend(path_indices)
    out.append(0x00)  # no transformers
    return bytes(out)


def build_hvif() -> bytes:
    styles = [
        style_rgba(0, 0, 0, 72),  # 0: soft drop shadow
        style_rgb(15, 58, 128),  # 1: dark cobalt BeOS outline
        style_linear_grad(
            18,
            10,
            48,
            58,
            [(0, (92, 188, 255)), (255, (28, 102, 232))],
        ),  # 2: glossy ocean-blue droplet body
        style_rgba(255, 255, 255, 95),  # 3: top specular sheen
        style_rgb(255, 255, 255),  # 4: crisp white transfer arrow
        style_rgba(147, 215, 255, 220),  # 5: bright cyan outer LAN halo
        style_rgb(22, 78, 168),  # 6: subtle inner depth bevel
    ]

    paths = [
        # 0: drop shadow ellipse at base
        path_poly(
            [(34 + 19 * math.cos(2 * math.pi * i / 16), 57 + 4.5 * math.sin(2 * math.pi * i / 16)) for i in range(16)]
        ),
        # 1: outer droplet silhouette (dark BeOS border)
        path_poly(droplet_pts(32, 31, 21.5, 22.5)),
        # 2: inner droplet body (glossy blue gradient)
        path_poly(droplet_pts(32, 31.5, 19.2, 20.0)),
        # 3: upper-left specular gloss highlight
        path_poly([(26, 23), (30, 17), (33, 21), (27, 29), (22, 32), (21, 28)]),
        # 4: crisp white upward share arrow (shaft + chevron)
        path_poly(
            [
                (32, 22),
                (42, 33),
                (38, 33),
                (35, 30),
                (35, 45),
                (29, 45),
                (29, 30),
                (26, 33),
                (22, 33),
            ]
        ),
        # 5: subtle bottom transmission bar under arrow
        path_poly([(24, 47), (40, 47), (40, 50), (24, 50)]),
        # 6: outer cyan LAN wave pulse (left)
        path_poly([(10, 26), (13, 28), (11, 35), (13, 42), (10, 44), (7, 35)]),
        # 7: outer cyan LAN wave pulse (right)
        path_poly([(54, 26), (57, 35), (54, 44), (51, 42), (53, 35), (51, 28)]),
    ]

    shapes = [
        shape_fill(0, [0]),
        shape_fill(5, [6, 7]),
        shape_fill(1, [1]),
        shape_fill(2, [2]),
        shape_fill(3, [3]),
        shape_fill(4, [4, 5]),
    ]

    out = bytearray(b"ncif")
    out.append(len(styles))
    for st in styles:
        out.extend(st)
    out.append(len(paths))
    for p in paths:
        out.extend(p)
    out.append(len(shapes))
    for sh in shapes:
        out.extend(sh)
    return bytes(out)


def main() -> None:
    hvif = build_hvif()
    hex_str = hvif.hex().upper()
    chunks = [hex_str[i : i + 64] for i in range(0, len(hex_str), 64)]
    lines = "\n".join(f'\t$"{c}"' for c in chunks)
    rdef = f"""// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

resource app_signature "application/x-vnd.RenkuOS-Drop";
resource app_flags B_SINGLE_LAUNCH;
resource app_version {{
\tmajor  = 0,
\tmiddle = 1,
\tminor  = 3,
\tvariety = B_APPV_FINAL,
\tinternal = 0,
\tshort_info = "Drop",
\tlong_info = "Zero-Config LocalSend v2 LAN File & Text Sharing"
}};

resource vector_icon {{
{lines}
}};
"""
    root = pathlib.Path(__file__).resolve().parent.parent
    out_path = root / "packaging" / "RenkuDrop.rdef"
    out_path.write_text(rdef, encoding="utf-8")
    print(f"[OK] Wrote {out_path} ({len(hvif)} HVIF bytes)")


if __name__ == "__main__":
    main()
