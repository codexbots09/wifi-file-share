"""
Minimal pure-Python QR Code SVG generator (Byte mode, ECC Level L, Versions 1-4).
Zero external dependencies. Supports strings up to 78 UTF-8 bytes (ideal for URLs).
"""

from __future__ import annotations

# GF(256) with primitive polynomial 0x11D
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
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _poly_mul(p: list[int], q: list[int]) -> list[int]:
    res = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            res[i + j] ^= _gf_mul(a, b)
    return res


def _rs_generator(degree: int) -> list[int]:
    g = [1]
    for i in range(degree):
        g = _poly_mul(g, [1, _EXP[i]])
    return g


def _rs_encode(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]


# Version specs for ECC Level L: (version, size, data_codewords, ec_codewords, alignment_centers)
_VERSION_SPECS = [
    (1, 21, 19, 7, []),
    (2, 25, 34, 10, [6, 18]),
    (3, 29, 55, 15, [6, 22]),
    (4, 33, 80, 20, [6, 26]),
]

# Precomputed BCH format info strings for ECC Level L (01) and masks 0..7
def _format_bits(mask: int) -> int:
    data = (0b01 << 3) | mask  # ECC L = 01
    v = data << 10
    gen = 0b10100110111
    for i in range(4, -1, -1):
        if v & (1 << (i + 10)):
            v ^= gen << i
    return ((data << 10) | v) ^ 0b101010000010010


def _choose_version(byte_len: int):
    # Byte mode overhead: 4 bits mode + 8 bits length = 12 bits; terminator <= 4 bits
    needed_bits = 4 + 8 + byte_len * 8
    needed_bytes = (needed_bits + 7) // 8
    for spec in _VERSION_SPECS:
        if needed_bytes <= spec[2]:
            return spec
    raise ValueError(f"Text too long for QR versions 1-4 ({byte_len} bytes)")


def _encode_data(raw: bytes, data_cw: int) -> list[int]:
    bits = []

    def push(val: int, count: int):
        for i in range(count - 1, -1, -1):
            bits.append((val >> i) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(raw), 8)
    for b in raw:
        push(b, 8)

    max_bits = data_cw * 8
    term = min(4, max_bits - len(bits))
    push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    cw = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        cw.append(val)

    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(cw) < data_cw:
        cw.append(pad_bytes[idx % 2])
        idx += 1
    return cw


def _build_matrix(raw: bytes):
    version, size, data_cw, ec_cw, align = _choose_version(len(raw))
    data = _encode_data(raw, data_cw)
    ec = _rs_encode(data, ec_cw)
    stream = data + ec
    bits = [(b >> i) & 1 for b in stream for i in range(7, -1, -1)]

    # Base matrix: None = free, True = dark, False = light
    grid = [[None] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: bool):
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val

    def place_finder(top: int, left: int):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)
                    grid[r][c] = dark
                else:
                    grid[r][c] = False

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        grid[6][i] = (i % 2 == 0)
        grid[i][6] = (i % 2 == 0)

    # Alignment patterns
    for r in align:
        for c in align:
            if grid[r][c] is not None:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) in (0, 2)
                    set_mod(r + dr, c + dc, dark)

    # Dark module
    grid[4 * version + 9][8] = True

    # Reserve format info areas
    for i in range(9):
        if grid[8][i] is None:
            grid[8][i] = False
        if grid[i][8] is None:
            grid[i][8] = False
    for i in range(8):
        if grid[8][size - 1 - i] is None:
            grid[8][size - 1 - i] = False
        if grid[size - 1 - i][8] is None:
            grid[size - 1 - i][8] = False

    # Place data bits in zig-zag columns
    bit_idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if grid[r][c] is None:
                    val = bool(bits[bit_idx]) if bit_idx < len(bits) else False
                    grid[r][c] = val
                    bit_idx += 1
        up = not up
        col -= 2

    # Mark reserved modules so mask only flips data modules
    reserved = [[False] * size for _ in range(size)]
    for r in range(size):
        for c in range(size):
            # Finder + separators
            if (r < 9 and c < 9) or (r < 9 and c >= size - 8) or (r >= size - 8 and c < 9):
                reserved[r][c] = True
            # Timing
            elif r == 6 or c == 6:
                reserved[r][c] = True
    for r in align:
        for c in align:
            if (r < 9 and c < 9) or (r < 9 and c >= size - 8) or (r >= size - 8 and c < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    reserved[r + dr][c + dc] = True

    def apply_format(m: list[list[bool]], mask_id: int):
        fmt = _format_bits(mask_id)
        for i in range(15):
            bit = bool((fmt >> i) & 1)
            # First copy
            if i < 6:
                m[i][8] = bit
            elif i < 8:
                m[i + 1][8] = bit
            else:
                m[8][14 - i] = bit
            # Second copy
            if i < 8:
                m[8][size - 1 - i] = bit
            else:
                m[size - 15 + i][8] = bit

    def penalty(m: list[list[bool]]) -> int:
        score = 0
        # Rule 1: runs of 5+
        for r in range(size):
            run = 1
            for c in range(1, size):
                if m[r][c] == m[r][c - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        for c in range(size):
            run = 1
            for r in range(1, size):
                if m[r][c] == m[r - 1][c]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        # Rule 2: 2x2 blocks
        for r in range(size - 1):
            for c in range(size - 1):
                v = m[r][c]
                if v == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                    score += 3
        return score

    mask_fns = [
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: (r // 2 + c // 3) % 2 == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
    ]

    best_score = 10**9
    best_grid = None
    for mask_id, fn in enumerate(mask_fns):
        cand = [
            [
                (not grid[r][c]) if (not reserved[r][c] and fn(r, c)) else bool(grid[r][c])
                for c in range(size)
            ]
            for r in range(size)
        ]
        apply_format(cand, mask_id)
        sc = penalty(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand
    return best_grid


def make_qr_svg(text: str, box_size: int = 220, border: int = 3) -> str:
    """Return a clean inline SVG string encoding `text` as a QR code."""
    raw = text.encode("utf-8")
    matrix = _build_matrix(raw)
    n = len(matrix)
    total = n + border * 2
    rects = []
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if dark:
                rects.append(f'<rect x="{c + border}" y="{r + border}" width="1" height="1"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{box_size}" height="{box_size}" shape-rendering="crispEdges">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<g fill="#0f172a">{"".join(rects)}</g>'
        f'</svg>'
    )


def make_qr_terminal(text: str, border: int = 2) -> str:
    """Return a compact half-block Unicode QR code ready to print in a dark terminal."""
    matrix = _build_matrix(text.encode("utf-8"))
    n = len(matrix)
    # Inverted: light border & light background modules so phone cameras scan dark modules cleanly
    padded: list[list[bool]] = []
    full = n + border * 2
    for _ in range(border):
        padded.append([False] * full)
    for row in matrix:
        padded.append([False] * border + list(row) + [False] * border)
    for _ in range(border):
        padded.append([False] * full)

    lines = []
    for r in range(0, len(padded), 2):
        top = padded[r]
        bot = padded[r + 1] if r + 1 < len(padded) else [False] * full
        chars = []
        for t_dark, b_dark in zip(top, bot):
            # Terminal is dark, so False (white paper) = filled block, True (black ink) = empty
            if not t_dark and not b_dark:
                chars.append("█")
            elif not t_dark and b_dark:
                chars.append("▀")
            elif t_dark and not b_dark:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("  " + "".join(chars))
    return "\n".join(lines)
