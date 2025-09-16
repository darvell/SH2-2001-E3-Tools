#!/usr/bin/env python3
"""
Silent Hill 2 (Trial/E3) MES parser

Parses the message files under dumped_files/data/etc/message and emits plain
text scripts. The format and control codes are inferred from IDA's named
functions (dicSetStr/fontSetMes) and inspection of MES binaries.

High-level format (per file):
 - u16 count: number of messages
 - u16[count] offsets: start of each message, in 16-bit words, from file start
 - message payload: sequence of u16 codes

Message payload codes:
 - 0xFFFF prefix: control marker
     - followed by 0x8000 | x: end-of-message (x encodes mode; ignored here)
     - followed by other values (e.g., 0x9000, 0x0010, etc.): control; skip
 - 0xFFFD: newline (from dicSetStr for '\n' or "\\n")
 - 0xFFFE: space (space in normal mode)
 - 0x0000: space (space in "h"/latin mode)
 - 0x0001..0x005E: ASCII punctuation mapped as chr(code + 0x20)
 - 0x0020..0x007E: ASCII (direct)
 - Other values: language-/font-dependent glyph codes; for English these often
   match ASCII directly; for Japanese they are dictionary indices. We leave
   them undecoded by default, but provide a best-effort fallback:
     - If 0x3000 <= code <= 0x9FFF, treat as Unicode codepoint (rare here)
     - Else, emit a placeholder like «$XXXX» unless --raw is used.

This produces readable English output, and a structured placeholder output
for Japanese without crashing. You can later plug in a table to map codes
to SJIS/Unicode if discovered.
"""

from __future__ import annotations

import argparse
import pathlib
import struct
from typing import Dict, List, Tuple


def read_u16le(data: bytes, off: int) -> int:
    return struct.unpack_from('<H', data, off)[0]


def iter_u16(data: bytes, start: int, end: int):
    for off in range(start, end, 2):
        if off + 2 > len(data):
            break
        yield off, read_u16le(data, off)


def _build_sjis_inverse_map() -> Dict[int, bytes]:
    """Reconstruct the inverse of dicTransCode for SJIS ranges handled by math.

    dicTransCode maps certain SJIS lead ranges to contiguous code ranges using:
      code = base + (lead - baseLead) * 188 + (trail - adjust)
    where trail runs 0x40..0xFC excluding 0x7F, and adjust = 1 for trails >=0x80.

    We invert those to code->original SJIS bytes so we can decode to Unicode.
    Note: dicTransCode also has table-driven branches for leads 0x81..0x87,
    which we do not reconstruct here. Those will remain placeholders unless
    provided via an external table.
    """
    ranges = [
        # (base_code, base_lead)
        (0x02A0, 0x88),
        (0x0E35, 0x98),
        (0x1415, 0xE0),
        (0x1BED, 0xED),
        (0x1BD1, 0xFA),
    ]
    m: Dict[int, bytes] = {}
    stride = 188
    trails = [t for t in range(0x40, 0xFD) if t != 0x7F]
    for base, base_lead in ranges:
        # Limit to 32 leads per block (matches ranges in dicTransCode).
        for lead in range(base_lead, min(256, base_lead + 32)):
            lead_off = (lead - base_lead) * stride
            for t in trails:
                t_off = t - (1 if t >= 0x80 else 0)
                code = base + lead_off + t_off
                if code not in m:
                    m[code] = bytes([lead, t])
    return m


SJIS_INV = _build_sjis_inverse_map()


def _dic_code81(tr: int) -> int:
    # From dicCode81
    t = tr & 0xFF
    if t < 0x40 or t == 0x7F:
        return 0x7FFF
    if 0xAD <= t < 0xB8:
        return 0x7FFF
    if 0xC0 <= t < 0xC8:
        return 0x7FFF
    if 0xCF <= t < 0xDA:
        return 0x7FFF
    if 0xE9 <= t < 0xF0:
        return 0x7FFF
    if 0xF8 <= t < 0xFC:
        return 0x7FFF
    if t == 0x40:
        return 0xFFFE
    if t < 0x7F:
        return t + 0x009F
    if t < 0xAD:
        return t + 0x009E
    if t < 0xC0:
        return t + 0x0093
    if t < 0xCF:
        return t + 0x008B
    if t < 0xE9:
        return t + 0x0080
    if t < 0xF8:
        return t + 0x0079
    if t < 0xFD:
        # Rare special case, default in code goes to further checks.
        # Observed default: 0x0171
        return 0x0171
    return 0x7FFF


def _dic_code82(tr: int) -> int:
    # From dicCode82 (hiragana)
    t = tr & 0xFF
    if t < 0x4F:
        return 0x7FFF
    if t < 0x59:
        return t + 0x0123
    if t < 0x60:
        return 0x7FFF
    if t < 0x7A:
        return t + 0x011C
    if t < 0x81:
        return 0x7FFF
    if t < 0x9B:
        return t + 0x0115
    if t < 0x9F:
        return 0x7FFF
    if t < 0xF2:
        return t + 0x0111
    return 0x7FFF


def _dic_code83(tr: int) -> int:
    # From dicCode83 (katakana)
    t = tr & 0xFF
    if t < 0x40 or t == 0x7F:
        return 0x7FFF
    if t < 0x97:
        pass
    elif t < 0x9F:
        return 0x7FFF
    elif t < 0xB7:
        pass
    elif t < 0xBF:
        return 0x7FFF
    elif t < 0xD7:
        pass
    else:
        return 0x7FFF

    if t < 0x7F:
        return t + 0x01C3
    if t < 0x97:
        return t + 0x01C2
    if t < 0xB7:
        return t + 0x01BA
    # 0xBF..0xD6
    return t + 0x01B2


def _dic_code84(tr: int) -> int:
    # From dicCode84 (symbols/latin)
    t = tr & 0xFF
    if t < 0x40:
        return 0x7FFF
    if t < 0x61:
        pass
    elif t < 0x70:
        return 0x7FFF
    # t >= 0x70 continues
    if t == 0x7F:
        return 0x7FFF
    if t < 0x92:
        pass
    elif t < 0x9F:
        return 0x7FFF
    if t < 0xBF:
        pass
    else:
        return 0x7FFF

    if t < 0x61:
        return t + 0x0249
    if t < 0x7F:
        return t + 0x023A
    if t < 0x92:
        return t + 0x0239
    return t + 0x022C


def _dic_code87(tr: int) -> int:
    # From dicCode87 (more symbols)
    t = tr & 0xFF
    if t < 0x40 or t == 0x5E:
        return 0x7FFF
    if t < 0x76:
        pass
    elif t < 0x7E:
        return 0x7FFF
    if t == 0x7F:
        return 0x7FFF
    if t < 0x9D:
        pass
    else:
        return 0x7FFF

    if t < 0x5E:
        return t + 0x02AB
    if t < 0x76:
        return t + 0x02AA
    if t == 0x7E:
        return 0x0320
    return t + 0x02A1


def _build_dic_table_inverse() -> Dict[int, bytes]:
    inv: Dict[int, bytes] = {}
    for lead, fn in (
        (0x81, _dic_code81),
        (0x82, _dic_code82),
        (0x83, _dic_code83),
        (0x84, _dic_code84),
        (0x87, _dic_code87),
    ):
        for t in range(0x00, 0x100):
            code = fn(t)
            if code == 0x7FFF:
                continue
            # Avoid overriding explicit controls; but include space mapping anyways.
            if code not in inv:
                inv[code] = bytes([lead, t])
    return inv


# Merge SJIS math ranges and table ranges
SJIS_INV.update(_build_dic_table_inverse())


def decode_message(words: List[int], raw: bool = False, labels: bool = False) -> str:
    out: List[str] = []
    i = 0
    n = len(words)
    while i < n:
        w = words[i]
        i += 1

        if w == 0xFFFF:
            # Control; need the next u16
            if i >= n:
                break
            ctrl = words[i]
            i += 1
            # End of message (dicSetStr writes 0xFFFF then 0x8000 | mode)
            if (ctrl & 0x8000) == 0x8000:
                break
            # Some controls carry one more param (e.g. 0x9000 then value)
            # Skip a single parameter for known ranges.
            if ctrl in (0x9000, 0x0010):
                if i < n:
                    i += 1
                continue
            # Unknown control; ignore
            continue

        # Label common control tokens when requested
        if labels:
            hi = w & 0xFF00
            lo = w & 0x00FF
            if hi == 0xFF00:
                label = {
                    0xFF03: 'ITEM_STYLE_ON',
                    0xFF00: 'STYLE_OFF',
                    0xFF01: 'INDENT',
                    0xFFFA: 'PARA',
                    0xFFFB: 'TITLE',
                    0xFFF7: 'HIDE',
                    0xFFF8: 'DELAY',
                    0xFFF9: 'CHOICE',
                    0xFFFC: 'BR',
                }.get(w)
                if label:
                    out.append(f'[{label}]')
                    continue
                # v0..v9 encodes as 0xFFE0..0xFFE9
                if 0xFFE0 <= w <= 0xFFE9:
                    out.append(f'[VAR:{w - 0xFFE0}]')
                    continue
            elif hi == 0xFE00:
                out.append(f'[ADV:+{lo}]')
                continue
            elif hi == 0xFD00:
                out.append(f'[ADV:+{lo}]')
                continue
            elif hi == 0xFC00:
                out.append(f'[ADV:-{lo}]')
                continue
            elif hi == 0xFA00:
                # Left margin/column select (low 9 bits used; we only have low byte here)
                out.append(f'[LMARGIN:{lo}]')
                continue
            elif hi == 0xF800:
                out.append(f'[RMARGIN:{lo}]')
                continue
            # Parameterized inline controls from escapes: \+n, \-n, \xN, \yN, digits
            if 0x7D01 <= w <= 0x7DFF:
                out.append(f'[POS:{w - 0x7D01}]')
                continue
            if 0x7C01 <= w <= 0x7CFF:
                out.append(f'[NEG:{w - 0x7C01}]')
                continue
            if 0x7A01 <= w <= 0x7AFF:
                out.append(f'[X:{w - 0x7A01}]')
                continue
            if 0x7801 <= w <= 0x78FF:
                out.append(f'[Y:{w - 0x7801}]')
                continue
            if 0x7F01 <= w <= 0x7FFF:
                out.append(f'[NUM:{w - 0x7F01}]')
                continue

        # Simple controls from dicSetStr
        if w == 0xFFFD:  # newline
            out.append('\n')
            continue
        if w == 0xFFFE:  # space (normal mode)
            out.append(' ')
            continue
        if w == 0x0000:  # space (latin/h-mode)
            out.append(' ')
            continue

        # ASCII reduced form used by the game's dictionary: 1..0x5E => +0x20
        if 0x0001 <= w <= 0x005E:
            out.append(chr(w + 0x20))
            continue

        # Direct ASCII
        if 0x0020 <= w <= 0x007E:
            out.append(chr(w))
            continue

        # Try known SJIS-backed dictionary pages (inverse of dicTransCode).
        if w in SJIS_INV:
            try:
                out.append(SJIS_INV[w].decode('shift_jis'))
                continue
            except Exception:
                pass

        # If it looks like an obvious Unicode code point, render it as such.
        if 0x3000 <= w <= 0x9FFF:
            try:
                out.append(chr(w))
                continue
            except ValueError:
                pass

        # Extended codes written by dicSetStr for digits/params (0x7A01.. etc.)
        # and other font/dic controls: ignore for plain text.
        if 0x7A01 <= w <= 0x7FFF:
            # These are typically parameter encodings; skip.
            continue

        # Unknown glyph/code
        if raw:
            # Show hex code literally, useful for research
            out.append(f"<{w:04X}>")
        else:
            # Compact placeholder. Keeps output readable yet debuggable.
            out.append(f"«${w:04X}»")

    # Join; collapse multiple spaces around newlines for cleanliness
    text = ''.join(out)
    # Normalize spaces before newlines
    text = text.replace(' \n', '\n').replace('\n ', '\n')
    return text


def parse_mes_file(path: pathlib.Path, raw: bool = False, labels: bool = False) -> List[str]:
    data = path.read_bytes()
    if len(data) < 4:
        return []
    count = read_u16le(data, 0)
    # Offsets are in u16-words from start of file
    offs = list(struct.unpack_from(f'<{count}H', data, 0))

    # Derive message boundaries (start,end) in bytes
    bounds: List[Tuple[int, int]] = []
    for idx in range(count):
        start_words = offs[idx]
        start = start_words * 2
        # Find end: next offset if any, else scan to terminator or EOF
        if idx + 1 < count:
            end_words = offs[idx + 1]
            end = min(len(data), end_words * 2)
        else:
            # Last: go to EOF
            end = len(data)
        # Safety: enforce even boundaries
        start &= ~1
        end &= ~1
        if start < end:
            bounds.append((start, end))

    messages: List[str] = []
    for start, end in bounds:
        # Convert bytes -> u16 list
        words = [read_u16le(data, o) for o in range(start, end, 2)]
        text = decode_message(words, raw=raw, labels=labels).strip()
        messages.append(text)
    return messages


def main():
    ap = argparse.ArgumentParser(description='Parse SH2 Trial MES files to text.')
    ap.add_argument('src', nargs='?', default='dumped_files/data/etc/message',
                    help='Folder containing .mes files (default: dumped_files/data/etc/message)')
    ap.add_argument('-o', '--out', default='mes_txt', help='Output folder for .txt files')
    ap.add_argument('--raw', action='store_true', help='Emit raw unknown codes like <XXXX>')
    ap.add_argument('--labels', action='store_true', help='Render control tokens as descriptive tags')
    args = ap.parse_args()

    src = pathlib.Path(args.src)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    mes_files = sorted(src.glob('*.mes'))
    if not mes_files:
        print(f'No .mes files found in {src}')
        return

    for mf in mes_files:
        msgs = parse_mes_file(mf, raw=args.raw, labels=args.labels)
        # Prepare a simple numbered .txt dump
        lines: List[str] = []
        for i, m in enumerate(msgs):
            # Keep a compact separator; include file stem and index
            lines.append(f'[{mf.stem} #{i:03d}]')
            lines.append(m)
            lines.append('')
        out_path = out / f'{mf.stem}.txt'
        out_path.write_text('\n'.join(lines), encoding='utf-8')
        print(f'Wrote {out_path} ({len(msgs)} messages)')


if __name__ == '__main__':
    main()
