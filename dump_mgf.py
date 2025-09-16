#!/usr/bin/env python3
import os
import json
import struct
from collections import defaultdict, namedtuple, Counter
from typing import Optional

# Minimal ELF VA->file offset mapping (PS2 EE default):
# Program is loaded at VA 0x0010_0000 and starts at file offset 0x80.
# For this binary, that linear mapping works for .data where fs tables live.
MAIN_ADDR = 0x00100000
MAIN_OFFSET = 0x80

# Scan window for fs tables. We'll use a broad default, then validate pointers map inside the ELF file.
# You can tighten these if you know the exact .data VA range for this build.
SCAN_START = 0x00200000
SCAN_END   = 0x00A00000
SCAN_STEP  = 8  # scan at 8-byte alignment (fsFileIndex pairs)

ELF_PATH = 'SLPM_123.45'
MGF_PATH = 'DATA.MGF'
IDA_INDEX_PATH = 'ida_fsindex.json'

MgfEntry = namedtuple('MgfEntry', 'addr ftype parent offset size name_ptr name')

# Loaded ELF bytes (set in main)
_ELF_BYTES: bytes = b''
_ELF_SIZE: int = 0

def _va_to_file_off_opt(va: int):
    off = va - MAIN_ADDR + MAIN_OFFSET
    if off < 0 or off >= _ELF_SIZE:
        return None
    return off

def elf_read(va: int, size: int) -> bytes:
    off = _va_to_file_off_opt(va)
    if off is None:
        return b''
    end = off + size
    if end > _ELF_SIZE:
        end = _ELF_SIZE
    return _ELF_BYTES[off:end]

def elf_read_cstr(va: int, max_len: int = 512) -> str:
    off = _va_to_file_off_opt(va)
    if off is None:
        return ''
    end = min(off + max_len, _ELF_SIZE)
    data = _ELF_BYTES[off:end]
    # Trim at first NUL
    nul = data.find(b'\x00')
    if nul != -1:
        data = data[:nul]
    # Stop at first non-printable (except tab/newline)
    out = bytearray()
    for b in data:
        if b == 0:
            break
        if b < 0x20 and b not in (0x09, 0x0a):
            break
        out.append(b)
    try:
        return out.decode('ascii', errors='strict')
    except Exception:
        return ''

def is_plausible_name(s: str) -> bool:
    if not s:
        return False
    s = s.strip()
    if not s.startswith('data'):
        return False
    allowed_exts = ('.mgf', '.mdl', '.anm', '.kg1', '.kg2', '.map', '.tex', '.mes', '.sdb', '.cam', '.cld')
    if s.startswith('data/'):
        # must be a sane path; allow missing extension too
        if any(ord(ch) < 0x20 for ch in s):
            return False
        if s.endswith('_mgf') or s.endswith(allowed_exts):
            return True
        return True
    # data_ tokenized form like data_bg_hp_hp02_map
    if not s.startswith('data_'):
        return False
    parts = s.split('_')
    if len(parts) < 3:
        return False
    last = parts[-1]
    allowed_last = {'mgf', 'mdl', 'anm', 'kg1', 'kg2', 'map', 'tex', 'mes', 'sdb', 'cam', 'cld'}
    return last in allowed_last

def read_u32(va: int) -> int:
    b = elf_read(va, 4)
    if len(b) != 4:
        return 0
    return struct.unpack('<I', b)[0]

def read_fsfile(va: int) -> tuple[int, int, int, int]:
    data = elf_read(va, 16)
    if len(data) < 16:
        return (0, 0, 0, 0)
    ftype = data[0]
    parent = struct.unpack('<I', data[4:8])[0]
    off, size = struct.unpack('<II', data[8:16])
    return (ftype, parent, off, size)

def scan_fsfileindex(mgf_size: int) -> dict[int, MgfEntry]:
    entries: dict[int, MgfEntry] = {}
    # Iterate through a broad VA window; validate pointers map inside ELF file.
    for va in range(SCAN_START, SCAN_END, SCAN_STEP):
        fp = read_u32(va)
        name_ptr = read_u32(va + 4)
        if fp == 0 or name_ptr == 0:
            continue
        # Both pointers must map into the ELF file
        if _va_to_file_off_opt(fp) is None:
            continue
        if _va_to_file_off_opt(name_ptr) is None:
            continue
        # Read fsFile and validate via chain
        ftype, parent, off, size = read_fsfile(fp)
        name = elf_read_cstr(name_ptr)
        if not is_plausible_name(name):
            continue
        abs_off, seq = compute_offset_and_seq(fp)
        if 0x50 not in seq:  # must be under an MGF container
            continue
        if size <= 0 or abs_off < 0 or abs_off + size > mgf_size:
            continue
    entries[fp] = MgfEntry(addr=fp, ftype=ftype, parent=parent, offset=off, size=size, name_ptr=name_ptr, name=name)
    return entries

def _off_to_va(off: int) -> int:
    return MAIN_ADDR + (off - MAIN_OFFSET)

def _va_to_off(va: int) -> Optional[int]:
    return _va_to_file_off_opt(va)

def scan_via_name_refs(mgf_size: int) -> dict[int, MgfEntry]:
    entries: dict[int, MgfEntry] = {}
    needle_list = [b'data/', b'data_']
    for needle in needle_list:
        start = 0
        while True:
            idx = _ELF_BYTES.find(needle, start)
            if idx == -1:
                break
            # Extract zero-terminated string
            end = _ELF_BYTES.find(b'\x00', idx)
            if end == -1:
                break
            name_bytes = _ELF_BYTES[idx:end]
            try:
                name = name_bytes.decode('ascii')
            except Exception:
                start = idx + 1
                continue
            if not is_plausible_name(name):
                start = idx + 1
                continue
            name_va = _off_to_va(idx)
            # Search for little-endian references to name_va
            ref_bytes = struct.pack('<I', name_va)
            ref_pos = 0
            while True:
                hit = _ELF_BYTES.find(ref_bytes, ref_pos)
                if hit == -1:
                    break
                ref_pos = hit + 1
                # Candidate fsFileIndex entry at hit-4 (fsFile*) and hit (name_ptr)
                if hit < 4:
                    continue
                fp_va = struct.unpack('<I', _ELF_BYTES[hit-4:hit])[0]
                if _va_to_off(fp_va) is None:
                    continue
                ftype, parent, off, size = read_fsfile(fp_va)
                abs_off, seq = compute_offset_and_seq(fp_va)
                if 0x50 not in seq:
                    continue
                if size <= 0 or abs_off < 0 or abs_off + size > mgf_size:
                    continue
                entries[fp_va] = MgfEntry(addr=fp_va, ftype=ftype, parent=parent, offset=off, size=size, name_ptr=name_va, name=name)
            start = idx + 1
    return entries

def build_hierarchy(entries: dict[int, MgfEntry]):
    # Optional: many parents may be outside scan window; this may stay sparse.
    children = defaultdict(list)
    for e in entries.values():
        if e.parent in entries:
            children[e.parent].append(e.addr)
    return children

_ftype_sequences = defaultdict(int)

def compute_offset_and_seq(addr: int) -> tuple[int, list[int]]:
    total = 0
    seen = set()
    cur = addr
    seq = []
    while True:
        if cur in seen or cur == 0:
            break
        seen.add(cur)
        ftype, parent, off, size = read_fsfile(cur)
        seq.append(ftype)
        total += off
        cur = parent
    if seq:
        _ftype_sequences[tuple(seq)] += 1
    return total, seq

def compute_absolute_offset(entries: dict[int, MgfEntry], addr: int) -> int:
    off, _ = compute_offset_and_seq(addr)
    return off

def sanitize_rel_path(p: str) -> str:
    # Accept given path if it looks like data/... else fall back to simple tokenized filename
    p = p.strip().replace('\\', '/')
    if p.startswith('/'):
        p = p[1:]
    if '..' in p:
        p = p.replace('..', '')
    if p.startswith('data/'):
        return p
    # Heuristic: convert underscores like data_bg_hp_hp02_map -> data/bg/hp/hp02.map
    if p.startswith('data_'):
        body = p[5:]
        parts = body.split('_')
        # last part may be extension indicator (map/tex/an m/kg2...)
        if len(parts) >= 2:
            ext = parts[-1]
            stem = '/'.join(parts[:-1])
            return f'data/{stem}.{ext}'
    return f'data/{p}'

def merge_intervals(intervals):
    if not intervals:
        return []
    intervals = sorted(intervals)
    merged = [list(intervals[0])]
    for s, e in intervals[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged

def main():
    global _ELF_BYTES, _ELF_SIZE
    # Prefer authoritative IDA export if present
    if os.path.exists(IDA_INDEX_PATH):
        with open(IDA_INDEX_PATH, 'r') as f:
            ida_index = json.load(f)
        raw_entries = ida_index.get('entries', [])
        # Normalize into a minimal structure we need
        entries = {}
        for rec in raw_entries:
            try:
                entries[int(rec['addr'])] = MgfEntry(
                    addr=int(rec['addr']),
                    ftype=int(rec.get('ftype', 0)),
                    parent=int(rec.get('parent', 0)),
                    offset=int(rec.get('offset', 0)),
                    size=int(rec.get('size', 0)),
                    name_ptr=int(rec.get('name_ptr', 0)),
                    name=str(rec.get('name', '')),
                )
            except Exception:
                continue
        print(f"Loaded {len(entries)} entries from IDA index")

        # Always load ELF to allow chain computation and optional augmentation via scan
        with open(ELF_PATH, 'rb') as f:
            _ELF_BYTES = f.read()
        _ELF_SIZE = len(_ELF_BYTES)
        mgf_size = os.path.getsize(MGF_PATH)

        # Augment with heuristic ELF scans to close gaps (keeps IDA names/addresses authoritative)
        print('Augmenting with ELF scan for additional fsFileIndex entries...')
        scanned_a = scan_fsfileindex(mgf_size)
        scanned_b = scan_via_name_refs(mgf_size)
        scanned = dict(scanned_a)
        for fp, e in scanned_b.items():
            if fp not in scanned:
                scanned[fp] = e
        before_merge = len(entries)
        # Merge: prefer IDA records; add new ones from scan
        for fp, e in scanned.items():
            if fp not in entries:
                entries[fp] = e
        added = len(entries) - before_merge
        if added:
            print(f"Added {added} entries from ELF scan (total now {len(entries)})")

        # Build child map by parent address across the union set and pick leaves
        children = defaultdict(list)
        for e in entries.values():
            if e.parent in entries:
                children[e.parent].append(e.addr)
        leaves = [e for e in entries.values() if e.addr not in children]
        print(f'Identified {len(leaves)} leaf files (IDA+ELF)')

        # Helper to resolve absolute offset: prefer JSON abs_off when present, else compute via chain
        abs_off_cache = {}
        def get_abs_off(addr: int) -> int:
            if addr in abs_off_cache:
                return abs_off_cache[addr]
            rec = next((r for r in raw_entries if int(r.get('addr', -1)) == addr), None)
            if rec and 'abs_off' in rec:
                val = int(rec['abs_off'])
            else:
                val, _ = compute_offset_and_seq(addr)
            abs_off_cache[addr] = val
            return val
    else:
        # Load ELF once for fast random access and scan heuristically as a fallback
        with open(ELF_PATH, 'rb') as f:
            _ELF_BYTES = f.read()
        _ELF_SIZE = len(_ELF_BYTES)

        mgf_size = os.path.getsize(MGF_PATH)

        print('Scanning ELF for fsFileIndex / fsMgfFile entries...')
        entries_a = scan_fsfileindex(mgf_size)
        entries_b = scan_via_name_refs(mgf_size)
        # Merge with preference for first scan data
        entries = dict(entries_a)
        for fp, e in entries_b.items():
            if fp not in entries:
                entries[fp] = e
        print(f'Found {len(entries)} mgf entries')
        # Type distribution
        type_counts = Counter(e.ftype for e in entries.values())
        top_types = ", ".join(f"{t:02x}:{c}" for t, c in sorted(type_counts.items()))
        print(f'Types: {top_types}')

        # Build child map and select structural leaves (no discovered child references them as parent)
        children = build_hierarchy(entries)
        leaves = [e for e in entries.values() if e.addr not in children]
        print(f'Identified {len(leaves)} leaf files (to dump)')
        # Fallback absolute offset computation
        def get_abs_off(addr: int) -> int:
            return compute_absolute_offset(entries, addr)

    os.makedirs('dumped_files', exist_ok=True)

    intervals = []
    dumped = 0
    mgf_size = os.path.getsize(MGF_PATH)
    with open(MGF_PATH, 'rb') as mgf:
        # Deterministic order: by absolute offset if available, else by address
        try:
            leaves_sorted = sorted(leaves, key=lambda x: (get_abs_off(x.addr), x.addr))
        except Exception:
            leaves_sorted = sorted(leaves, key=lambda x: x.addr)
        for e in leaves_sorted:
            if e.size <= 0:
                continue
            abs_off = get_abs_off(e.addr)
            rel_path = sanitize_rel_path(e.name)
            out_path = os.path.join('dumped_files', rel_path)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)

            mgf.seek(abs_off)
            data = mgf.read(e.size)
            if len(data) != e.size:
                # Skip incomplete reads
                continue
            with open(out_path, 'wb') as f:
                f.write(data)
            dumped += 1
            intervals.append((abs_off, abs_off + e.size))
            print(f'Wrote {out_path} ({e.size} bytes @ {abs_off})')

    # Print ftype sequence stats (compact)
    top = sorted(((v, k) for k, v in _ftype_sequences.items()), reverse=True)[:10]
    if top:
        print('Top fsFile chain type sequences (count:seq):')
        for v, k in top:
            print(f'  {v}:{"-".join(f"{t:02x}" for t in k)}')

    # Coverage check
    merged = merge_intervals(intervals)
    covered = sum(e - s for s, e in merged)
    mgf_size = os.path.getsize(MGF_PATH)
    status = 'PASS' if covered == mgf_size else 'MISMATCH'
    print(f'Coverage: {covered} / {mgf_size} bytes -> {status}')

    # Print a few largest uncovered holes for debugging; do not dump unknowns in IDA-driven mode
    holes = []
    prev_end = 0
    for s, e in merged:
        if s > prev_end:
            holes.append((prev_end, s))
        prev_end = e
    if prev_end < mgf_size:
        holes.append((prev_end, mgf_size))
    holes = sorted(holes, key=lambda r: r[1]-r[0], reverse=True)
    print('Top uncovered ranges:')
    for i, (s, e) in enumerate(holes[:10], 1):
        print(f'  {i}. {s}-{e} ({e-s} bytes)')

    if covered != mgf_size:
        print('Note: coverage mismatch remains; ensure IDA export is complete and leaf selection matches the engine hierarchy.')

if __name__ == '__main__':
    main()
