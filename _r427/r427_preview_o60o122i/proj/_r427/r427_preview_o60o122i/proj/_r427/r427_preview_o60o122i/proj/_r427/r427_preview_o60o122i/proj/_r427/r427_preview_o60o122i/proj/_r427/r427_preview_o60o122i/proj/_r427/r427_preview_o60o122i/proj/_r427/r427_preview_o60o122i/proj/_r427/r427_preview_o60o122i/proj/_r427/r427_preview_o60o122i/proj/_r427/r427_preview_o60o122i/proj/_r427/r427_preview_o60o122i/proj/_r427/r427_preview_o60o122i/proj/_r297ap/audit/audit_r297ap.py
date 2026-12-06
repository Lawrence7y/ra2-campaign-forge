#!/usr/bin/env python3
from pathlib import Path
import hashlib
import struct
import sys

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r297ap/audit/audit_out.txt'

EX_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EX_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EX_ROWS = 1392706

E8_TARGETS = [0x5bda40, 0x5bdf70, 0x692290, 0x6cfe20, 0x5bda41]
DISPATCH_TARGETS = [0x6d1770, 0x6d17b1]
KINDS = ['e8', 'e9', 'eb', '0x70_7f']
ANCHOR_VAS = [0x5bda40, 0x5bdf70, 0x692290, 0x6d1779, 0x6d17ae, 0x6d17b1]


def hx(v):
    return '0x%x' % v


def sha_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def as_text(v):
    if isinstance(v, (list, tuple)):
        return '[' + ','.join(str(x) for x in v) + ']'
    return str(v)


checks = []


def check(name, ok, got='', exp=''):
    checks.append((name, bool(ok), as_text(got), as_text(exp)))


e8_count = {t: 0 for t in E8_TARGETS}
e8_sources = {t: [] for t in E8_TARGETS}
dispatch_count = {(t, k): 0 for t in DISPATCH_TARGETS for k in KINDS}
dispatch_edges = []
source_targets = {}
source_body = {}
needed_starts = set()
body_ends = {}

tsv_hasher = hashlib.sha256()
rows = 0
last_va = 0
pending_start = True
cur_start = None

with TSV.open('rb') as f:
    for raw in f:
        rows += 1
        tsv_hasher.update(raw)
        line = raw.rstrip(b'\r\n')
        if not line:
            continue
        parts = line.decode('ascii').split('\t')
        if len(parts) < 4:
            continue
        va = int(parts[0], 16)
        b = bytes.fromhex(parts[1])
        mn = parts[2]

        if pending_start and mn != 'nop':
            cur_start = va
            pending_start = False

        target = None
        kind = None
        if mn == 'call' and len(b) == 5 and b[0] == 0xe8:
            target = (va + 5 + int.from_bytes(b[1:5], 'little', signed=True)) & 0xffffffff
            kind = 'e8'
        elif mn == 'jmp' and len(b) == 5 and b[0] == 0xe9:
            target = (va + 5 + int.from_bytes(b[1:5], 'little', signed=True)) & 0xffffffff
            kind = 'e9'
        elif mn == 'jmp' and len(b) == 2 and b[0] == 0xeb:
            target = (va + 2 + int.from_bytes(b[1:2], 'little', signed=True)) & 0xffffffff
            kind = 'eb'
        elif len(b) == 2 and 0x70 <= b[0] <= 0x7f:
            target = (va + 2 + int.from_bytes(b[1:2], 'little', signed=True)) & 0xffffffff
            kind = '0x70_7f'

        if target is not None:
            if kind == 'e8' and target in E8_TARGETS:
                e8_count[target] += 1
                e8_sources[target].append(va)
            if target in DISPATCH_TARGETS:
                dispatch_count[(target, kind)] += 1
                dispatch_edges.append((target, kind, va, b.hex(), mn))
            if (kind == 'e8' and target in E8_TARGETS) or target in DISPATCH_TARGETS:
                source_targets.setdefault(va, []).append((kind, target))
                if cur_start is not None:
                    source_body[va] = cur_start
                    needed_starts.add(cur_start)

        if mn == 'ret':
            if cur_start is not None and cur_start in needed_starts and cur_start not in body_ends:
                body_ends[cur_start] = va
            pending_start = True
            cur_start = None

        last_va = va

tsv_sha_hex = tsv_hasher.hexdigest()
for st in needed_starts:
    if st not in body_ends:
        body_ends[st] = last_va

pe_sha_hex = sha_file(PE)
with PE.open('rb') as f:
    f.seek(0x3c)
    pe_off = struct.unpack('<I', f.read(4))[0]
    f.seek(pe_off + 4)
    coff = f.read(20)
    section_count = struct.unpack_from('<H', coff, 2)[0]
    optional_size = struct.unpack_from('<H', coff, 16)[0]
    optional = f.read(optional_size)
    magic = struct.unpack_from('<H', optional, 0)[0]
    if magic == 0x10b:
        image_base = struct.unpack_from('<I', optional, 28)[0]
    elif magic == 0x20b:
        image_base = struct.unpack_from('<Q', optional, 24)[0]
    else:
        image_base = 0
    section_table_off = pe_off + 4 + 20 + optional_size
    f.seek(section_table_off)
    section_bytes = f.read(section_count * 40)

sections = []
for i in range(section_count):
    o = i * 40
    virtual_size = struct.unpack_from('<I', section_bytes, o + 8)[0]
    virtual_address = struct.unpack_from('<I', section_bytes, o + 12)[0]
    raw_size = struct.unpack_from('<I', section_bytes, o + 16)[0]
    raw_ptr = struct.unpack_from('<I', section_bytes, o + 20)[0]
    sections.append((virtual_size, virtual_address, raw_size, raw_ptr))

anchors = {}
for va in ANCHOR_VAS:
    rva = va - image_base
    anchors[va] = ''
    for virtual_size, virtual_address, raw_size, raw_ptr in sections:
        span = virtual_size if virtual_size else raw_size
        if virtual_address <= rva < virtual_address + span:
            off = rva - virtual_address
            if off < raw_size:
                with PE.open('rb') as f:
                    f.seek(raw_ptr + off)
                    anchors[va] = f.read(16).hex()
            break

check('tsv_sha256', tsv_sha_hex == EX_TSV_SHA, tsv_sha_hex, EX_TSV_SHA)
check('pe_sha256', pe_sha_hex == EX_PE_SHA, pe_sha_hex, EX_PE_SHA)
check('tsv_row_count', rows == EX_ROWS, rows, EX_ROWS)
check('fake_e8_target_0x5bda41_zero', e8_count[0x5bda41] == 0, e8_count[0x5bda41], 0)
check('positive_control_e8_0x692293_to_0x6cfe20',
      e8_sources[0x6cfe20].count(0x692293), e8_sources[0x6cfe20].count(0x692293), 1)
pc_edges = sum(1 for e in dispatch_edges if e[0] == 0x6d17b1 and e[1] == '0x70_7f' and e[2] == 0x6d1779)
check('positive_control_0x6d1779_to_0x6d17b1', pc_edges, pc_edges, 1)
check('pe_anchors_nonempty', sum(1 for va in ANCHOR_VAS if anchors[va]) == len(ANCHOR_VAS),
      sum(1 for va in ANCHOR_VAS if anchors[va]), len(ANCHOR_VAS))
check('source_body_start_coverage', len(source_body) == len(source_targets),
      len(source_body), len(source_targets))
check('source_body_end_coverage',
      sum(1 for va in source_body if source_body[va] in body_ends) == len(source_body),
      sum(1 for va in source_body if source_body[va] in body_ends), len(source_body))

script_bytes = Path(__file__).read_bytes()
BT = bytes([0x60])
check('audit_script_format',
      b'\r' not in script_bytes and BT not in script_bytes,
      'cr=%d backtick=%d' % (script_bytes.count(b'\r'), script_bytes.count(BT)),
      'cr=0 backtick=0')

lines = []
lines.append('TSV sha256=%s rows=%d' % (tsv_sha_hex, rows))
lines.append('PE sha256=%s image_base=%s section_count=%d' % (pe_sha_hex, hx(image_base), section_count))

for target in E8_TARGETS:
    srcs = ','.join(hx(a) for a in sorted(e8_sources[target]))
    lines.append('E8_TARGET target=%s count=%d sources=%s' % (target and hx(target), e8_count[target], srcs))

for kind in KINDS:
    lines.append('DISPATCH_KIND kind=%s total=%d at_%s=%d at_%s=%d' % (
        kind,
        sum(dispatch_count[(t, kind)] for t in DISPATCH_TARGETS),
        hx(DISPATCH_TARGETS[0]), dispatch_count[(DISPATCH_TARGETS[0], kind)],
        hx(DISPATCH_TARGETS[1]), dispatch_count[(DISPATCH_TARGETS[1], kind)]))

for target in DISPATCH_TARGETS:
    lines.append('DISPATCH_TARGET target=%s total=%d e8=%d e9=%d eb=%d 0x70_7f=%d' % (
        hx(target),
        sum(dispatch_count[(target, k)] for k in KINDS),
        dispatch_count[(target, 'e8')],
        dispatch_count[(target, 'e9')],
        dispatch_count[(target, 'eb')],
        dispatch_count[(target, '0x70_7f')]))

for target, kind, src, byte_hex, mn in sorted(dispatch_edges, key=lambda e: (e[0], e[2], e[1])):
    lines.append('DISPATCH_EDGE target=%s kind=%s src=%s bytes=%s mnemonic=%s' % (
        hx(target), kind, hx(src), byte_hex, mn))

for src in sorted(source_targets):
    body_start = source_body.get(src)
    body_end = body_ends.get(body_start) if body_start is not None else None
    edge_pairs = ','.join('%s:%s' % (hx(target), kind)
                          for kind, target in sorted(source_targets[src], key=lambda p: (p[1], p[0])))
    lines.append('BODY source=%s body_start=%s body_end=%s edges=%s' % (
        hx(src),
        hx(body_start) if body_start is not None else 'none',
        hx(body_end) if body_end is not None else 'none',
        edge_pairs))

for va in ANCHOR_VAS:
    lines.append('PE_ANCHOR va=%s rva=%s bytes=%s' % (hx(va), hx(va - image_base), anchors[va]))

for name, ok, got, exp in checks:
    lines.append('ASSERT %s %s got=%s exp=%s' % (name, 'PASS' if ok else 'FAIL', got, exp))

OUT.parent.mkdir(parents=True, exist_ok=True)
out_text = '\n'.join(lines) + '\n'
out_bytes = out_text.encode('ascii')
if b'\r' in out_bytes or BT in out_bytes:
    raise SystemExit('output format violation')
OUT.write_bytes(out_bytes)

written = OUT.read_bytes()
if b'\r' in written or BT in written:
    raise SystemExit('written output format violation')

sys.stdout.write(out_text)
sys.stdout.write('AUDIT_OUT_SHA256 %s\n' % sha_file(OUT))
sys.exit(0 if all(ok for _, ok, _, _ in checks) else 1)
