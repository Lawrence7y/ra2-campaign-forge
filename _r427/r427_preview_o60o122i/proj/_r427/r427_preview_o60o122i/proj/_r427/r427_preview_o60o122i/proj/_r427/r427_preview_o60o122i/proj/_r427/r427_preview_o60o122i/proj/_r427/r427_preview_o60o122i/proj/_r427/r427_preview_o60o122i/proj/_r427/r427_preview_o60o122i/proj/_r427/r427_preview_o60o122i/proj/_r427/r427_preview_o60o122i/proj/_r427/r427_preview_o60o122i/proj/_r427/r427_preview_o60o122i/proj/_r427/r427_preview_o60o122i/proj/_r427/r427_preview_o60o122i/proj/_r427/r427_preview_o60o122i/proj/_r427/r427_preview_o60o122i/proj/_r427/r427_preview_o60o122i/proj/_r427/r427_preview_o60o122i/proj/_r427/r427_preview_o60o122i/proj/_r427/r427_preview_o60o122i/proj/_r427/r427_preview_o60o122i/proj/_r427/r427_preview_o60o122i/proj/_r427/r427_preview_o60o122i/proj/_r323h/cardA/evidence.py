#!/usr/bin/env python3
import bisect
import hashlib
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / '_r323h' / 'cardA'
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE_PATH = ROOT / 'ra2bench' / 'gamemd.exe'
SYM_PATH = ROOT / 'out' / 'reverse' / 'symbols.json'
RESULT = OUT_DIR / 'result.txt'
SUMMARY = OUT_DIR / 'SUMMARY_A.md'
IMAGE_BASE = 0x400000
VTABLE = 0x7ED94C
VTABLE_OFFSETS = [0, 4, 8, 0xc, 0x10, 0x14, 0x18, 0x1c]
SLOT_DISPS = [0, 4, 8, 0xc, 0x10, 0x14, 0x18]
ANCHOR_WINDOW = 0x400
STRING_BASE = 0x82BB00
STRING_END = 0x82BB90
STRING_SPECS = [
    ('rmcache_glob', b'rmcache\\*.mmp'),
    ('rmcache', b'rmcache'),
    ('RandomMap', b'RandomMap'),
    ('RandMap.Map', b'RandMap.Map'),
    ('Random Map', b'Random Map'),
]
FAKE_VPTR = VTABLE + 1
FAKE_STRING = 0x82BB0D

def fmt(va):
    return '0x%08x' % va

def clean(v):
    return str(v).replace('\r', '').replace('', '')

def emit(lines, s):
    lines.append(clean(s))

def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()

def write_lf(path, text):
    text = text.replace('\r', '').replace('', '')
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)

class PEWalker:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        e = struct.unpack_from('<I', self.data, 0x3c)[0]
        if self.data[e:e+4] != b'PE\0\0':
            raise ValueError('bad PE signature')
        nsec = struct.unpack_from('<H', self.data, e + 6)[0]
        optsz = struct.unpack_from('<H', self.data, e + 20)[0]
        sec_off = e + 24 + optsz
        self.sections = []
        for i in range(nsec):
            q = sec_off + 40 * i
            name = self.data[q:q+8].rstrip(b'\0').decode('latin1')
            vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', self.data, q + 8)
            self.sections.append((name, IMAGE_BASE + vaddr, vsize, raddr, rsize))
        self.image_base = IMAGE_BASE

    def read(self, va, n):
        for name, vaddr, vsize, raddr, rsize in self.sections:
            if vaddr <= va < vaddr + max(vsize, rsize):
                delta = va - vaddr
                if delta + n > rsize:
                    raise ValueError('read beyond raw section data at %s' % fmt(va))
                start = raddr + delta
                return self.data[start:start+n]
        raise KeyError('unmapped VA %s' % fmt(va))

    def hex(self, va, n):
        return self.read(va, n).hex()

pe = PEWalker(PE_PATH)
sym = json.loads(SYM_PATH.read_text(encoding='utf-8'))

def parse_hex(v):
    if isinstance(v, int):
        return v
    return int(str(v), 16)

vfunc_map = {}
anchors = []
for cls_name, cls in sym.get('classes', {}).items():
    for key in ('vtable_va', 'col_va', 'type_descriptor_va'):
        val = cls.get(key)
        if val not in (None, ''):
            anchors.append((parse_hex(val), cls_name, key))
    for idx, val in enumerate(cls.get('vfuncs', [])):
        va = parse_hex(val)
        vfunc_map.setdefault(va, []).append((cls_name, idx))
        anchors.append((va, cls_name, 'vfunc[%d]' % idx))
anchors.sort(key=lambda x: (x[0], x[1], x[2]))

def vfunc_hit(va):
    hits = vfunc_map.get(va, [])
    if not hits:
        return 'NONE'
    return ';'.join('%s:%d' % (name, idx) for name, idx in hits)

lines = []
emit(lines, 'TASK_ID\tR323H_CARD_A')
emit(lines, 'TURN_BUDGET_REQUESTED\t80')
emit(lines, 'PE_IMAGE_BASE\t%s' % fmt(IMAGE_BASE))
emit(lines, 'INPUTS\tTSV=%s\tPE=%s\tSYMBOLS=%s' % (TSV.name, PE_PATH.name, SYM_PATH.name))

for off in VTABLE_OFFSETS:
    va = VTABLE + off
    raw = pe.read(va, 4)
    val = struct.unpack('<I', raw)[0]
    emit(lines, 'VTABLE_DWORD\t0x7ed94c+0x%x\t%s\t%s\t%s\tVFUNC=%s' % (off, fmt(va), raw.hex(), fmt(val), vfunc_hit(val)))

blob = pe.read(STRING_BASE, STRING_END - STRING_BASE)
emit(lines, 'STRING_BLOB\t%s-%s\t%s' % (fmt(STRING_BASE), fmt(STRING_END), blob.hex()))
ascii_run = ''.join(chr(c) if 32 <= c <= 126 else '.' for c in blob)
emit(lines, 'STRING_ASCII\t%s-%s\t%s' % (fmt(STRING_BASE), fmt(STRING_END), ascii_run))

string_starts = {}
for label, needle in STRING_SPECS:
    occ = []
    starts = []
    info_by_va = {}
    for i in range(len(blob) - len(needle) + 1):
        if blob[i:i+len(needle)] != needle:
            continue
        prev = blob[i-1] if i > 0 else 0
        nxt = blob[i+len(needle)] if i + len(needle) < len(blob) else 0
        va = STRING_BASE + i
        occ.append((va, prev, nxt))
        info_by_va[va] = (prev, nxt)
        if prev == 0 and nxt == 0:
            starts.append(va)
    string_starts[label] = starts
    emit(lines, 'STRING_OCCURRENCES\t%s\t%s' % (label, ','.join(fmt(x) for x, _, _ in occ) if occ else 'NONE'))
    if starts:
        for va in starts:
            sbytes = pe.read(va, len(needle)).hex()
            prev, nxt = info_by_va[va]
            emit(lines, 'STRING_START\t%s\t%s\tEXACT\tHEX=%s\tASCII=%s\tPREV=%02x\tNEXT=%02x' % (label, fmt(va), sbytes, needle.decode('ascii'), prev, nxt))
    else:
        emit(lines, 'STRING_START\t%s\tABSENT' % label)

target_labels = {}
for label, starts in string_starts.items():
    for va in starts:
        target_labels.setdefault(va, []).append('STRING:' + label)
target_labels.setdefault(VTABLE, []).append('VPTR:0x7ed94c')
real_targets = sorted(target_labels)
all_targets = sorted(set(real_targets + [FAKE_VPTR, FAKE_STRING]))
target_set = set(all_targets)
target_hex_strings = sorted(set('%x' % t for t in all_targets))
target_patterns = {t: struct.pack('<I', t) for t in all_targets}

decoded = {t: set() for t in all_targets}
raw_hits = {t: set() for t in all_targets}
rets = set()
indirect = {d: set() for d in SLOT_DISPS}
total_rows = 0
bad_rows = 0

hex_re = re.compile(r'(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{1,8})(?![0-9a-fA-F])')
disp_re = re.compile(r'\[\s*[^\[\]\+\-]+?\s*\+\s*(?:0x)?([0-9a-fA-F]+)\s*\]')

with open(TSV, 'r', encoding='utf-8', errors='replace', newline='') as f:
    for line in f:
        total_rows += 1
        line = line.rstrip('\n').rstrip('\r')
        if not line:
            continue
        parts = line.split('\t', 3)
        if len(parts) < 4:
            bad_rows += 1
            continue
        try:
            addr = int(parts[0], 16)
            raw_s = parts[1].lower()
            raw_b = bytes.fromhex(raw_s)
        except ValueError:
            bad_rows += 1
            continue
        mnem = parts[2]
        ops = parts[3]
        row = (addr, raw_s, mnem, ops)
        low = mnem.lower()
        if low.startswith('ret'):
            rets.add(addr)
        low_ops = ops.lower()
        if any(h in low_ops for h in target_hex_strings):
            for m in hex_re.finditer(ops):
                try:
                    v = int(m.group(1), 16)
                except ValueError:
                    continue
                if v in target_set:
                    decoded[v].add(row)
        for t, pat in target_patterns.items():
            if pat in raw_b:
                raw_hits[t].add(row)
        if low.startswith('call') or low.startswith('jmp'):
            for m in disp_re.finditer(ops):
                try:
                    d = int(m.group(1), 16)
                except ValueError:
                    continue
                if d in indirect:
                    indirect[d].add(row)

rets_sorted = sorted(rets)

def body_bounds(addr):
    i = bisect.bisect_left(rets_sorted, addr)
    prev = rets_sorted[i-1] if i > 0 else None
    nxt = rets_sorted[i] if i < len(rets_sorted) else None
    return prev, nxt

def body_id(prev, nxt):
    left = 'TEXT_START' if prev is None else fmt(prev)
    right = 'TEXT_END' if nxt is None else fmt(nxt)
    return left + '..' + right

def in_body(addr, info):
    if info['prev'] is not None and addr <= info['prev']:
        return False
    if info['next'] is not None and addr >= info['next']:
        return False
    return True

bodies = {}
target_bodies = {t: set() for t in real_targets}
for t in real_targets:
    for row in decoded[t]:
        prev, nxt = body_bounds(row[0])
        bid = body_id(prev, nxt)
        target_bodies[t].add(bid)
        info = bodies.setdefault(bid, {'prev': prev, 'next': nxt, 'rows': [], 'targets': set(), 'min': row[0], 'max': row[0]})
        info['rows'].append(row)
        info['targets'].add(t)
        info['min'] = min(info['min'], row[0])
        info['max'] = max(info['max'], row[0])

for bid, info in bodies.items():
    info['rows'] = sorted(set(info['rows']))
    info['has_vptr'] = VTABLE in info['targets']
    info['has_string'] = any(target_labels.get(t, []) and target_labels[t][0].startswith('STRING:') for t in info['targets'])

emit(lines, 'TSV_ROWS\t%d\tMALFORMED=%d\tRET_BOUNDARIES=%d' % (total_rows, bad_rows, len(rets_sorted)))

for t in real_targets:
    emit(lines, 'TARGET\t%s\tLABELS=%s\tDECODED_ROWS=%d\tRAW_LE32_ROWS=%d\tSTRICT_BODIES=%d' % (fmt(t), ';'.join(target_labels[t]), len(decoded[t]), len(raw_hits[t]), len(target_bodies[t])))
    for row in sorted(decoded[t]):
        emit(lines, 'DECODED_REF\t%s\t%s\t%s\t%s\tTARGET=%s' % (fmt(row[0]), row[1], row[2], row[3], fmt(t)))
    for row in sorted(raw_hits[t]):
        emit(lines, 'RAW_LE32\t%s\t%s\t%s\t%s\tTARGET=%s' % (fmt(row[0]), row[1], row[2], row[3], fmt(t)))

emit(lines, 'STRICT_BODIES_TOTAL\t%d' % len(bodies))

anchor_status = {}
for bid in sorted(bodies):
    info = bodies[bid]
    addr = info['min']
    exact = [a for a in anchors if a[0] == addr]
    near = [a for a in anchors if 0 < abs(a[0] - addr) <= ANCHOR_WINDOW]
    nearest = min(anchors, key=lambda a: (abs(a[0] - addr), a[0], a[1], a[2])) if anchors else None
    if exact:
        status = 'EXACT'
        chosen = min(exact, key=lambda a: (a[0], a[1], a[2]))
    elif near:
        status = 'NEARBY'
        chosen = min(near, key=lambda a: (abs(a[0] - addr), a[0], a[1], a[2]))
    else:
        status = 'UNNAMED'
        chosen = nearest
    anchor_status[bid] = status
    left = 'TEXT_START' if info['prev'] is None else fmt(info['prev'])
    right = 'TEXT_END' if info['next'] is None else fmt(info['next'])
    slabels = []
    for t in sorted(info['targets']):
        slabels.extend(target_labels.get(t, []))
    emit(lines, 'BODY\t%s\tFIRST_REF=%s\tLAST_REF=%s\tBOUNDARY_PREV=%s\tBOUNDARY_NEXT=%s\tHAS_VPTR=%d\tHAS_EXACT_PE_STRING=%d' % (bid, fmt(info['min']), fmt(info['max']), left, right, 1 if info['has_vptr'] else 0, 1 if info['has_string'] else 0))
    if chosen is None:
        emit(lines, 'BODY_ANCHOR\t%s\tSTATUS=UNNAMED\tDIST=NONE\tANCHOR=NONE' % bid)
    else:
        dist = abs(chosen[0] - addr)
        emit(lines, 'BODY_ANCHOR\t%s\tSTATUS=%s\tDIST=0x%x\tANCHOR_ADDR=%s\tANCHOR_KIND=%s\tANCHOR_NAME=%s' % (bid, status, dist, fmt(chosen[0]), chosen[2], chosen[1]))
    if slabels:
        emit(lines, 'BODY_PE_STRING\t%s\t%s' % (bid, ';'.join(sorted(set(slabels)))))

for d in SLOT_DISPS:
    emit(lines, 'INDIRECT_DISP_COUNT\tDISP=0x%x\tROWS=%d' % (d, len(indirect[d])))

for d in SLOT_DISPS:
    for row in sorted(indirect[d]):
        for bid in sorted(bodies):
            if in_body(row[0], bodies[bid]):
                emit(lines, 'INDIRECT_IN_BODY\t%s\t%s\t%s\t%s\tDISP=0x%x\tBODY=%s\tBODY_HAS_VPTR=%d\tSLOT_TARGET_CLAIM=NONE_BY_DISPLACEMENT_ALONE' % (fmt(row[0]), row[1], row[2], row[3], d, bid, 1 if bodies[bid]['has_vptr'] else 0))

emit(lines, 'NEGATIVE_TARGET\tFAKE_VPTR\t%s\tDECODED_ROWS=%d\tRAW_LE32_ROWS=%d' % (fmt(FAKE_VPTR), len(decoded[FAKE_VPTR]), len(raw_hits[FAKE_VPTR])))
for row in sorted(decoded[FAKE_VPTR]):
    emit(lines, 'FAKE_VPTR_DECODED\t%s\t%s\t%s\t%s' % (fmt(row[0]), row[1], row[2], row[3]))
emit(lines, 'NEGATIVE_TARGET\tFAKE_STRING_START\t%s\tDECODED_ROWS=%d\tRAW_LE32_ROWS=%d' % (fmt(FAKE_STRING), len(decoded[FAKE_STRING]), len(raw_hits[FAKE_STRING])))
for row in sorted(decoded[FAKE_STRING]):
    emit(lines, 'FAKE_STRING_DECODED\t%s\t%s\t%s\t%s' % (fmt(row[0]), row[1], row[2], row[3]))

cited_raws = {}
for t in all_targets:
    for row in decoded[t] | raw_hits[t]:
        cited_raws.setdefault(row[0], set()).add(row[1])
for d in SLOT_DISPS:
    for row in indirect[d]:
        cited_raws.setdefault(row[0], set()).add(row[1])

matched = 0
mismatches = []
for addr in sorted(cited_raws):
    for raw_s in sorted(cited_raws[addr]):
        try:
            got = pe.hex(addr, len(bytes.fromhex(raw_s)))
        except Exception as exc:
            got = 'ERR:' + type(exc).__name__
        if got == raw_s:
            matched += 1
        else:
            mismatches.append((addr, raw_s, got))
emit(lines, 'CITED_VERIFY\tADDRESSES=%d\tCHECKS=%d\tMATCHED=%d\tMISMATCHED=%d' % (len(cited_raws), sum(len(v) for v in cited_raws.values()), matched, len(mismatches)))
for addr, expected, got in mismatches:
    emit(lines, 'CITED_MISMATCH\t%s\tEXPECTED=%s\tPE=%s' % (fmt(addr), expected, got))

control_defs = []
def add_control(name, ok, detail):
    control_defs.append((name, bool(ok), detail))

pos1 = pe.hex(0x595CF4, 8)
add_control('POS_MOV_VPTR_595CF4', pos1 == 'c74424184cd97e00', 'EXPECTED=c74424184cd97e00 ACTUAL=' + pos1)
pos2 = pe.hex(0x595D1C, 5)
add_control('POS_PUSH_STRING_595D1C', pos2 == '680cbb8200', 'EXPECTED=680cbb8200 ACTUAL=' + pos2)
pos3 = pe.hex(0x595D5F, 3)
add_control('POS_CALL_SLOT8_595D5F', pos3 == 'ff5008', 'EXPECTED=ff5008 ACTUAL=' + pos3)
pos4 = pe.hex(0x7ED954, 4)
add_control('POS_SLOT8_RAW_7ED954', pos4 == 'e0cb5a00', 'EXPECTED=e0cb5a00 ACTUAL=' + pos4)
add_control('NEG_FAKE_VPTR_7ED94D', len(decoded[FAKE_VPTR]) == 0, 'DECODED_ROWS=%d' % len(decoded[FAKE_VPTR]))
add_control('NEG_FAKE_STRING_82BB0D', len(decoded[FAKE_STRING]) == 0, 'DECODED_ROWS=%d' % len(decoded[FAKE_STRING]))
for name, ok, detail in control_defs:
    emit(lines, 'CONTROL\t%s\t%s\t%s' % (name, 'PASS' if ok else 'FAIL', detail))
passes = sum(1 for _, ok, _ in control_defs if ok)
fails = len(control_defs) - passes
emit(lines, 'CONTROL_TOTAL\tTOTAL=%d\tPASS=%d\tFAIL=%d\tRESULT=%s' % (len(control_defs), passes, fails, 'PASS' if fails == 0 else 'FAIL'))

anchored = any(status in ('EXACT', 'NEARBY') for status in anchor_status.values()) or any(info['has_string'] for info in bodies.values())
verdict = 'H1' if len(bodies) >= 2 and anchored else 'H2'
emit(lines, 'VERDICT\t%s\tSTRICT_BODIES=%d\tANCHORED=%d' % (verdict, len(bodies), 1 if anchored else 0))

script_sha = sha_bytes(Path(__file__).read_bytes())
tsv_sha = sha_bytes(TSV.read_bytes())
pe_sha = sha_bytes(pe.data)
sym_sha = sha_bytes(SYM_PATH.read_bytes())
emit(lines, 'HASH\tSCRIPT\t%s' % script_sha)
emit(lines, 'HASH\tINPUT_TSV\t%s' % tsv_sha)
emit(lines, 'HASH\tINPUT_PE\t%s' % pe_sha)
emit(lines, 'HASH\tINPUT_SYMBOLS\t%s' % sym_sha)
payload_sha = sha_bytes(('\n'.join(lines) + '\n').encode('utf-8'))
emit(lines, 'HASH\tOUTPUT_REPORT_PAYLOAD\t%s' % payload_sha)
emit(lines, 'HASH\tOUTPUT_REPORT_FILE\tPRINTED_AFTER_WRITE_TO_STDOUT_AND_SUMMARY')

report_text = '\n'.join(lines) + '\n'
write_lf(RESULT, report_text)
final_report_sha = sha_bytes(RESULT.read_bytes())

summary_lines = []
emit(summary_lines, 'R323H CARD A SUMMARY')
emit(summary_lines, 'VERDICT\t%s' % verdict)
emit(summary_lines, 'TASK_ID\tR323H_CARD_A')
emit(summary_lines, 'STRICT_BODIES\t%d' % len(bodies))
for bid in sorted(bodies):
    info = bodies[bid]
    emit(summary_lines, 'BODY\t%s\tFIRST_REF=%s\tLAST_REF=%s\tHAS_VPTR=%d\tHAS_EXACT_PE_STRING=%d\tANCHOR_STATUS=%s' % (bid, fmt(info['min']), fmt(info['max']), 1 if info['has_vptr'] else 0, 1 if info['has_string'] else 0, anchor_status.get(bid, 'UNNAMED')))
emit(summary_lines, 'CONTROL_TOTAL\tTOTAL=%d\tPASS=%d\tFAIL=%d' % (len(control_defs), passes, fails))
emit(summary_lines, 'CITED_VERIFY\tADDRESSES=%d\tMATCHED=%d\tMISMATCHED=%d' % (len(cited_raws), matched, len(mismatches)))
emit(summary_lines, 'HASH\tSCRIPT\t%s' % script_sha)
emit(summary_lines, 'HASH\tOUTPUT_REPORT_FILE\t%s' % final_report_sha)
write_lf(SUMMARY, '\n'.join(summary_lines) + '\n')
final_summary_sha = sha_bytes(SUMMARY.read_bytes())

print(report_text, end='')
print('HASH\tOUTPUT_REPORT_FILE\t%s' % final_report_sha)
print('HASH\tSUMMARY_FILE\t%s' % final_summary_sha)
print('SUMMARY_PATH\t%s' % SUMMARY)
print('VERDICT\t%s' % verdict)
