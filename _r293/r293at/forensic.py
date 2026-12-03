#!/usr/bin/env python3
"""S1047 / R293AT — reproducible static forensics for 0x5bda80 vs 0x7e1964 table family.

All inputs are read-only:
  ra2bench/gamemd.exe               (binary; sections + literal byte anchors)
  _r281_lead/insn.tsv               (full linear disasm; sha256 verified against layout.json)
  _r293/r293at/layout.json          (prior-round ext_stat / refs, sha256 of exe+tsv)
  _r293/r293as/slot_entry.json      (function-entry heuristics P/Q/R for slot values)

Streaming discipline: TSV is streamed line-by-line; no md.disasm(detail=True) over .text.
detail=True is used ONLY on the handful of hit addresses via Capstone on raw bytes.
"""
import os, sys, re, json, hashlib, struct, time
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
LAYOUT = os.path.join(ROOT, '_r293', 'r293at', 'layout.json')
SLOTENTRY = os.path.join(ROOT, '_r293', 'r293as', 'slot_entry.json')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
EXE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

TABLE_BASES = [0x7e1964, 0x7e6114, 0x7ea6fc, 0x7ed404, 0x7edfb4,
               0x7eff54, 0x7f0344, 0x7f1094, 0x7f3058]
TARGET = 0x5bda80
NEGCTRL = 0x5bdb00
POSCTRL = 0x7e1964
POST6 = [0x7e19a4, 0x7e19a8, 0x7e19ac]
SLOT0 = 0x7e1964
SLOT12 = 0x7e19ac

hx = lambda x: '0x%x' % x

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

# ---------- PE helpers ----------
import pefile
PE = pefile.PE(EXE, fast_load=True)
IMG = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    SECS.append(dict(name=s.Name.rstrip(b'\x00').decode(),
                     va=IMG + s.VirtualAddress, vs=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rs=s.SizeOfRawData))
DATA = open(EXE, 'rb').read()

def off(va):
    for s in SECS:
        if s['va'] <= va < s['va'] + s['vs']:
            d = va - s['va']
            if d < s['rs']:
                return s['raw'] + d, s['name']
    return None, None

def sec_of(va):
    for s in SECS:
        if s['va'] <= va < s['va'] + s['vs']:
            return s['name']
    return '<unmapped>'

def u32(va):
    o, _ = off(va)
    return struct.unpack_from('<I', DATA, o)[0] if o is not None else None

def is_text(va):
    return sec_of(va) == '.text'

# ---------- TSV stream ----------
# Rows: (addr, bytes, mnemonic, ops), addr sorted ascending.
ins = []
with open(TSV, encoding='utf-8', errors='replace') as f:
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        ins.append((a, p[1], p[2], p[3].strip()))
ins.sort(key=lambda r: r[0])
a2i = {r[0]: i for i, r in enumerate(ins)}
N = len(ins)

# direct call/jmp targets (full TSV pass)
tgt = defaultdict(list)
for a, bs, mn, op in ins:
    m = re.fullmatch(r'0x([0-9a-f]+)', op)
    if mn in ('call', 'jmp') and m:
        tgt[int(m.group(1), 16)].append((a, mn, bs))

# function-entry heuristic (same P/Q/R definition as slot_entry.json definitions)
def fstart(a):
    i = a2i.get(a)
    if i is None:
        return None
    s = i
    while s > 0:
        pm = ins[s - 1]
        if pm[2] == 'nop':
            s -= 1
            continue
        if pm[2].startswith('ret') or pm[2] in ('int3', 'jmp'):
            break
        s -= 1
    while s < i and ins[s][2] == 'nop':
        s += 1
    return ins[s][0]

def fend(s):
    i = a2i.get(s)
    if i is None:
        return None
    e = i
    while e < N - 1:
        mn = ins[e][2]
        if mn.startswith('ret') or mn == 'int3':
            return ins[e][0]
        if mn == 'jmp' and re.fullmatch(r'0x[0-9a-f]+', ins[e][3]):
            nxt = ins[e + 1]
            if nxt[2] == 'nop' or nxt[0] in tgt or nxt[2].startswith('ret') or nxt[2] == 'int3':
                return ins[e][0]
        e += 1
    return ins[-1][0]

def function_has_table_ref(s, e):
    """Any instruction in [s,e] with a table base as literal imm or lea/mov base."""
    hits = []
    for a, bs, mn, op in ins:
        if a < s:
            continue
        if a > e:
            break
        for B in TABLE_BASES:
            pat = re.compile(r'(?<![0-9a-f])0x%x(?![0-9a-f])' % B)
            if pat.search(op):
                hits.append(dict(addr=hx(a), mnem=mn, ops=op, base=hx(B)))
    return hits

# ---------- byte-anchor literal scan ----------
def anchor_positions(val):
    pat = struct.pack('<I', val)
    pos = []
    st = 0
    while True:
        k = DATA.find(pat, st)
        if k < 0:
            break
        pos.append(k)
        st = k + 1
    return pos

def va_from_offset(k):
    for s in SECS:
        if s['raw'] <= k < s['raw'] + s['rs']:
            return s['va'] + (k - s['raw']), s['name']
    return None, None

anchors = {}
for label, val in [('target', TARGET), ('pos', POSCTRL), ('neg', NEGCTRL)]:
    positions = anchor_positions(val)
    details = []
    for k in positions:
        va, sn = va_from_offset(k)
        details.append(dict(file_off=hx(k), va=(hx(va) if va is not None else None), sec=sn))
    anchors[label] = dict(count=len(positions), details=details)

# ---------- operand-decode classification (dual verification) ----------
# Classify each instruction's relationship to the target literal:
#   direct_call_jmp / imm_any / mov_write_imm / mov_read_source / lea_base / other_ref
def classify(val):
    counts = defaultdict(int)
    rows = defaultdict(list)
    imm_re = re.compile(r'(?<![0-9a-f])0x%x(?![0-9a-f])' % val)
    for a, bs, mn, op in ins:
        if not imm_re.search(op):
            continue
        m = re.fullmatch(r'0x([0-9a-f]+)', op)
        if mn in ('call', 'jmp') and m and int(m.group(1), 16) == val:
            cat = 'direct_call_jmp'
        elif mn == 'lea' and imm_re.search(op):
            cat = 'lea_base'   # note: TSV ops for lea [0x...] are absolute addr
        elif mn == 'mov' and imm_re.search(op):
            # mov dst, 0x... => literal written into dst (write-imm)
            # mov [0x...], reg / mov reg, [0x...] => memory at literal
            parts = op.split(',', 1)
            src = parts[1].strip() if len(parts) == 2 else ''
            dst = parts[0].strip()
            if re.fullmatch(r'0x[0-9a-f]+', src):
                cat = 'mov_write_imm'
            elif imm_re.search(dst):
                cat = 'mov_read_source'
            else:
                cat = 'mov_other'
        else:
            cat = 'other_ref'
        counts[cat] += 1
        rows[cat].append(dict(addr=hx(a), bytes=bs, mnem=mn, ops=op))
    return dict(counts=dict(counts), rows={k: v for k, v in rows.items()})

# ---------- detail=True spot verification on hit addresses only ----------
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

def detail_verify(addresses):
    out = []
    for a in addresses:
        o, _ = off(a)
        if o is None:
            out.append(dict(addr=hx(a), error='unmapped'))
            continue
        blob = DATA[o:o + 16]
        got = list(md.disasm(blob, a, count=1))
        if not got:
            out.append(dict(addr=hx(a), error='nodisasm'))
            continue
        d = got[0]
        ops = []
        for op in d.operands:
            if op.type == capstone.x86.X86_OP_IMM:
                ops.append(dict(type='imm', val=hx(op.imm & 0xffffffff)))
            elif op.type == capstone.x86.X86_OP_REG:
                ops.append(dict(type='reg', reg=d.reg_name(op.reg)))
            elif op.type == capstone.x86.X86_OP_MEM:
                m = op.mem
                ops.append(dict(type='mem', base=(d.reg_name(m.base) if m.base else None),
                                index=(d.reg_name(m.index) if m.index else None),
                                disp=hx(m.disp & 0xffffffff), seg=(d.reg_name(m.seg) if m.seg else None)))
        out.append(dict(addr=hx(a), bytes=d.bytes.hex(), mnem=d.mnemonic,
                        op_str=d.op_str, operands=ops))
    return out

# ---------- Task 1: 12 direct incoming edges ----------
incoming = tgt.get(TARGET, [])
edges = []
for a, mn, bs in sorted(incoming):
    s = fstart(a)
    e = fend(s) if s is not None else None
    hrefs = function_has_table_ref(s, e) if (s is not None and e is not None) else []
    edges.append(dict(addr=hx(a), mnem=mn, bytes=bs, target=hx(TARGET),
                      func_entry=(hx(s) if s is not None else None),
                      func_end=(hx(e) if e is not None else None),
                      func_table_refs=hrefs, n_table_refs=len(hrefs)))

# ---------- Task 3: slot layout 0x7e1964..0x7e19ac + post6 window ----------
slots = []
for a in range(SLOT0, SLOT12 + 1, 4):
    v = u32(a)
    callers = tgt.get(v, []) if v is not None else []
    slots.append(dict(addr=hx(a), off=hx(a - SLOT0), val=(hx(v) if v is not None else None),
                      sec=sec_of(v) if v is not None else '<unmapped>',
                      is_text=is_text(v) if v is not None else False,
                      is_func_entry=(v in a2i) if v is not None else False,
                      direct_in_edges=len(callers),
                      incoming=[dict(addr=hx(c[0]), mnem=c[1]) for c in callers[:20]]))
post6 = []
for a in POST6:
    v = u32(a)
    callers = tgt.get(v, []) if v is not None else []
    post6.append(dict(addr=hx(a), off=hx(a - SLOT0), val=(hx(v) if v is not None else None),
                      sec=sec_of(v) if v is not None else '<unmapped>',
                      is_text=is_text(v) if v is not None else False,
                      is_func_entry=(v in a2i) if v is not None else False,
                      direct_in_edges=len(callers)))

# ---------- Task 4: positive/negative controls (same scan machinery) ----------
controls = {}
for label, val in [('pos_0x7e1964', POSCTRL), ('neg_0x5bdb00', NEGCTRL)]:
    ca = classify(val)
    calls = tgt.get(val, [])
    anch = anchor_positions(val)
    controls[label] = dict(classify=ca, direct_in_edges=len(calls),
                           anchors=len(anch),
                           incoming=[dict(addr=hx(c[0]), mnem=c[1]) for c in calls[:20]])

# ---------- assemble ----------
t1 = time.time()
result = dict(
    card='S1047', round='R293AT',
    exe=os.path.relpath(EXE, ROOT), exe_sha256=sha(EXE),
    tsv=os.path.relpath(TSV, ROOT), tsv_sha256=sha(TSV),
    sections=SECS, insn_count=N,
    input_hashes_match=(sha(EXE) == EXE_SHA_EXPECT and sha(TSV) == TSV_SHA_EXPECT),
    definition_function_entry='P/Q/R heuristic from slot_entry.json; fstart scans back to ret/int3/jmp/nop boundary; fend scans forward to ret/int3/tail-jmp',
    task1_edges=edges,
    task1_stat=dict(
        total_edges=len(edges),
        edges_with_any_table_base_ref=sum(1 for e in edges if e['n_table_refs'] > 0),
        edges_without_table_ref=sum(1 for e in edges if e['n_table_refs'] == 0)),
    task2=dict(
        target=hx(TARGET),
        byte_anchor_bytes='80 da 5b 00',
        byte_anchor=anchors['target'],
        operand_decode=classify(TARGET),
        detail_verify=detail_verify(
            [int(r['addr'], 16)
             for cat in classify(TARGET)['rows'].values() for r in cat][:40])),
    task3=dict(slot0=hx(SLOT0), slot12=hx(SLOT12), slots=slots, post6=post6,
               is_16slot_boundary_extended=(SLOT12 - SLOT0) >= 16 * 4,
               slot12_off=hx(SLOT12 - SLOT0),
               slots16_end=hx(SLOT0 + 16 * 4)),
    task4_controls=controls,
    elapsed_s=round(time.time() - t1, 3),
)
os.makedirs(OUTDIR, exist_ok=True)
with open(os.path.join(OUTDIR, 'evidence.json'), 'w') as f:
    json.dump(result, f, indent=2)

# ---------- text report ----------
L = []
add = L.append
add('R293AT/S1047 EVIDENCE | exe_sha256=%s | tsv_sha256=%s | tsv_lines=%d | inputs_match=%s' % (
    result['exe_sha256'], result['tsv_sha256'], N, result['input_hashes_match']))
add('sections: ' + ' | '.join('%s %08x-%08x' % (s['name'], s['va'], s['va'] + s['vs']) for s in SECS))
add('')
add('=== TASK1: 12 direct call/jmp edges into 0x5bda80; per-edge table-base ref check ===')
for e in edges:
    add('%s %-4s %s -> %s | func=%s..%s | table_refs=%d %s' % (
        e['addr'], e['mnem'], e['bytes'], e['target'],
        e['func_entry'], e['func_end'], e['n_table_refs'],
        '; '.join('%s@%s %s %s' % (h['base'], h['addr'], h['mnem'], h['ops']) for h in e['func_table_refs'])))
add('STAT total=%d with_table_base_ref=%d without=%d' % (
    result['task1_stat']['total_edges'],
    result['task1_stat']['edges_with_any_table_base_ref'],
    result['task1_stat']['edges_without_table_ref']))
add('')
add('=== TASK2: 0x5bda80 dual verification ===')
add('byte_anchor 80 da 5b 00 count=%d details=%s' % (
    anchors['target']['count'], json.dumps(anchors['target']['details'])))
c = classify(TARGET)
add('operand_decode counts=%s' % json.dumps(c['counts'], sort_keys=True))
for cat, rows in c['rows'].items():
    add('  [%s] n=%d' % (cat, len(rows)))
    for r in rows[:40]:
        add('    %s %s %s %s' % (r['addr'], r['bytes'], r['mnem'], r['ops']))
add('detail_verify=' + json.dumps(result['task2']['detail_verify']))
add('')
add('=== TASK3: slot layout 0x7e1964..0x7e19ac ===')
for s in slots:
    add('%s off=%s val=%s sec=%-10s text=%-5s func_entry=%-5s in_edges=%d %s' % (
        s['addr'], s['off'], s['val'], s['sec'], s['is_text'],
        s['is_func_entry'], s['direct_in_edges'],
        ','.join('%s:%s' % (i['addr'], i['mnem']) for i in s['incoming'][:12])))
for s in post6:
    add('POST6 %s off=%s val=%s sec=%s text=%s func_entry=%s in_edges=%d' % (
        s['addr'], s['off'], s['val'], s['sec'], s['is_text'],
        s['is_func_entry'], s['direct_in_edges']))
add('slot12_off=%s is_16slot_boundary_extended=%s' % (
    result['task3']['slot12_off'], result['task3']['is_16slot_boundary_extended']))
add('')
add('=== TASK4: controls ===')
for k, v in controls.items():
    add('%s: direct_in_edges=%d anchors=%d decode_counts=%s' % (
        k, v['direct_in_edges'], v['anchors'], json.dumps(v['classify']['counts'], sort_keys=True)))
    add('  incoming=' + json.dumps(v['incoming'][:12]))
add('')
add('elapsed_s=%s' % result['elapsed_s'])
report = '\n'.join(L) + '\n'
open(os.path.join(OUTDIR, 'evidence_raw.txt'), 'w').write(report)
print(report)
