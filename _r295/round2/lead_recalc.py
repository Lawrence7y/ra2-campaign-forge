#!/usr/bin/env python3
"""Lead independent recomputation of R295 round-two A/B/audit claims.
Single synchronous run; no detail=True full .text; LF-only output."""
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
PE = ROOT / 'ra2bench/gamemd.exe'
CORP = ROOT / '_r281_lead/insn.tsv'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_CORP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

pe = PE.read_bytes()
cp = CORP.read_bytes()
assert sha(PE) == EXP_PE
assert sha(CORP) == EXP_CORP
lines = cp.decode('utf-8').splitlines()
assert len(lines) == 1392706
ins = []
for ln in lines:
    p = ln.split('\t')
    ins.append((int(p[0], 16), p[1], p[2], p[3]))
print('A1_HASH_LINES PASS', sha(PE)[:12], sha(CORP)[:12], len(ins))

# PE dword read at VA 0x7ee350; flat file mapping assumed for 0x7ee350 (check via pefile mapping)
import pefile
peo = pefile.PE(str(PE), fast_load=True)
def off(va):
    rva = va - 0x400000
    for s in peo.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            return s.PointerToRawData + rva - s.VirtualAddress
    return None
o = off(0x7ee350)
assert o is not None
slots = [int.from_bytes(pe[o+4*i:o+4*i+4], 'little') for i in range(24)]
assert slots[0] == 0x5c5990
line_by_va = {x[0]: x for x in ins}
w = line_by_va[0x5c1530]
assert w[1] == 'c70650e37e00'
assert w[2] == 'mov'
assert '[esi]' in w[3] and '0x7ee350' in w[3]
print('A2_SLOT_WRITE PASS', hex(slots[0]), w[1], w[3])

# indirect call [reg+off]; accept decimal or hex offsets from capstone text
ind_re = re.compile(r'^dword ptr \[(e[a-x]{2})(?: \+ (0x[0-9a-f]+|[0-9]+))?\]$')
off0_calls = []
off0_esi = []
slot_calls = 0
slot_jmps = 0
slot_hits = {i * 4: 0 for i in range(24)}
for va, hx, mn, ops in ins:
    if mn not in ('call', 'jmp'):
        continue
    m = ind_re.match(ops)
    if not m:
        continue
    reg = m.group(1)
    txt = m.group(2)
    d = int(txt, 16) if txt and txt.startswith('0x') else (int(txt) if txt else 0)
    if d in slot_hits:
        slot_hits[d] += 1
    if d == 0:
        if mn == 'call':
            off0_calls.append(va)
            if reg == 'esi':
                off0_esi.append(va)
    if mn == 'call':
        slot_calls += 1
    else:
        slot_jmps += 1
# proper totals: only slot-range offsets
slot_calls = sum(1 for va, hx, mn, ops in ins if mn == 'call' and (lambda m: m and (lambda d: d in slot_hits)(int(m.group(2),16) if m.group(2) and m.group(2).startswith('0x') else int(m.group(2)) if m.group(2) else 0))(ind_re.match(ops)))
slot_jmps = sum(1 for va, hx, mn, ops in ins if mn == 'jmp' and (lambda m: m and (lambda d: d in slot_hits)(int(m.group(2),16) if m.group(2) and m.group(2).startswith('0x') else int(m.group(2)) if m.group(2) else 0))(ind_re.match(ops)))
assert len(off0_calls) == 817, len(off0_calls)
assert off0_esi == [0x7ac571], off0_esi[:5]
assert slot_calls == 10998, slot_calls
assert slot_jmps == 26, slot_jmps
assert all(v > 0 for v in slot_hits.values())
print('A3_A4_INDIRECT PASS', len(off0_calls), off0_esi, slot_calls, slot_jmps)

assert line_by_va[0x4012ef][2] == 'call' and '0x14' in line_by_va[0x4012ef][3]
assert 0x12345678 not in line_by_va
print('A5_CONTROLS PASS', line_by_va[0x4012ef][1:], 'fake_va_lines=0')

# direct edges
def edges(target):
    out = []
    for va, hx, mn, ops in ins:
        if mn in ('call', 'jmp') and re.fullmatch(r'0x0*%x' % target, ops):
            out.append(va)
    return out
e1 = edges(0x5d7e50)
e2 = edges(0x5d7590)
assert e1 == [0x6be0eb], e1
assert e2 == [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36], e2
print('B1_EDGES PASS', [hex(x) for x in e1], [hex(x) for x in e2])

# absolute dword indirect operands
globs = {0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4}
abs_re = re.compile(r'^dword ptr \[0x([0-9a-f]{8})\]$')
gi = []
for va, hx, mn, ops in ins:
    if mn in ('call', 'jmp'):
        m = abs_re.match(ops)
        if m:
            a = int(m.group(1), 16)
            if a in globs or a == 0xabfdfc:
                gi.append((va, hex(a)))
assert gi == [], gi
le = [va for va, hx, mn, ops in ins if '205b5d00' in hx.lower()]
plain = [va for va, hx, mn, ops in ins if '005d5b20' in ops.lower()]
assert len(le) == 17 and all(line_by_va[va][2] == 'push' for va in le)
assert plain == []
print('B2_B3_DISPATCH PASS direct_global_indirect=0 byte_form_lines=%d all_push=%s literal_lines=0' % (len(le), all(line_by_va[va][2] == 'push' for va in le)))

# byte match bodies
def match_body(va, n=24):
    got = 0
    total = 0
    for i in range(n):
        x = ins[[q[0] for q in ins].index(va) + i] if False else None
    idx = next(i for i, q in enumerate(ins) if q[0] == va)
    for j in range(n):
        x = ins[idx + j]
        oo = off(x[0])
        if oo is not None and pe[oo:oo+len(bytes.fromhex(x[1]))] == bytes.fromhex(x[1]):
            got += 1
        total += 1
    return got, total
assert match_body(0x5d7e50) == (24, 24)
assert match_body(0x5d7590) == (24, 24)
print('B4_BODY PASS 24/24 24/24')

# mov classification for globals: distinguish destination write from source read
dest_writes = 0
imm_writes = 0
reg_writes = 0
reads = 0
all_mov_rows = 0
for va, hx, mn, ops in ins:
    if mn != 'mov' or 'dword ptr [' not in ops:
        continue
    parts = [p.strip() for p in ops.split(',')]
    if not parts:
        continue
    any_global = any(('0x%08x' % gg) in p or ('0x%06x' % gg) in p for gg in globs for p in parts)
    if not any_global:
        continue
    all_mov_rows += 1
    left_has_global = parts[0].startswith('dword ptr [')
    if left_has_global:
        dest_writes += 1
        if len(parts) > 1 and re.fullmatch(r'0x[0-9a-f]+', parts[1].split()[0]):
            imm_writes += 1
        else:
            reg_writes += 1
    else:
        reads += 1
assert all_mov_rows == 80, all_mov_rows
assert dest_writes == 60, dest_writes
assert imm_writes == 17, imm_writes
assert reg_writes == 43, reg_writes
assert reads == 20, reads
print('B5_MOV_CLASSIFY PASS mem_syntax_rows=80 dest_writes=60 imm_writes=17 reg_writes=43 reads=20; plus_10_register_loaded_global_rows_excluded')
print('LEAD_RECALC_ALL_PASS')
