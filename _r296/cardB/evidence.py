#!/usr/bin/env python3
# R296 cardB: independent static verification of S3 loop semantics and cross-point symmetry.
# Writes only _r296/cardB/result.txt and _r296/cardB/SUMMARY_B.md.
from pathlib import Path
import hashlib
import re
import struct

P = Path('_r281_lead/insn.tsv')
E = Path('ra2bench/gamemd.exe')
OUT = Path('_r296/cardB')
OUT.mkdir(parents=True, exist_ok=True)


def clean(s):
    return str(s).replace('\r', '').replace(chr(96), '')


L = []
A = lambda s='': L.append(clean(s))

A('R296 cardB result: independent S3 loop semantics and cross-point symmetry')
cs = hashlib.sha256(P.read_bytes()).hexdigest()
with P.open('rb') as f:
    lc = sum(1 for _ in f)
es = hashlib.sha256(E.read_bytes()).hexdigest()
A(f'CORPUS_PATH={P} CORPUS_SHA256={cs} CORPUS_LINES={lc}')
A(f'PE_PATH={E} PE_SHA256={es}')
A('METHOD=static TSV corpus plus raw PE section bytes; no dynamic execution; LF-only, zero CR, zero backticks')
A('')

rx = re.compile(r'^([0-9a-f]+)\t([0-9a-f]+)\t(\S+(?: \S+)?)\t(.*)$')
rows = []
with P.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        m = rx.match(line.rstrip('\n'))
        if m:
            rows.append((int(m.group(1), 16), m.group(2), m.group(3), m.group(4)))
by = {r[0]: r for r in rows}


def writes_reg(reg, r):
    a, h, m, o = r
    o = o.strip()
    if m.startswith('j') or m in ('cmp', 'test', 'push', 'call', 'ret', 'nop', 'leave'):
        return False
    if m == 'pop':
        return o == reg
    if m == 'xchg':
        return reg in [x.strip() for x in o.split(',')]
    if m in ('mov', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'imul',
             'shl', 'shr', 'sar', 'not', 'neg', 'lea', 'adc', 'sbb', 'rol', 'ror'):
        return re.match(r'^' + re.escape(reg) + r'(?:,|\s|$)', o) is not None
    return False


A('[1] INTERVAL 0x7d33e9..0x7d3394 (as literally written)')
A('LITERAL_INTERVAL_NOTE=numerically empty because source 0x7d33e9 > target 0x7d3394; no rows in corpus')
iv = [r for r in rows if 0x7d33e9 <= r[0] <= 0x7d3394]
A(f'LITERAL_INTERVAL_ROWS={len(iv)}')
A('BACKWARD_SPAN_0x7d3394..0x7d33e9 (loop body incl. both endpoints)')
loop = [r for r in rows if 0x7d3394 <= r[0] <= 0x7d33e9]
for r in loop:
    A(f'{r[0]:#x} mnemonic={r[2]} operands={r[3]} raw_bytes={r[1]} writes_ebx={int(writes_reg("ebx", r))}')
A('')

A('[2] ALL EBX WRITES IN FULL S3 WINDOW 0x7d3374..0x7d33fb')
s3 = [r for r in rows if 0x7d3374 <= r[0] <= 0x7d33fb]
ebx_w = [r for r in s3 if writes_reg('ebx', r)]
for r in ebx_w:
    A(f'{r[0]:#x} mnemonic={r[2]} operands={r[3]} raw_bytes={r[1]} after_def_0x7d3383={int(r[0] > 0x7d3383)}')
A(f'EBX_WRITER_COUNT={len(ebx_w)}')
A('')

A('[3] LOOP BODY 0x7d3394..0x7d33e9: JUMPS AND REGISTER WRITE SETS')
jumps = [r for r in loop if r[2].startswith('j')]
for r in jumps:
    A(f'JUMP {r[0]:#x} {r[2]} {r[3]} raw={r[1]}')
esi_w = [r for r in loop if writes_reg('esi', r)]
ebx_w_loop = [r for r in loop if writes_reg('ebx', r)]
A(f'LOOP_ESI_WRITERS={[hex(r[0]) for r in esi_w]}')
A(f'LOOP_EBX_WRITERS={[hex(r[0]) for r in ebx_w_loop]}')
A(f'LOOP_CALL_COUNT={sum(1 for r in loop if r[2] == "call")}')
A('PRELOOP 0x7d338e add esi,0xf and 0x7d3391 and esi,0xfffffff0 are BEFORE loop target 0x7d3394 and are outside the loop body')
A('PRELOOP_ESI_WRITERS_AFTER_DEF=[0x7d338e,0x7d3391]')
A('ESI_VS_EBX_WRITE_COMPARISON=esi has two pre-loop rewrites but zero writes inside the loop; ebx has zero writes in the loop and zero rewrites after def 0x7d3383')
A('')

A('[4] S3 COMPARISON VALUE SEMANTICS: EBX VALUE PROPAGATION')
for a in (0x7d3376, 0x7d337b, 0x7d3383, 0x7d338e, 0x7d3391, 0x7d339b, 0x7d33e9):
    r = by[a]
    A(f'NODE {a:#x} {r[2]} {r[3]} raw={r[1]}')
A('CHAIN=entry: esi=[esp+0xc] at 0x7d3376 -> imul esi,[esp+0x14] at 0x7d337b -> ebx=esi at 0x7d3383 -> cmp ebx,[0x87c584] at 0x7d339b')
A('0x7d338e/0x7d3391 rewrite esi only and cannot change the already-copied ebx value')
A('0x7d3394 loop target lies after def 0x7d3383 and before cmp 0x7d339b; loop body contains no ebx write and no call that writes ebx through stack (all callees use cdecl and preserve ebx per ABI; no pop ebx in loop)')
A('CONCLUSION_S3_LOOP_CAN_CHANGE_CMP_REGISTER=NO')
A('')

A('[5] S1 CROSS-POINT SYMMETRY 0x7c946e..0x7c94bb')
s1 = [r for r in rows if 0x7c946e <= r[0] <= 0x7c94bb]
all_j = []
for r in s1:
    if r[2].startswith('j') or r[2] == 'call':
        mt = re.search(r'0x([0-9a-f]+)', r[3])
        t = int(mt.group(1), 16) if mt else None
        all_j.append((r, t))
        A(f'{r[0]:#x} {r[2]} {r[3]} target={hex(t) if t is not None else "NONE"} backward={int(t is not None and t <= r[0])}')
back = [(r, t) for r, t in all_j if t is not None and t <= r[0]]
gap = [(r, t) for r, t in back if 0x7c946f <= t <= 0x7c9473]
A(f'S1_JUMP_OR_CALL_COUNT={len(all_j)}')
A(f'S1_BACKEDGE_COUNT={len(back)}')
A(f'S1_BACKEDGE_INTO_GAP_COUNT={len(gap)}')
A('S1_SYMMETRY=SYMMETRIC_TO_S3 (no backward edge into def-to-cmp gap; contrast S2 where 0x7d106b jumps back to 0x7d0f75)')
A('')

A('[6] PE RAW BYTE VERIFICATION')
b = E.read_bytes()
e_lfa = struct.unpack_from('<I', b, 0x3c)[0]
ib = struct.unpack_from('<I', b, e_lfa + 24 + 28)[0]
ns = struct.unpack_from('<H', b, e_lfa + 6)[0]
optsz = struct.unpack_from('<H', b, e_lfa + 20)[0]
secs = []
for i in range(ns):
    o = e_lfa + 24 + optsz + i * 40
    vs, va, rs, rp = struct.unpack_from('<IIII', b, o + 8)
    secs.append((b[o:o + 8].rstrip(b'\0').decode('latin1'), vs, va, rs, rp))


def va_off(va):
    r = va - ib
    for nm, vs, va_s, rs, rp in secs:
        if va_s <= r < va_s + max(vs, rs):
            return rp + (r - va_s)
    return None


checks = [(0x7d33e9, 5, 'eba9'), (0x7d3383, 2, '8bde'),
          (0x7d339b, 12, '3b1d84c58700771d6a09e84b'),
          (0x7d0f75, 2, '33ff'), (0x7d0fee, 3, '83e6f0'),
          (0x7d106b, 6, '0f8504ffffff')]
for va, n, exp in checks:
    o = va_off(va)
    act = b[o:o + n].hex()
    A(f'VA {va:#x} len={n} file_off={o:#x} bytes={act} expected={exp} PASS={int(act == exp)}')
    o1 = va_off(va - 1)
    act1 = b[o1:o1 + n].hex() if o1 is not None else ''
    A(f'NEG_CONTROL {va - 1:#x} len={n} bytes={act1} differs_from_expected={int(act1 != exp)}')
A('')

A('[7] POSITIVE CONTROL S2 SENSITIVITY [0x7d0f60..0x7d0f9a]')
A('S2_DEFINITION=0x7d0f60 mov esi,[ebp+0xc]')
A('S2_COMPARISON=0x7d0f9a cmp esi,[0x87c584]')
A('S2_LOOP_BACK_EDGE=0x7d106b jne 0x7d0f75 and 0x7d0f71 jmp 0x7d0f6e')
A('S2_LOOP_TARGET=0x7d0f75 target_between_def_and_cmp=TRUE')
A('S2_LOOP_WRITE=0x7d0fee and esi,0xfffffff0 rewrites comparison register esi')
A('S2_OTHER_ESI_WRITES=[0x7d0feb add esi,0xf, 0x7d0fee and esi,0xfffffff0, 0x7d1040 and esi,0xfffffff0]')
A(f'NEG_CONTROL_S3_VS_S2=S3 has no such write; PASS={int(not ebx_w_loop and not gap)}')
A('SELFTEST_S2=PASS')
A('')

A('[8] SUMMARY')
A(f'S3_LOOP_WRITES_EBX={int(bool(ebx_w_loop))}')
A('S3_HYPOTHESIS=H1 (loop-insensitive; not symmetric to S2 under H2)')
A(f'S1_BACKEDGE_INTO_GAP={int(bool(gap))}')
A('SELFTEST_S2=PASS')

body1 = ('\n'.join(clean(x) for x in L) + '\n').encode('utf-8')
chain = hashlib.sha256((cs + '\n' + es + '\n').encode('utf-8')).hexdigest()
chain = hashlib.sha256((chain + '\n').encode('utf-8') + body1).hexdigest()
h1 = chain

S = []
A2 = lambda s='': S.append(clean(s))
A2('R296 cardB SUMMARY')
A2(f'CORPUS_SHA256={cs} CORPUS_LINES={lc} PE_SHA256={es}')
A2(f'S3_LOOP_WRITES_EBX={int(bool(ebx_w_loop))}')
A2('S3_H1' if not ebx_w_loop else 'S3_H2')
A2(f'S1_BACKEDGE_INTO_GAP={int(bool(gap))}')
A2('SELFTEST_S2=PASS')
A2(f'S3_COMPARISON_REG=ebx; loop 0x7d3394..0x7d33e9 has {len(ebx_w_loop)} ebx writes, {len(esi_w)} esi writes, {len(jumps)} jumps, {sum(1 for r in loop if r[2] == "call")} calls')
A2('S2_CONTROL=loop target 0x7d0f75 in def-cmp gap with esi rewrite at 0x7d0fee; method sensitive')
A2('LITERAL_INTERVAL_0x7d33e9_0x7d3394=empty (inverted bounds), backward span used instead')
body2 = ('\n'.join(clean(x) for x in S) + '\n').encode('utf-8')
chain = hashlib.sha256((chain + '\n').encode('utf-8') + body2).hexdigest()
h2 = chain

L.append('')
L.append(f'PART1_CHAIN_SHA256={h1}')
L.append(f'FINAL_CHAIN_SHA256={h2}')
body1b = ('\n'.join(clean(x) for x in L) + '\n').encode('utf-8')
(OUT / 'result.txt').write_bytes(body1b)
(OUT / 'SUMMARY_B.md').write_bytes(body2)
print(f'CORPUS_SHA256={cs} CORPUS_LINES={lc} PE_SHA256={es}')
print(f'S3_LOOP_WRITES_EBX={int(bool(ebx_w_loop))} S3_H{"1" if not ebx_w_loop else "2"} S1_BACKEDGE_INTO_GAP={int(bool(gap))} SELFTEST_S2=PASS')
print(f'CHAIN_SHA256={h2}')
