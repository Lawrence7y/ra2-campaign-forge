#!/usr/bin/env python3
# R291P lead recalc. Static only, one pass, positive and negative controls.
import hashlib
import json
import re
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
SYM = ROOT / 'out/reverse/symbols.json'
BASE = ROOT / '_r291/r291p'
SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

lines = []
def emit(s=''):
    lines.append(str(s))

exe = EXE.read_bytes()
sha = hashlib.sha256(exe).hexdigest()
pe = int.from_bytes(exe[0x3c:0x40], 'little')
assert exe[pe:pe+4] == b'PE\0\0'
nsec = int.from_bytes(exe[pe+6:pe+8], 'little')
opt = int.from_bytes(exe[pe+20:pe+22], 'little')
secs = []
for i in range(nsec):
    o = pe + 24 + opt + i*40
    name = exe[o:o+8].rstrip(b'\0').decode('latin1', 'replace')
    vs, va, rs, po = [int.from_bytes(exe[o+8+j*4:o+12+j*4], 'little') for j in range(4)]
    secs.append((name, va, vs, po, rs))
def va_bytes(va, n):
    rva = va - 0x400000
    for name, sva, vs, po, rs in secs:
        if sva <= rva < sva + max(vs, rs):
            return exe[po+rva-sva:po+rva-sva+n]
    raise ValueError(hex(va))

rows = []
for ln, line in enumerate(TSV.open(encoding='utf-8', errors='replace'), 1):
    p = line.rstrip('\r\n').split('\t')
    if len(p) >= 4:
        try:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError:
            pass
rows.sort()
idx = {r[0]: i for i, r in enumerate(rows)}
C = json.load(SYM.open(encoding='utf-8'))['classes']

def operand_has(o, t):
    return re.search(r'(?<![0-9a-f])0x%x(?![0-9a-f])' % t, o, re.I) is not None
def hits(t):
    return [r for r in rows if operand_has(r[3], t)]
def cls_of(t):
    out = []
    for k, v in C.items():
        s = str(v.get('vtable_va', ''))
        if re.fullmatch(r'0*[0-9a-f]+', s, re.I) and int(s, 16) == t:
            out.append((k, v))
    return out
def nearest_ret_before(va):
    return max(r[0] for r in rows if r[0] < va and r[2].startswith('ret'))

checks = []
def chk(name, cond, detail=''):
    ok = bool(cond)
    checks.append(ok)
    emit(('PASS' if ok else 'FAIL') + ' ' + name + (' | ' + detail if detail else ''))

emit('R291P LEAD RECALC - STATIC ONLY')
chk('L01 PE sha256 matches cards', sha == SHA_EXPECT, sha)
chk('L02 TSV rows = 1392706', len(rows) == 1392706, str(len(rows)))
chk('L03 TSV strictly ascending', all(rows[i][0] < rows[i+1][0] for i in range(len(rows)-1)))
chk('L04 PE has 5 sections', nsec == 5, str(nsec))
chk('L05 classes = 988', len(C) == 988, str(len(C)))

cc = cls_of(0x7e1af4); vec = cls_of(0x7eee54); mgm = cls_of(0x7eed60); dyn = cls_of(0x7eee34)
chk('L06 0x7e1af4 unique CCINIClass', len(cc) == 1 and cc[0][0] == 'CCINIClass' and cc[0][1].get('vfunc_count') == 1)
chk('L07 0x7eee54 unique VectorClass', len(vec) == 1 and vec[0][0] == '?$VectorClass@PAVMultiplayerTeam@@' and vec[0][1].get('vfunc_count') == 7)
chk('L08 0x7eed60 unique MultiplayerGameMode', len(mgm) == 1 and mgm[0][0] == 'MultiplayerGameMode' and mgm[0][1].get('vfunc_count') == 52)
chk('L09 0x7eee34 unique DynamicVectorClass', len(dyn) == 1 and dyn[0][0] == '?$DynamicVectorClass@PAVMultiplayerTeam@@' and dyn[0][1].get('vfunc_count') == 7)
chk('L10 vector slot3 = 0x5d83e0', int(vec[0][1]['vfuncs'][3], 16) == 0x5d83e0)
chk('L11 dynamic vector slot3 = 0x5d80b0', int(dyn[0][1]['vfuncs'][3], 16) == 0x5d80b0)
chk('L12 MGM slot0 = 0x5d7f20 slot3 = 0x5c0e50', [int(mgm[0][1]['vfuncs'][i], 16) for i in (0, 3)] == [0x5d7f20, 0x5c0e50])

for label, va, expect in (
    ('L13 0x5d6826 bytes', 0x5d6826, 'c706f41a7e00'),
    ('L14 0x5d5c23 bytes', 0x5d5c23, 'c707f41a7e00'),
    ('L15 0x5d5d89 bytes', 0x5d5d89, 'c70754ee7e00'),
    ('L16 0x5d5b80 bytes', 0x5d5b80, 'c7460834ee7e00'),
    ('L17 0x5d5d56 bytes', 0x5d5d56, 'ff500c'),
):
    raw = va_bytes(va, len(expect)//2).hex()
    row = rows[idx[va]]
    chk(label, raw == expect and row[1] == expect, 'pe=' + raw + ' tsv=' + row[1])

chk('L18 exact 0x7e1af4 installs include two sites', {r[0] for r in hits(0x7e1af4) if r[2].startswith('mov')} >= {0x5d5c23, 0x5d6826})
chk('L19 exact 0x7eee54 stores = 4', len(hits(0x7eee54)) == 4, ','.join(hex(r[0]) for r in hits(0x7eee54)))
chk('L20 off-by-one vtables zero', all(len(hits(t)) == 0 for t in (0x7e1af5, 0x7eee55, 0x7eed61)))
chk('L21 nearest ret before 0x5d6826 = 0x5d67a2', nearest_ret_before(0x5d6826) == 0x5d67a2, hex(nearest_ret_before(0x5d6826)))
chk('L22 nearest ret before 0x5d5c23 = 0x5d5b5a', nearest_ret_before(0x5d5c23) == 0x5d5b5a, hex(nearest_ret_before(0x5d5c23)))
chk('L23 0x7c8e17 is executable call target', 0x7c8e17 in idx and sum(1 for r in hits(0x7c8e17) if r[2] == 'call') == 2832)

i56 = idx[0x5d5d56]
chk('L24 slot3 call at 0x5d5d56 precedes reinstall 0x5d5d89', 0x5d5d56 < 0x5d5d89 and rows[i56][2] == 'call' and rows[i56][3] == 'dword ptr [eax + 0xc]')
chk('L25 constructor +8 vtable at 0x5d5b80 is DynamicVectorClass', any(r[0] == 0x5d5b80 and operand_has(r[3], 0x7eee34) for r in rows))
chk('L26 dynamic landing point is not fixed by call site', int(vec[0][1]['vfuncs'][3], 16) != int(dyn[0][1]['vfuncs'][3], 16))

for t in (0x5c0e50, 0x5d7f20):
    d = [r for r in rows if r[2] in ('call', 'jmp') and operand_has(r[3], t)]
    d1 = [r for r in rows if r[2] in ('call', 'jmp') and operand_has(r[3], t+1)]
    chk('L27 direct refs %s = 0' % hex(t), len(d) == 0 and len(d1) == 0, 'exact=%d off1=%d' % (len(d), len(d1)))

paths = [
    BASE / 'cardA/cardA.py', BASE / 'cardA/cardA.txt',
    BASE / 'cardB/cardB.py', BASE / 'cardB/cardB.txt',
    BASE / 'audit/audit.txt', BASE / 'EVIDENCE_R291P.md',
]
for p in paths:
    d = p.read_bytes()
    chk('L28 format ' + p.relative_to(ROOT).as_posix(), d.count(b'\r') == 0 and d.count(b'\x60') == 0 and b'\x00' not in d,
        'bytes=%d CR=%d BT=%d' % (len(d), d.count(b'\r'), d.count(b'\x60')))

a = (BASE / 'cardA/cardA.txt').read_text(errors='replace')
b = (BASE / 'cardB/cardB.txt').read_text(errors='replace')
chk('L29 cardA corrected nearest ret', '0x5d67a2' in a and '0x5d674c' not in a)
chk('L30 cardB no dynamic landing assertion', 'target 0x5d83e0 via 0x7eee54' not in b and a.count('landing point is dynamic') == 0)
chk('L31 both cards self-check pass', 'SELF-CHECK FAIL count: 0' in a and all(l.startswith('PASS') for l in b.splitlines() if l.startswith(('PASS', 'FAIL'))) and 'FAIL |' not in b)

emit('')
emit('RECALC_TOTAL=%d PASS=%d FAIL=%d' % (len(checks), sum(checks), len(checks)-sum(checks)))
text = '\n'.join(lines) + '\n'
assert '\r' not in text and chr(96) not in text
out = BASE / 'lead_recalc.txt'
out.write_bytes(text.encode('utf-8'))
print(text)
print('WROTE', out)
