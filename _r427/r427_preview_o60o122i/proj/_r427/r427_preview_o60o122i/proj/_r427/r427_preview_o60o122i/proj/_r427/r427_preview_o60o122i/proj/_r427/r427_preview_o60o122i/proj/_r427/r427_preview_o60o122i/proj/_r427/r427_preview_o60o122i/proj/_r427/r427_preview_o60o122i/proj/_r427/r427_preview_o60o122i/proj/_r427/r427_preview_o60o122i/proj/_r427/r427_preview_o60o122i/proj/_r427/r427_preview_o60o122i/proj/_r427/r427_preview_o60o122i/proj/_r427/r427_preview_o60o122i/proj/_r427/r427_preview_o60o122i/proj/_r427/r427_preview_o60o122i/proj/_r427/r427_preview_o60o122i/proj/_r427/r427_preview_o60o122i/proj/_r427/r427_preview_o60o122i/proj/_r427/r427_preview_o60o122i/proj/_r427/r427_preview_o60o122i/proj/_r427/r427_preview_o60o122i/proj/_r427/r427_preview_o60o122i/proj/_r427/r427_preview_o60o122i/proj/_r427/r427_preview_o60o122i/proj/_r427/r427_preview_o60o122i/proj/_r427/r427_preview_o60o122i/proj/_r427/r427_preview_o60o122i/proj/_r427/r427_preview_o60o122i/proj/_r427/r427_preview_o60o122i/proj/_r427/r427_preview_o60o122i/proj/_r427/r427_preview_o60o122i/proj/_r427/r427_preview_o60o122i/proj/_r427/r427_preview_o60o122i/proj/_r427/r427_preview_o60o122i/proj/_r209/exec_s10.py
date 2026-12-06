#!/usr/bin/env python3
# R209-s10 EXEC: independent recomputation, single-shot evidence collection.
import json, struct, hashlib, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(PROJECT, 'ra2bench', 'gamemd.exe')
OUTDIR = os.path.join(PROJECT, '_r209')
os.makedirs(OUTDIR, exist_ok=True)

pe = pefile.PE(BIN, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
raw = open(BIN, 'rb').read()

SECS = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode('latin1')
    va = IB + s.VirtualAddress
    SECS.append((nm, va, s.PointerToRawData, max(s.Misc_VirtualSize, s.SizeOfRawData), s.Misc_VirtualSize))
SEC = {n: (va, pr, vs) for n, va, pr, mx, vs in SECS}

def in_sec(va, name):
    base, pr, vs = SEC[name]
    return base <= va < base + vs

def r2o(va):
    for n, base, pr, mx, vs in SECS:
        if base <= va < base + mx:
            o = pr + (va - base)
            return o if o < len(raw) else None
    return None

def dw(va):
    o = r2o(va)
    return struct.unpack_from('<I', raw, o)[0] if o is not None and o + 4 <= len(raw) else None

def cstr(va, limit=256):
    o = r2o(va)
    if o is None:
        return None
    e = raw.find(b'\x00', o, min(len(raw), o + limit))
    if e < 0:
        return None
    return raw[o:e].decode('latin1')

def hexb(va, n):
    o = r2o(va)
    return raw[o:o + n].hex() if o is not None else None

lines = []
def emit(s=''):
    lines.append(str(s))

def sec_of(va):
    for n, base, pr, mx, vs in SECS:
        if base <= va < base + vs:
            return n
    return None

emit('=== R209-s10 EXEC independent recomputation ===')
emit('binary: %s  size=%d  ImageBase=%#x' % (BIN, len(raw), IB))
for n, va, pr, mx, vs in SECS:
    emit('section %-8s VA=%#x..%#x raw=%#x vsize=%#x' % (n, va, va + vs, pr, vs))

# ---------- shared structure maps ----------
DATA_SECS = ['.rdata', '.data']
def aligned_range(name):
    base, pr, vs = SEC[name]
    lo = (base + 3) & ~3
    hi = base + vs - 0x10
    return range(lo, hi, 4)

# valid TD: name C-string at TD+8 begins with '.?A'
valid_td = {}
for nm in DATA_SECS:
    for va in aligned_range(nm):
        n = cstr(va + 8)
        if n and n.startswith('.?A'):
            valid_td[va] = n
emit('valid TD count (aligned, name at TD+8 starts .?A): %d' % len(valid_td))

# COL: dw[col]==0 and dw[col+0xc] is valid TD
cols = {}
for nm in DATA_SECS:
    for va in aligned_range(nm):
        if dw(va) == 0:
            td = dw(va + 0xc)
            if td in valid_td:
                cols[va] = td
emit('COL count: %d' % len(cols))

# vfptr: dw[vfptr-4] is a COL address
T1 = len(cols)
vfptrs = {}
for nm in DATA_SECS:
    base, pr, vs = SEC[nm]
    for va in aligned_range(nm):
        c = dw(va - 4)
        if c in cols:
            vfptrs[va] = c
emit('vfptr-with-COL count (all classes): %d' % len(vfptrs))
emit('T1 实测=%d 主会话=1218 %s' % (T1, '一致' if T1 == 1218 else '不一致'))

# ---------- T2: container template vtables ----------
def kind_of(name):
    if 'DynamicVectorClass@' in name:
        return 'DynamicVectorClass'
    if 'VectorClass@' in name:
        return 'VectorClass'
    if 'TypeList@' in name:
        return 'TypeList'
    return None

containers = {}
for v, c in vfptrs.items():
    k = kind_of(valid_td[cols[c]])
    if k:
        containers[v] = k
kc = {}
for v, k in containers.items():
    kc[k] = kc.get(k, 0) + 1
T2 = len(containers)
emit('T2 实测=%d 主会话=409 %s ; breakdown=%s 主会话=200/195/14' % (
    T2, '一致' if T2 == 409 else '不一致', dict(sorted(kc.items()))))

# ---------- T3: 7 consecutive .text slots ----------
TEXT_LO, TEXT_PR, TEXT_VS = SEC['.text']
TEXT_HI = TEXT_LO + TEXT_VS
slot_counts = []
bad3 = []
for v in containers:
    n = 0
    p = v
    while n < 64:
        d = dw(p)
        if d is None or not (TEXT_LO <= d < TEXT_HI):
            break
        n += 1
        p += 4
    slot_counts.append(n)
    if n != 7:
        bad3.append((hex(v), n))
T3 = len(bad3)
emit('T3 container tables with !=7 consecutive .text slots: %d ; examples=%s' % (T3, bad3[:8]))
emit('T3 实测(例外数)=%d 主会话=0(恰好7) %s' % (T3, '一致' if T3 == 0 else '不一致'))

# ---------- T4: 73-byte isomorphic body ----------
PROTO = 0x512ae0
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
proto_bytes = raw[r2o(PROTO):r2o(PROTO) + 96]
insns = list(md.disasm(proto_bytes, PROTO, count=24))
size = sum(i.size for i in insns)
rets = [i for i in insns if i.mnemonic.startswith('ret')]
emit('prototype %#x: insns=%d bytes=%d rets=%d' % (PROTO, len(insns), size, [i.mnemonic for i in rets]))
emit('prototype bytes: %s' % raw[r2o(PROTO):r2o(PROTO) + size].hex())
for i in insns:
    emit('  %#x: %-24s %s' % (i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str))

pattern = bytearray(raw[r2o(PROTO):r2o(PROTO) + size])
mask = bytearray([1] * size)
masked_desc = []
for i in insns:
    if i.mnemonic.startswith('call'):
        for op in i.operands:
            if op.type == 3:  # IMM
                off = i.imm_offset
                for j in range(off, off + i.imm_size):
                    if j < size:
                        mask[j] = 0
                masked_desc.append(('call-rel32', hex(i.address), hex(op.imm)))
    if i.mnemonic.startswith('mov'):
        for op in i.operands:
            if op.type == 3:
                v = op.imm
                if (TEXT_LO <= v < TEXT_HI) or any(
                        SEC[n][0] <= v < SEC[n][0] + SEC[n][2] for n in DATA_SECS):
                    off = i.imm_offset
                    for j in range(off, off + i.imm_size):
                        if j < size:
                            mask[j] = 0
                    masked_desc.append(('mov-imm', hex(i.address), hex(v)))
emit('masked operands: %s' % masked_desc)
emit('mask pattern: %s' % bytes(mask).hex())

# longest contiguous compare run as anchor
best_s, best_e, cs_ = 0, 0, 0
for j in range(size):
    if mask[j]:
        if j == cs_ or mask[j - 1] == 0:
            pass
    if mask[j] and (j == 0 or mask[j - 1] == 0):
        cs_ = j
    if mask[j]:
        if j - cs_ + 1 > best_e - best_s:
            best_s, best_e = cs_, j + 1
anchor = bytes(pattern[best_s:best_e])
emit('anchor off=%d len=%d hex=%s' % (best_s, len(anchor), anchor.hex()))

text = raw[r2o(TEXT_LO):r2o(TEXT_LO) + TEXT_VS]
matches = []
start = 0
while True:
    idx = text.find(anchor, start)
    if idx < 0:
        break
    start = idx + 1
    if idx + size > len(text):
        break
    ok = True
    for j in range(size):
        if mask[j] and text[idx + j] != pattern[j]:
            ok = False
            break
    if ok:
        matches.append(TEXT_LO + idx)
T4 = len(matches)
emit('T4 实测=%d 主会话=388 %s' % (T4, '一致' if T4 == 388 else '不一致'))
emit('match sample: %s' % [hex(x) for x in matches[:6]])

# ---------- T5/T6: slot0 membership ----------
slot0_to_vf = {}
for v in containers:
    d = dw(v)
    slot0_to_vf.setdefault(d, []).append(v)
all_slot0_to_vf = {}
for v in vfptrs:
    d = dw(v)
    all_slot0_to_vf.setdefault(d, []).append(v)

m_in_slot0 = [m for m in matches if m in all_slot0_to_vf]
T5 = len(m_in_slot0)
emit('T5 实测=%d 主会话=388 %s (matches that are slot0 of any vfptr)' % (
    T5, '一致' if T5 == 388 else '不一致'))
emit('T5 non-slot0 matches: %s' % [hex(x) for x in matches if x not in all_slot0_to_vf][:20])

m_in_container = [m for m in matches if m in slot0_to_vf]
T6a = len(m_in_container)
exceptions = []
for m in matches:
    vs = all_slot0_to_vf.get(m, [])
    good = [v for v in vs if v in containers]
    if not good and vs:
        exceptions.append((hex(m), [hex(v) for v in vs],
                           [valid_td[cols[vfptrs[v]]] for v in vs]))
emit('T6 matches whose slot0 belongs to a container table: %d (main=385)' % T6a)
emit('T6 exceptions (member present as slot0 but not a container vfptr):')
for e in exceptions:
    emit('   member=%s vfptrs=%s td=%s' % e)
T6 = (T6a == 385 and len(exceptions) == 3 and
      any('0x7e18fc' in e[1] for e in exceptions) and
      any('0x7e5c54' in e[1] for e in exceptions) and
      any('0x7e6060' in e[1] for e in exceptions))
emit('T6 实测=%d(容器族) 例外=%d 主会话=385/3 %s' % (
    T6a, len(exceptions), '一致' if T6 else '不一致'))

# ---------- A: RTTI names ----------
emit('--- A: RTTI names for specified vtables ---')
A = {}
for vt in (0x7eac28, 0x7eac48, 0x7eac68, 0x7e4db8, 0x7e4dd8):
    c = dw(vt - 4)
    td = dw(c + 0xc) if c is not None else None
    nm = valid_td.get(td)
    rawhex = hexb(td + 8, 80) if td is not None else None
    A[hex(vt)] = dict(col=hex(c) if c else None, td=hex(td) if td else None,
                      name=nm, name_raw_hex=rawhex)
    emit('%#x col=%#x td=%#x name=%s' % (vt, c or 0, td or 0, nm))
    emit('   raw td+8[0:80]=%s' % rawhex)

# ---------- B: disassemble 0x7c8b3d / 0x7c8e17 ----------
emit('--- B: first 12 instructions ---')
B = {}
for addr in (0x7c8b3d, 0x7c8e17):
    code = raw[r2o(addr):r2o(addr) + 96]
    ii = list(md.disasm(code, addr, count=12))
    B[hex(addr)] = []
    emit('%#x:' % addr)
    for i in ii:
        emit('  %#x: %-24s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        B[hex(addr)].append(dict(addr=hex(i.address), bytes=i.bytes.hex(),
                                 mnem=i.mnemonic, ops=i.op_str))

# ---------- C: 24 container tables with slot0 outside 388 family ----------
emit('--- C: container tables whose slot0 is not in 388 family ---')
out24 = [v for v in containers if dw(v) not in set(matches)]
C = {}
for v in sorted(out24):
    s0 = dw(v)
    code = raw[r2o(s0):r2o(s0) + 512]
    ii = list(md.disasm(code, s0))
    span = 0
    retlist = []
    for i in ii:
        span += i.size
        if i.mnemonic.startswith('ret'):
            retlist.append((hex(i.address), i.bytes.hex()))
        if i.mnemonic.startswith('ret'):
            break
    C[hex(v)] = dict(slot0=hex(s0), kind=containers[v], ninsn=len(ii), span=span,
                     rets=retlist)
    emit('%#x slot0=%#x kind=%-19s insns=%d span=%d rets=%s' % (
        v, s0, containers[v], len(ii), span, retlist))
emit('out24 count=%d' % len(out24))
for v in (0x4e0d80, 0x58a840):
    s0 = v
    code = raw[r2o(s0):r2o(s0) + 512]
    ii = list(md.disasm(code, s0))
    emit('FULL FLOW %#x:' % v)
    for i in ii:
        emit('  %#x: %-24s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        if i.mnemonic.startswith('ret'):
            break

# ---------- D: imm32 byte occurrences in .text ----------
emit('--- D: imm32 byte occurrences in .text ---')
D = {}
for val in (0x7eac28, 0x7eac48, 0x7eac68, 0x7eac08):
    pat = struct.pack('<I', val)
    cnt = 0
    p = 0
    while True:
        idx = text.find(pat, p)
        if idx < 0:
            break
        cnt += 1
        p = idx + 1
    D[hex(val)] = cnt
    emit('%#x bytes=%s count=%d' % (val, pat.hex(), cnt))

# ---------- PASS/FAIL ----------
emit('--- PASS/FAIL 对照表 ---')
rows = [
    ('1 COL slots', T1, 1218),
    ('2 container vtables', T2, 409),
    ('2a VectorClass', kc.get('VectorClass', 0), 200),
    ('2b DynamicVectorClass', kc.get('DynamicVectorClass', 0), 195),
    ('2c TypeList', kc.get('TypeList', 0), 14),
    ('3 slots!=7 exceptions', T3, 0),
    ('4 73-byte matches', T4, 388),
    ('5 matches are slot0', T5, 388),
    ('6a matches in container family', T6a, 385),
    ('6b exceptions', len(exceptions), 3),
]
pf = []
for name, actual, expect in rows:
    ok = actual == expect
    pf.append(dict(item=name, actual=actual, expected=expect, verdict='一致' if ok else '不一致'))
    emit('%s: 实测=%d vs 主会话=%d -> %s' % (name, actual, expect, 'PASS' if ok else 'FAIL'))
pf.append(dict(item='6c exception vtables', actual='+'.join(sorted({x for e in exceptions for x in e[1]})),
               expected='0x7e18fc+0x7e5c54+0x7e6060', verdict='一致' if T6 else '不一致'))

txt = '\n'.join(lines) + '\n'
txt_path = os.path.join(OUTDIR, 'exec_s10.txt')
json_path = os.path.join(OUTDIR, 'exec_s10.json')
open(txt_path, 'w').write(txt)

result = dict(
    binary=dict(path=BIN, size=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
    T1=T1, T2=T2, T2_breakdown=kc, T3_exceptions=T3, T4=T4, T5=T5,
    T6_container_matches=T6a, T6_exceptions=exceptions, T6_ok=T6,
    A=A, B=B, C=C, D=D,
    pass_fail=pf,
    matches=[hex(x) for x in matches],
    out24=[hex(x) for x in out24],
    artifact_sha256={},
)
json.dump(result, open(json_path, 'w'), indent=1, ensure_ascii=False)

emit('--- artifact stats ---')
for p in (txt_path, json_path, os.path.abspath(__file__)):
    d = open(p, 'rb').read()
    emit('%s bytes=%d lines=%d sha256=%s' % (p, len(d), d.count(b'\n'), hashlib.sha256(d).hexdigest()))
    result['artifact_sha256'][os.path.basename(p)] = hashlib.sha256(d).hexdigest()
# rewrite json with artifact hashes
json.dump(result, open(json_path, 'w'), indent=1, ensure_ascii=False)
open(txt_path, 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines[-30:]))
print('WROTE', txt_path, json_path)
