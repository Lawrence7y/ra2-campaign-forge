#!/usr/bin/env python3
# R293DD lead independent recalc; one command, positive and negative controls.
import re, hashlib, pefile
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
EXE = ROOT / 'ra2bench/gamemd.exe'
EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
VTS = {
  0x7EEE74: 'BASE', 0x7EEE80: 'MPCooperative', 0x7EEE8C: 'FreeForAll',
  0x7EEE98: 'UnholyAlliance', 0x7EEEA4: 'MultiplayerSiege',
  0x7EEEB0: 'MultiplayerManBattle', 0x7EEEBC: 'MultiplayerBattle',
}
DERIVED_EXPECT = {
  0x7EEE80: (0x5D7E1C, 'c744242080ee7e00'),
  0x7EEE8C: (0x5D7DF0, 'c744241c8cee7e00'),
  0x7EEE98: (0x5D7DC4, 'c744241898ee7e00'),
  0x7EEEA4: (0x5D7D98, 'c7442414a4ee7e00'),
  0x7EEEB0: (0x5D7D6C, 'c7442410b0ee7e00'),
  0x7EEEBC: (0x5D7D45, 'c7442410bcee7e00'),
}
BASE_EXPECT = [0x5D7582, 0x5D7CD0, 0x5D7FD9, 0x5D7FF9, 0x5D8019, 0x5D8039, 0x5D8059, 0x5D8079, 0x5D8099]
CALLEES = {
  0x5C5CE0: ('FreeForAll', 0x5D8270), 0x5C1470: ('MPCooperative', 0x5D82B0),
  0x5C0DD0: ('MultiplayerBattle', 0x5D8170), 0x5C6150: ('MultiplayerManBattle', 0x5D81B0),
  0x5CA630: ('MultiplayerSiege', 0x5D81F0), 0x5CB3A0: ('UnholyAlliance', 0x5D8230),
}
NEG_VT = [0x7EEE70, 0x7EEEC0]
FAILS = []
CHECKS = []
def ck(name, got, exp):
    ok = got == exp
    CHECKS.append(ok)
    if not ok: FAILS.append(f'{name}: got={got!r} exp={exp!r}')
    print(('PASS' if ok else 'FAIL'), '|', name, '| got=', repr(got), 'exp=', repr(exp))
    return ok

def sha(p):
    h = hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda: f.read(1<<20), b''): h.update(b)
    return h.hexdigest()

def pe_bytes(pe, va, n):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    return pe.get_data(rva, n)

rows = []
imm_re = re.compile(r'\b0x([0-9a-fA-F]{6,8})\b')
with open(TSV, 'r', encoding='utf-8') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4: rows.append((int(p[0],16), p[1], p[2], p[3]))  # addr, bytes, mnemonic, operand
by_addr = {r[0]: r for r in rows}
pe = pefile.PE(str(EXE), fast_load=True)
print('== CORPUS ==')
ck('tsv_rows', len(rows), 1392706)
ck('tsv_sha', sha(TSV), EXPECT_TSV_SHA)
ck('exe_sha', sha(EXE), EXPECT_EXE_SHA)
ck('image_base', pe.OPTIONAL_HEADER.ImageBase, 0x400000)

print('== VT PE BACKING ==')
for vt, name in VTS.items():
    d = pe_bytes(pe, vt, 4)
    ptr = int.from_bytes(d,'little')
    ok = ptr in by_addr or vt == 0x7EEE74
    print('VT', hex(vt), name, pe.get_section_by_rva(vt-pe.OPTIONAL_HEADER.ImageBase).Name.decode().strip('\0'), d.hex(), hex(ptr), 'insn_entry' if ptr in by_addr else 'data_or_stub')

# One streaming pass: exact immediate hits for the seven vt values plus negatives.
pat = re.compile(r'(?<![0-9a-fA-F])0x(7eee(?:70|74|80|8c|98|a4|b0|bc|c0))(?![0-9a-fA-F])', re.I)
hits = {vt: [] for vt in list(VTS)+NEG_VT}
for addr, b, m, o in rows:
    for hx in pat.findall(o):
        v = int(hx, 16)
        if v in hits: hits[v].append((addr, m, o, b))
print('== IMMEDIATE HITS ==')
for vt in list(VTS)+NEG_VT:
    print(hex(vt), VTS.get(vt,'NEG'), 'total', len(hits[vt]))

def is_store(m, o, b):
    if not m.startswith('mov'): return False
    src = o.split(',')[-1].strip()
    return '[' in o and bool(re.fullmatch(r'0x[0-9a-fA-F]+', src))

for vt in VTS:
    stores = [h for h in hits[vt] if is_store(h[1],h[2],h[3])]
    if vt in DERIVED_EXPECT:
        ck(f'derived_store_addr[{vt:x}]', [s[0] for s in stores], [DERIVED_EXPECT[vt][0]])
        ea, eb = DERIVED_EXPECT[vt]
        ck(f'derived_pe_bytes[{vt:x}]', pe_bytes(pe, ea, 8).hex(), eb)
        ck(f'derived_row_bytes[{vt:x}]', stores[0][3], eb)
    else:
        ck('base_store_addrs', [s[0] for s in stores], BASE_EXPECT)
for vt in NEG_VT:
    ck(f'negative_store_count[{vt:x}]', len([h for h in hits[vt] if is_store(h[1],h[2],h[3])]), 0)

# Callee bodies: entry to first ret, with slot1 call site verification.
print('== CALLEE BODIES ==')
all_derived = set(DERIVED_EXPECT)
for entry, (name, slot1) in CALLEES.items():
    ck(f'callee_entry_exists[{entry:x}]', entry in by_addr, True)
    ck(f'callee_pe_prefix[{entry:x}]', pe_bytes(pe, entry, 4).hex(), by_addr[entry][1].replace(' ', '')[:8])
    body = []
    for addr, b, m, o in rows:
        if addr < entry: continue
        if addr >= entry + 600*16: break
        body.append((addr,b,m,o))
        if m == 'ret': break
    ck(f'callee_trunc[{entry:x}]', len(body) < 600, True)
    inside = []
    call_targets = []
    for addr, b, m, o in body:
        for hx in pat.findall(o):
            if int(hx,16) in VTS: inside.append((addr,m,o))
        if m == 'call' and o.startswith('0x'): call_targets.append(int(o,16))
    ck(f'callee_vt_hits[{entry:x}]', inside, [])
    ck(f'callee_derived_stores[{entry:x}]', len([h for h in inside if h[1].startswith('mov') and '[' in h[2]]), 0)
    srows = [r for r in rows if slot1 <= r[0] < slot1 + 80 and r[2] == 'call' and r[3] == hex(entry)]
    ck(f'slot1_call_site[{entry:x}]', len(srows) >= 1, True)

# Positive/negative controls beyond the counted path.
pos = [h for h in hits[0x7EEE74] if is_store(h[1],h[2],h[3])]
ck('positive_control_base_ge_7', len(pos) >= 7, True)
ck('negative_consecutive_values_zero', sum(len(hits[v]) for v in NEG_VT), 0)
print('== SUMMARY ==')
print('checks', len(CHECKS), 'pass', sum(CHECKS), 'fails', len(FAILS))
for f in FAILS: print('FAIL_DETAIL', f)
print('LEAD_VERDICT derived_store_all_six=H1 callee_bodies_no_derived_store=H2')
print('ALL_LEAD_RECALC_PASS' if not FAILS else 'LEAD_RECALC_HAS_FAILURES')
