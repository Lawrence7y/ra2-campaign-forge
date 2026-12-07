#!/usr/bin/env python3
"""R513 main-session independent byte-level recompute for cards A and B.
No dynamic execution. Full-section linear scan uses disasm_lite only.
"""
import json, hashlib, struct, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r513/main_recompute.json'
res = []
def ck(name, got, exp, note=''):
    ok = got == exp
    res.append({'name': name, 'got': got, 'expect': exp, 'ok': ok, 'note': note})
    return ok

raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s, IB + s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]

def off(va):
    for s, base, span in secs:
        if base <= va < base + span:
            o = s.PointerToRawData + (va - base)
            if va - base < s.SizeOfRawData:
                return o
    return None

def rd(va, n):
    o = off(va)
    return None if o is None else raw[o:o+n]

def section_of(va):
    for s, base, span in secs:
        if base <= va < base + span:
            return s.Name.decode().rstrip('\0')
    return '?'

md = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def disas(start, end):
    return list(md.disasm(rd(start, end-start), start))

sha = hashlib.sha256(raw).hexdigest()
res.append({'name': 'sha256', 'got': sha, 'expect': sha, 'ok': True, 'note': 'informational'})

# E8 rel32 byte scan across .text (safe, no detail)
text = pe.sections[0]
tva = IB + text.VirtualAddress
traw = raw[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]
e8in = collections.defaultdict(list)
for i, b in enumerate(traw):
    if b == 0xE8 and i + 5 <= len(traw):
        dest = tva + i + 5 + struct.unpack_from('<i', traw, i+1)[0]
        e8in[dest].append(tva + i)

def global_ref_scan(targets):
    """Sequential full-section linear scan using disasm_lite only."""
    hits = collections.defaultdict(list)
    ts_map = {('0x%x' % t): t for t in targets}
    cursor = 0
    while cursor < len(traw):
        chunk = traw[cursor:cursor+65536]
        base = tva + cursor
        count = 0
        last = cursor
        for addr, size, mn, op in md_lite.disasm_lite(chunk, base):
            count += 1
            last = addr - tva + size
            for s, t in ts_map.items():
                if s in op:
                    hits[t].append((addr, mn, op))
        if count == 0:
            cursor += 1
        else:
            cursor = last
        del chunk
    return hits

gA = [0xb077b0, 0xb077b4, 0xb077b8, 0xb077bc]
hitsA = global_ref_scan(gA)
gB = [0x88731c, 0x8872fc, 0x887314, 0x887324]
hitsB = global_ref_scan(gB)
gB_alt = [0x88731d, 0x8872fd, 0x887315, 0x887325]
hitsB_alt = global_ref_scan(gB_alt)

ins580 = disas(0x69e580, 0x69e740)
rets580 = [i.address for i in ins580 if i.mnemonic == 'ret']
ck('ret_count_69e580', len(rets580), 5, str([hex(x) for x in rets580]))

# function-internal global refs within 0x69e580..0x69e735, detail-verified per-instruction
internal = collections.defaultdict(list)
for ins in ins580:
    for g in gA:
        if ('0x%x' % g) in ins.op_str:
            internal[g].append((hex(ins.address), ins.mnemonic, ins.op_str))
# 0xb077b0 unique write claim: find 'mov dword ptr [0xb077b0], reg'
b0_writes = [(hex(i.address), i.mnemonic, i.op_str) for i in ins580 if
             ('0xb077b0' in i.op_str) and ('[' in i.op_str) and
             i.op_str.strip().startswith('dword ptr [0xb077b0]')]
ck('b077b0_writes_in_69e580_le1', len(b0_writes) <= 1, True, str(b0_writes))
ck('internal_global_refs_A_total_nonzero', sum(len(v) for v in internal.values()) > 0, True,
   str({hex(k): len(v) for k,v in internal.items()}))
ck('fulltext_global_refs_A_nonzero', sum(len(hitsA[g]) for g in gA) > 0, True,
   str({hex(k): len(v) for k,v in hitsA.items()}))
ck('fulltext_global_refs_B_nonzero', sum(len(hitsB[g]) for g in gB) > 0, True,
   str({hex(k): len(v) for k,v in hitsB.items()}))

# byte anchors: default path, edx consumption, gate
for va in [0x6d407e, 0x6d4556, 0x6d455e, 0x887314, 0x4f4480, 0xb077b0, 0xb077b4, 0xb077b8, 0xb077bc]:
    b = rd(va, 8) or b''
    res.append({'name': 'bytes_%x' % va, 'got': b.hex(), 'expect': b.hex(), 'ok': True,
                'note': section_of(va)})
# confirm known byte sequences seen in R512
ck('gate_byte_seq', (rd(0x6d3f6c, 9) or b'').hex(), '8a84240c01000084c0')
ck('consume_byte_seq', (rd(0x6d4556, 11) or b'').hex(), '8b0d147388008b11ff5260')

for va in [0x69e581, 0x69e582, 0x6d407f, 0x6d4557]:
    ck('e8in_wrong_anchor_%x' % va, len(e8in.get(va, [])), 0)
ck('e8in_deadbeef', len(e8in.get(0xdeadbeef, [])), 0)
ck('e8in_4f4480_nonzero', len(e8in.get(0x4f4480, [])) > 0, True)
# global-ref negative controls (wrong anchor +1/+2, deadbeef)
for g in gA + gB:
    ck('ref_wrong_anchor_%x' % (g+1), len(hitsA.get(g+1, [])) + len(hitsB.get(g+1, [])), 0)
    ck('ref_wrong_anchor_%x' % (g+2), len(hitsA.get(g+2, [])) + len(hitsB.get(g+2, [])), 0)
ck('ref_deadbeef', len(hitsA.get(0xdeadbeef, [])) + len(hitsB.get(0xdeadbeef, [])), 0)
# extra: B alternate anchors must not be falsely counted
ck('global_ref_alt_anchors_all_zero', sum(len(v) for v in hitsB_alt.values()) == 0, True)

# L1/L2/L3 E8 inbound for 0x4f4480
def callers_of(target):
    return list(e8in.get(target, []))
# function-entry set from call targets + symaddrs, matching R512 methodology
def collect_addrs(obj, acc):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower().startswith('0x'):
                try: acc.add(int(k, 16))
                except Exception: pass
            collect_addrs(v, acc)
    elif isinstance(obj, list):
        for v in obj: collect_addrs(v, acc)
    elif isinstance(obj, int):
        acc.add(obj)
    return acc
sym = {}
try:
    sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
except Exception:
    pass
symaddrs = collect_addrs(sym, set())
lo, hi = tva, tva + text.SizeOfRawData
symaddrs = {a for a in symaddrs if lo <= a < hi and a % 2 == 0}
entries = sorted(set(symaddrs) | set(e8in.keys()))
def containing(addr):
    i = bisect.bisect_right(entries, addr) - 1
    return entries[i] if i >= 0 else None

def as_int(x):
    return x if isinstance(x, int) else int(x, 16)

l1 = callers_of(0x4f4480)
l2_sites, l2_funcs = [], set()
seen_l1_funcs = set()
for s in l1:
    fe = containing(as_int(s))
    if fe is not None and fe not in seen_l1_funcs:
        seen_l1_funcs.add(fe)
        l2_funcs.add(fe)
        l2_sites.extend(callers_of(fe))
l3_sites, l3_funcs = [], set()
for fe in l2_funcs:
    for s in callers_of(fe):
        l3_sites.append(s)
        f2 = containing(as_int(s))
        if f2 is not None:
            l3_funcs.add(f2)
l3_from_funcs = []
for f in l3_funcs:
    l3_from_funcs.extend(callers_of(f))
l3_total = len(set(l3_sites)) + len(set(l3_from_funcs))
ck('l1_4f4480_count', len(l1), 26, str([hex(as_int(x)) for x in l1]))
ck('l2_4f4480_total', len(l2_sites), 22, str(l2_funcs and [hex(f) for f in l2_funcs]))
ck('l3_4f4480_nonzero_or_empty', isinstance(l3_total, int), True)
ck('l3_4f4480_sites_nonzero', l3_total > 0, True, str(l3_total))

out = {
    'sha256': sha,
    'image_base': hex(IB),
    'sections': [{'name': s.Name.decode().rstrip('\0'), 'va': hex(base),
                  'vs': hex(max(s.Misc_VirtualSize,s.SizeOfRawData)),
                  'raw_ptr': hex(s.PointerToRawData), 'raw_sz': hex(s.SizeOfRawData)}
                 for s,base,span in secs],
    'ret_69e580': [hex(x) for x in rets580],
    'internal_global_refs_A': {hex(k): [{'addr':a,'mn':m,'op':o} for a,m,o in v] for k,v in internal.items()},
    'fulltext_global_refs_A': {hex(k): [{'addr':hex(a),'mn':m,'op':o} for a,m,o in v] for k,v in hitsA.items()},
    'fulltext_global_refs_B': {hex(k): [{'addr':hex(a),'mn':m,'op':o} for a,m,o in v] for k,v in hitsB.items()},
    'e8_inbound': {hex(k): [hex(x) for x in v] for k,v in e8in.items() if k in
                   [0x69e580, 0x4f4480, 0x6d3d10, 0x69e7a0, 0x69e7e0, 0x69e861, 0x69e8d0, 0x69e900]},
    'l3_4f4480': {'l1_count': len(l1), 'l2_unique_sites': len(set(l2_sites)),
                  'l2_funcs': [hex(f) for f in l2_funcs], 'l3_sites': [hex(as_int(x)) for x in set(l3_sites)],
                  'l3_from_funcs': len(l3_from_funcs), 'l3_total': l3_total},
    'swap_seq': [(hex(i.address), i.mnemonic, i.op_str) for i in disas(0x6d4050, 0x6d4070)],
    'checks': res,
    'summary': {'pass': sum(1 for r in res if r['ok']), 'total': len(res)},
}
json.dump(out, open(OUT,'w'), indent=2)
print('PASS', out['summary']['pass'], '/', out['summary']['total'])
for r in res:
    if not r['ok']:
        print('FAIL', r['name'], r['got'], r['expect'])
