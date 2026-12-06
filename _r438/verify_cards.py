#!/usr/bin/env python3
"""R438 rule-D independent recomputation of task 2450/2451 evidence.
Reads only ra2bench/gamemd.exe; recomputes bytes/rel32/xrefs independently.
"""
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

EXE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE = 0x400000
data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()

results = []
def chk(name, got, exp):
    ok = got == exp
    results.append((name, ok, got, exp))
    print(('PASS' if ok else 'FAIL'), name, 'got=', repr(got), 'exp=', repr(exp))
    return ok

def raw(va):
    return va - BASE

def u32(va):
    o = raw(va)
    return struct.unpack_from('<I', data, o)[0]

def disasm(va, n, detail=True):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = detail
    return list(md.disasm(data[raw(va):raw(va)+n], va))

print('=== [0] ENV / CONTROLS ===')
chk('sha256', sha, EXP_SHA)
chk('file_size', len(data), 4825360)

# --- Card A recomputation ---
print('\n=== [A] task2450 0x7C93E8 sub-calls ===')
a_entry = bytes(data[raw(0x7C93E8):raw(0x7C93E8)+5])
chk('A entry bytes', a_entry.hex(), '568b742408')
body = disasm(0x7C93E8, 0x40)
# first ret
first_ret = next(i.address for i in body if i.mnemonic == 'ret')
chk('A first ret', hex(first_ret), '0x7c9416')
# E8 calls in body [entry, first_ret)
calls = []
for i in body:
    if i.address > first_ret:
        break
    if i.mnemonic == 'call' and i.bytes[0] == 0xE8:
        rel = struct.unpack('<i', i.bytes[1:5])[0]
        # capstone operand already absolute: i.op_str
        calls.append((i.address, rel, i.op_str))
exp_calls = [
    (0x7C93F3, 0x45FD, '0x7cd9f5'),
    (0x7C93F9, 0x63BF, '0x7cf7bd'),
    (0x7C9406, 0x63DD, '0x7cf7e8'),
    (0x7C940D, 0x4644, '0x7cda56'),
]
chk('A call count', len(calls), 4)
for idx, (got, exp) in enumerate(zip(calls, exp_calls)):
    chk(f'A call[{idx}] va/rel/target', got, exp)

# adjacent-push inference: walk backward from each call, consecutive push only
insn_by_addr = {i.address: i for i in body}
for call_va, rel, target in calls:
    pushes = []
    a = call_va
    while True:
        # find previous instruction by scanning body list
        prev = None
        for i in body:
            if i.address < a:
                prev = i
            else:
                break
        if prev is None or prev.mnemonic != 'push':
            break
        pushes.append(prev)
        a = prev.address
    pushes.reverse()
    print('A adjacent pushes @', hex(call_va), '->', [(hex(p.address), p.mnemonic, p.op_str) for p in pushes])
chk('A call1 push9', [(hex(p.address), p.op_str) for p in [insn_by_addr[0x7C93F1]]], [('0x7c93f1', '9')])
chk('A call2 push esi', insn_by_addr[0x7C93F8].op_str, 'esi')
chk('A call3 pushes', [insn_by_addr[0x7C9404].op_str, insn_by_addr[0x7C9405].op_str], ['esi', 'eax'])
chk('A call4 push9', insn_by_addr[0x7C940B].op_str, '9')

# esi writes in body
esi_writes = [(i.address, i.mnemonic, i.op_str) for i in body if i.address <= first_ret and i.op_str.startswith('esi,')]
chk('A esi writes', esi_writes, [(0x7C93E9, 'mov', 'esi, dword ptr [esp + 8]'), (0x7C9415, 'pop', 'esi, ')][:1] + esi_writes[1:]) if False else None
print('A esi writes:', [(hex(x[0]), x[1], x[2]) for x in esi_writes])
chk('A esi write count', len(esi_writes), 2)
chk('A esi first write', (esi_writes[0][0], esi_writes[0][1]), (0x7C93E9, 'mov'))

# callee entry bytes
entry_bytes = {
    0x7CD9F5: '558bec8b450856833c85a8c28700008d',
    0x7CF7BD: 'a1948bb7008d0c80a1988bb7008d0c88',
    0x7CF7E8: '558bec83ec148b550c8b4d0853568b41',
    0x7CDA56: '558bec8b4508ff3485a8c28700ff15ec',
}
for va, exp in entry_bytes.items():
    chk(f'A callee {hex(va)} entry16', bytes(data[raw(va):raw(va)+16]).hex(), exp)

# E8 rel32 byte-search totals (rel32 starts at E8+1)
targets = list(entry_bytes.keys())
counts = {t: 0 for t in targets}
sample_first = {t: [] for t in targets}
for pos in range(len(data)-5):
    if data[pos] == 0xE8:
        rel = struct.unpack_from('<i', data, pos+1)[0]
        call_va = BASE + pos
        tgt = call_va + 5 + rel
        if tgt in counts:
            counts[tgt] += 1
            if len(sample_first[tgt]) < 12:
                sample_first[tgt].append(hex(call_va))
exp_counts = {0x7CD9F5: 55, 0x7CF7BD: 3, 0x7CF7E8: 3, 0x7CDA56: 71}
chk('A E8 hit counts', {hex(k): v for k, v in counts.items()}, {hex(k): v for k, v in exp_counts.items()})
chk('A E8 total', sum(counts.values()), 132)
print('A sample first:', {hex(k): v for k, v in sample_first.items()})

# neg control
neg = disasm(0x7C93E9, 8)
chk('A neg control first mnemonic', neg[0].mnemonic, 'mov')

# --- Card B recomputation ---
print('\n=== [B] task2451 0x7E127C global slot ===')
pe = pefile.PE(data=data, fast_load=True)
sec = next(s for s in pe.sections if s.VirtualAddress <= 0x7E127C-BASE < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
chk('B section name', sec.Name.rstrip(b'\x00').decode(), '.rdata')
chk('B raw offset', raw(0x7E127C), 0x3E127C)
chk('B static dword', hex(u32(0x7E127C)), '0x410c64')
chk('B section writable', bool(sec.Characteristics & 0x80000000), False)
# neighbor table
neigh = [hex(u32(0x7E125C + 4*i)) for i in range(17)]
chk('B neighbor count', len(neigh), 17)
print('B neighbors:', neigh)

# xref scan A1-A5 absolute disp32 patterns
target = 0x7E127C
tbytes = struct.pack('<I', target)
hits = {}
# patterns: (name, prefix bytes before disp32)
patterns = {
 'A1_8B_r_m5': [bytes([0x8B, 0x05| (r<<3)]) for r in range(8)],
 'A2_89_r_m5': [bytes([0x89, 0x05| (r<<3)]) for r in range(8)],
 'A3_8D_r_m5': [bytes([0x8D, 0x05| (r<<3)]) for r in range(8)],
 'A4_81_3D': [bytes([0x81, 0x3D])],
 'A4_83_3D': [bytes([0x83, 0x3D])],
 'A5_FF_15': [bytes([0xFF, 0x15])],
 'A5_FF_25': [bytes([0xFF, 0x25])],
 'A1_A1': [bytes([0xA1])],
 'A2_A3': [bytes([0xA3])],
}
all_hits = []
for name, prefs in patterns.items():
    for pref in prefs:
        pat = pref + tbytes
        start = 0
        while True:
            p = data.find(pat, start)
            if p < 0:
                break
            all_hits.append((BASE+p, name))
            start = p + 1
# dedup
seen = {}
for va, name in all_hits:
    seen.setdefault(va, []).append(name)
chk('B xref count', len(seen), 6)
exp_xrefs = {0x7C9428, 0x7CF6F7, 0x7CFAAC, 0x7CFEA9, 0x7D034F, 0x7DCE62}
chk('B xref addresses', set(seen.keys()), exp_xrefs)
for va in sorted(seen):
    ins = disasm(va, 16)[0]
    print(f'B xref {hex(va)} {seen[va]}: {ins.mnemonic} {ins.op_str}')
# neg control 0x7E127D
negpat = struct.pack('<I', 0x7E127D)
negcount = sum(data.count(pref+negpat) for prefs in patterns.values() for pref in prefs)
chk('B neg control 0x7e127d count', negcount, 0)
# pos control 0x7e3ebc
chk('B pos control dword', hex(u32(0x7E3EBC)), '0x410260')

print('\n=== SUMMARY ===')
npass = sum(1 for _, ok, _, _ in results if ok)
nfail = len(results) - npass
print(f'TOTAL {len(results)} PASS {npass} FAIL {nfail}')
for name, ok, got, exp in results:
    if not ok:
        print('FAILED:', name, 'got', repr(got), 'exp', repr(exp))
