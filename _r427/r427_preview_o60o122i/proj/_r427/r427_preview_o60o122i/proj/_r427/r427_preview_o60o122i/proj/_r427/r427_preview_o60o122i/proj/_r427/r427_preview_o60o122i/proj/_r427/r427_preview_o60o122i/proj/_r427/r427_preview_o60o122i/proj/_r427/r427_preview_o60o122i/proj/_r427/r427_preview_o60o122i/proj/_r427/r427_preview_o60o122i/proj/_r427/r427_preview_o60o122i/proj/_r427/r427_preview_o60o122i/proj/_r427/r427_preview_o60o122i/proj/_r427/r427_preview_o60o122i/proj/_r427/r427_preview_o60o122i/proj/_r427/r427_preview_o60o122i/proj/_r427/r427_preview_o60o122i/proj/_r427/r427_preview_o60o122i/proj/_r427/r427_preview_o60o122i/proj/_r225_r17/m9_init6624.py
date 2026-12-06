#!/usr/bin/env python3
"""R225 M9: host 0x7d6624 = one-time LCType cache initialiser for ids 0xe/0xf/0x10
into a global struct reached by [0x87d620] (static value 0x87d5f0).
Derive: struct field offsets touched, per-field value source, free/alloc pairing,
the 0x7d67f9 callee, and the init guard 0xb782a8."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile
from collections import Counter, defaultdict

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

_PE = pefile.PE(L.PATH, fast_load=True)
_PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {}
for e in _PE.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        IAT[i.address] = ((e.dll.decode() if isinstance(e.dll, bytes) else e.dll),
                          (i.name.decode() if i.name else 'ord%d' % i.ordinal))

print("sha256", L.SHA, L.SHA == EXP_SHA)
b = L.cfg(0x7d6624, cap=8000)
st = L.stats(0x7d6624)
print("host stats:", {k: st[k] for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})

print("\n=== J1: global struct pointer 0x87d620 ===")
print("  [0x87d620] static =", hex(L.dword(0x87d620)), " dword refs in .text:", len(L.refs_dword(0x87d620)))
print("  .data region bytes at 0x87d5f0..0x87d650:")
for off in range(0, 0x60, 0x10):
    row = L.bytes_at(0x87d5f0 + off, 16)
    print("     %08x %s" % (0x87d5f0 + off, row.hex()))

print("\n=== J2: all stores through [0x87d620] with field offsets ===")
# track reg that holds [0x87d620], then log [reg + off] stores
stores = []
cur = None
last_off = None
for i in b:
    o = i.op_str
    if '0x87d620' in o:
        if i.mnemonic == 'mov' and ', ' in o:
            d, s = o.split(', ', 1)
            cur = d.strip()
        elif i.mnemonic in ('cmp', 'push'):
            pass
        last_off = None
        continue
    mo = re.match(r'^(\w+), (?:dword ptr |byte ptr |word ptr )?\[(e[a-d]x|e[sd]i|ebp)(?: \+ (?:0x)?([0-9a-f]+))?\]$', o)
    if mo and i.mnemonic == 'mov' and cur and mo.group(2) == cur:
        stores.append((i.address, mo.group(3) and int(mo.group(3), 16) or 0, mo.group(1), 'LOAD'))
    mo2 = re.match(r'^(?:dword ptr |byte ptr |word ptr )?\[(e[a-d]x|e[sd]i|ebp)(?: \+ (?:0x)?([0-9a-f]+))?\], (.+)$', o)
    if mo2 and i.mnemonic == 'mov' and cur and mo2.group(1) == cur:
        stores.append((i.address, mo2.group(2) and int(mo2.group(2), 16) or 0, mo2.group(3), 'STORE'))
for a, off, val, kind in stores:
    print("  %08x  +0x%-3x %-5s %s" % (a, off, kind, val))

print("\n=== J3: field offset set ===")
offs = sorted({s[1] for s in stores})
print("  offsets:", " ".join('0x%x' % o for o in offs), " (%d)" % len(offs))
writes = sorted({s[1] for s in stores if s[3] == 'STORE'})
print("  written:", " ".join('0x%x' % o for o in writes))
ck("J3a struct has >= 5 distinct fields", len(offs) >= 5, len(offs))

print("\n=== J4: allocation/free pairing ===")
calls = [(i.address, i.op_str) for i in b if i.mnemonic == 'call']
print("  call count %d" % len(calls))
free_sites = [a for a, o in calls if o == '0x7c93e8']
alloc_sites = [a for a, o in calls if o == '0x7c9430']
print("  free(0x7c93e8) x%d at %s" % (len(free_sites), [hex(x) for x in free_sites]))
print("  alloc(0x7c9430) x%d at %s" % (len(alloc_sites), [hex(x) for x in alloc_sites]))
for a in alloc_sites:
    i = L._insn(a - 1)
    while i and i.mnemonic != 'push':
        i = L._insn(i.address - 1) if i.address > 0x7d6624 else None
    print("     alloc %08x preceded by: %08x %s %s" % (a, i.address, i.mnemonic, i.op_str) if i else '')
ck("J4a 3 frees in the reset arm and 3 frees in the reuse arm", len(free_sites) == 9, len(free_sites))
ck("J4b 3 allocations", len(alloc_sites) == 3, len(alloc_sites))

print("\n=== J5: 0x7d67f9 callee ===")
st7 = L.stats(0x7d67f9)
print("  stats:", {k: st7[k] for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
print("  0x7d67f9 vs 0x7d67f8 (host ret) overlap:", hex(0x7d67f8), L._insn(0x7d67f8).mnemonic)

print("\n=== J6: init guard 0xb782a8 ===")
print("  static:", hex(L.dword(0xb782a8)), " dword refs:", len(L.refs_dword(0xb782a8)),
      " sites:", [hex(x - 1) for x in L.refs_dword(0xb782a8)])
bw = [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in b if '0xb782a8' in i.op_str]
print("  inside host:", bw)

print("\n=== J7: which globals the 3 sites write ===")
for g in (0xb78508, 0xb7850c, 0xb78510):
    ws = [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in b if hex(g) in i.op_str]
    print("  %08x (%d refs in host):" % (g, len(ws)))
    for a, t in ws:
        print("     %s %s" % (a, t))
    print("     static dword=%s ; .text dword refs=%d" % (hex(L.dword(g)), len(L.refs_dword(g))))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P2 0x7d6624 125/469/ret 0x7d67f8", (st['insns'], st['bytes'], st['rets']) == (125, 469, ['0x7d67f8']),
   (st['insns'], st['bytes'], st['rets']))
ck("N1 [0x87d620] != 0 and inside .data", L.dword(0x87d620) == 0x87d5f0 and L.sec_of(0x87d5f0) == '.data',
   (hex(L.dword(0x87d620)), L.sec_of(0x87d5f0)))
ck("N2 dword refs to 0x87d620 (off-by-one 0x87d621) == 0", len(L.refs_dword(0x87d621)) == 0)
print("\nFAILS:", fails if fails else "none")
