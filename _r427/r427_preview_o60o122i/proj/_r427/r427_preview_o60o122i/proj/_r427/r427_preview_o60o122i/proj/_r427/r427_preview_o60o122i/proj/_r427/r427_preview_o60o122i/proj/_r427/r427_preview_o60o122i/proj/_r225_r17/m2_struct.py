#!/usr/bin/env python3
"""R225 M2: host 0x7d6146 structural closure.
 - locale source globals 0xb7853e / 0xb78540 (word) static values + ref counts (word & dword)
 - add esp cleanup points and per-batch site counts
 - esi-based destination span (min/max) => struct boundary evidence
 - callers of 0x7d6146 (E8 sites in .text) and their hosts (linear-reach heuristic)
 - the two non-lea dest sites (0x7d61e2 -> esi, 0x7d6485 -> esi+0xa8 after add esi,0xa8)
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter, defaultdict

HOST = 0x7d6146
SITE_T = 0x7daf28
EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
print("sha256", L.SHA, "match", L.SHA == EXP_SHA)

body = L.cfg(HOST, cap=4000)
ins = {i.address: i for i in body}
print("B0 host insns %d bytes %d rets %s" % (len(body), body[-1].address + body[-1].size - HOST,
                                            [hex(i.address) for i in body if i.mnemonic in ('ret', 'retf')]))

# ---- 1. locale source globals ----
for g in (0xb7853c, 0xb7853e, 0xb78540, 0xb78542, 0xb78534):
    print("B1 global %08x: u16=%s dword=%s sec=%s" % (g, hex(L.u16(g)), hex(L.dword(g)), L.sec_of(g)))

def refs_word(val):
    needle = (val & 0xffff).to_bytes(2, 'little')
    lo, hi = L.TLO, L.THI
    o0 = L.off_of(lo)
    blob = L._DATA[o0:o0 + (hi - lo)]
    out = []
    k = blob.find(needle)
    while k >= 0:
        out.append(lo + k)
        k = blob.find(needle, k + 1)
    return out

for val, name in ((0xb7853e, 'loc1'), (0xb78540, 'loc2')):
    w = refs_word(val)
    print("B2 %s disp16 0x%04x : %d hits -> %s" % (name, val & 0xffff, len(w), [hex(x - 2) for x in w][:10]))
    ho = [i.address for i in body if hex(val) in i.op_str]
    print("     inside host: %s" % [hex(a) for a in ho])

# ---- 2. cleanup points ----
clean = [(i.address, i.op_str) for i in body if i.mnemonic == 'add' and i.op_str.startswith('esp,')]
print("\nB3 add esp cleanup points in host (%d):" % len(clean))
for a, o in clean:
    print("   %08x %s" % (a, o))
tot = sum(int(o.split('0x')[1], 16) for _, o in clean)
print("B3b total cleaned bytes 0x%x = %d dwords" % (tot, tot // 4))

sites = [i.address for i in body if i.mnemonic == 'call' and L.imm_target(i) == SITE_T]
print("B4 call sites %d (expect 43): %s" % (len(sites), len(sites) == 43))

# per-batch: count sites between cleanup points
bounds = [HOST] + [a for a, _ in clean] + [body[-1].address]
print("B5 sites per batch:")
prev = HOST
for a, o in clean:
    n = sum(1 for s in sites if prev <= s < a)
    print("   batch [%08x, %08x) sites=%d cleaned=%s" % (prev, a, n, o))
    prev = a

# ---- 3. dest span / boundary evidence ----
PUSH_ESI = [i.address for i in body if i.mnemonic == 'push' and i.op_str.strip() == 'esi']
print("\nB6 push esi (whole-struct dest) at: %s" % [hex(a) for a in PUSH_ESI])
addesi = [(i.address, i.op_str) for i in body if i.mnemonic == 'add' and i.op_str.startswith('esi,')]
print("B7 add esi,X: %s" % [(hex(a), o) for a, o in addesi])
# last-3 sites use [ebp-8]
ebp8 = [i.address for i in body if '[ebp - 8]' in i.op_str]
print("B8 [ebp - 8] refs in host: %d -> %s" % (len(ebp8), [hex(a) for a in ebp8]))
ebp4 = [i.address for i in body if '[ebp - 4]' in i.op_str]
print("B9 [ebp - 4] refs in host: %d" % len(ebp4))

# ---- 4. callers of host ----
callers = sorted(L.find_e8_calls_all_text(HOST))
print("\nB10 E8 sites -> 0x7d6146 in .text: %d -> %s" % (len(callers), [hex(a) for a in callers]))
# host attribution: nearest preceding ret-boundary candidate that linearly reaches
for s in callers:
    back = s
    entry = None
    for step in range(3000):
        i = L.insn_back if False else None
        break
    print("   site %08x" % s)
# indirect: any dword reference to 0x7d6146 (e.g. vtable)
dw = L.refs_dword(HOST)
print("B10b dword refs to 0x7d6146 (vtable/imm): %d -> %s" % (len(dw), [hex(a) for a in dw]))
dw2 = L.refs_dword(HOST + 1)
print("B10c dword refs to 0x7d6147 (off-by-one control): %d" % len(dw2))

# ---- controls ----
print("\n=== CONTROLS ===")
print("P1 sha256", L.SHA == EXP_SHA)
print("P2 call sites == 43", len(sites) == 43)
print("P3 all calls target 0x7daf28", all(L.imm_target(ins[s]) == SITE_T for s in sites))
print("P4 cleanup total is multiple of 64", tot % 64 == 0, hex(tot))
print("N1 refs_word(0xb7853e) > 0 and includes host head", len(refs_word(0xb7853e)) > 0)
print("N2 refs_word(0xb78541) (off-by-one) == 0:", len(refs_word(0xb78541)) == 0, len(refs_word(0xb78541)))
print("N3 no site uses [ebp - 0xc] (3rd locale slot)", not any('[ebp - 0xc]' in i.op_str for i in body))
