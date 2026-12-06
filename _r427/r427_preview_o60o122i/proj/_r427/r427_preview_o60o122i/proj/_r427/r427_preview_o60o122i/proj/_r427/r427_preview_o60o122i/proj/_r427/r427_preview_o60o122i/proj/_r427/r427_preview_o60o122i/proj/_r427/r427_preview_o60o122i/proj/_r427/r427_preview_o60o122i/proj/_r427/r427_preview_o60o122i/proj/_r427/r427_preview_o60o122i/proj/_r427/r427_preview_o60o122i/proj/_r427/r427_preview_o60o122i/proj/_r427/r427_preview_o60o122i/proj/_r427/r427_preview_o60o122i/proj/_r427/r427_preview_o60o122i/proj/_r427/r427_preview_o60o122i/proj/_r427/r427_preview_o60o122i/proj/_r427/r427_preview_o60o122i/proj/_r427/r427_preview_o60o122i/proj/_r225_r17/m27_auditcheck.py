#!/usr/bin/env python3
"""R225 M27: main-session recompute of the three audit corrections (§2.12 rule D).
 A1 (audit C13 PARTIAL): the six heap bookkeeping slots are past end-of-file -> BSS,
    'static value 0' is vacuous. Verify with off_of / file size.
 A2 (audit C8 PARTIAL): 0x7d6a1d has FOUR cmp immediates, not three.
 A3 (audit M-3): my m7_out.txt H5 misaligned tail produced a phantom ret.
Also extends A1 to every global I quoted this round."""
import sys, os, struct
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
FSIZE = os.path.getsize(L.PATH)
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)
print("file size", FSIZE, hex(FSIZE))
print("\n=== sections (name, va, vsize, rawptr, rawsize) ===")
for nm, v, vs, raw, rsz in L.SECS:
    print("  %-8s va=%08x vsize=%-8d raw=%-8d rawsize=%-8d file_end_va=%08x"
          % (nm, v, vs, raw, rsz, v + min(vs, rsz)))

def in_file(va, n=4):
    o = L.off_of(va)
    return o is not None and o + n <= FSIZE

print("\n=== A1: is each quoted global backed by file bytes? ===")
GLOBALS = [('heap bookkeeping', 0xb78b88), ('heap bookkeeping', 0xb78b8c), ('heap bookkeeping', 0xb78b90),
           ('heap bookkeeping', 0xb78b94), ('heap bookkeeping', 0xb78b98), ('heap bookkeeping', 0xb78b9c),
           ('locale caches', 0xb78504), ('locale caches', 0xb78508), ('locale caches', 0xb7850c),
           ('locale caches', 0xb78510), ('locale caches', 0xb78514), ('locale caches', 0xb78518),
           ('locale caches', 0xb7851c), ('locale caches', 0xb7852c), ('locale caches', 0xb78534),
           ('locale caches', 0xb7853a), ('locale caches', 0xb7853e), ('locale caches', 0xb78540),
           ('locale caches', 0xb78544), ('locale caches', 0xb78554), ('locale caches', 0xb7855c),
           ('code page / guards', 0xb782a4), ('code page / guards', 0xb782a8), ('code page / guards', 0xb782ac),
           ('code page / guards', 0xb782b0), ('code page / guards', 0xb782b4),
           ('decimal point', 0x87c7a0), ('decimal point', 0x87c7a4), ('decimal point', 0x87c79c),
           ('LCType table', 0x87c480), ('LCType table', 0x87d620), ('LCType table', 0x87d5f0)]
bss = []
for grp, g in GLOBALS:
    ok = in_file(g)
    print("  %-20s %08x in_file=%-5s dword=%s" % (grp, g, ok, hex(L.dword(g)) if ok else 'N/A(BSS)'))
    if not ok:
        bss.append(g)
print("\n  BSS (no file image) count:", len(bss), [hex(x) for x in bss])
ck("A1a the six heap bookkeeping slots are all BSS", all(not in_file(g) for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c)),
   [hex(g) for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c) if in_file(g)])
ck("A1b the locale caches 0xb785xx ARE file-backed (their static 0 is real)",
   all(in_file(g) for g in (0xb78504, 0xb78508, 0xb78510, 0xb78514, 0xb78518, 0xb7852c, 0xb78534, 0xb7853a, 0xb7853e, 0xb78540)),
   [hex(g) for g in (0xb78504, 0xb78508, 0xb78510, 0xb78514, 0xb78518, 0xb7852c, 0xb78534, 0xb7853a, 0xb7853e, 0xb78540) if not in_file(g)])
ck("A1c the three category guards 0xb782a4/a8/ac ARE file-backed",
   all(in_file(g) for g in (0xb782a4, 0xb782a8, 0xb782ac)),
   [hex(g) for g in (0xb782a4, 0xb782a8, 0xb782ac) if not in_file(g)])
ck("A1d the LCType table base 0x87c480 and pointer 0x87d620 ARE file-backed",
   in_file(0x87c480) and in_file(0x87d620))

print("\n=== A2: cmp immediate count in 0x7d6a1d / 0x7d67f9 ===")
for fn in (0x7d6a1d, 0x7d67f9):
    b = L.cfg(fn, cap=4000)
    cmps = [(hex(i.address), i.op_str) for i in b if i.mnemonic == 'cmp']
    print("  %s cmps=%d %s" % (hex(fn), len(cmps), cmps))
    ck("A2a %s has 4 cmps (3 imm8 vs al + 1 mem-vs-0)" % hex(fn), len(cmps) == 4, cmps)
    al_imm = [c for c in cmps if c[1].startswith('al, 0x')]
    ck("A2b %s has exactly 3 'cmp al, imm8' sites" % hex(fn), len(al_imm) == 3, al_imm)

print("\n=== A3: 0x7d68fb tail alignment ===")
print("  correct linear tail from 0x7d6a14:")
a = 0x7d6a14
for _ in range(5):
    i = L._insn(a)
    print("     %08x %-18s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    a = i.address + i.size
print("  phantom (misaligned) decode from 0x7d6a15:")
a = 0x7d6a15
for _ in range(3):
    i = L._insn(a)
    print("     %08x %-18s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    a = i.address + i.size
ck("A3a 0x7d6a14 is 'add esp, 0x30' and 0x7d6a1c is ret", L._insn(0x7d6a14).op_str == 'esp, 0x30' and L._insn(0x7d6a1c).mnemonic == 'ret')
ck("A3b 0x7d6a15 is NOT an instruction boundary (missaligned decode)", L._insn(0x7d6a15).mnemonic == 'les')

print("\n=== A4: extend the BSS rule - does dword() silently return 0 past EOF? ===")
o = L.off_of(0xb78b88)
print("  off_of(0xb78b88) =", o, " >= filesize?", o >= FSIZE)
print("  bytes_at(0xb78b88,4) =", L.bytes_at(0xb78b88, 4), "len", len(L.bytes_at(0xb78b88, 4)))
print("  dword(0xb78b88) =", L.dword(0xb78b88))
ck("A4a dword() past EOF returns 0 without raising (silent-zero trap)", L.dword(0xb78b88) == 0 and len(L.bytes_at(0xb78b88, 4)) == 0)

print("\nFAILS:", fails if fails else "none")
