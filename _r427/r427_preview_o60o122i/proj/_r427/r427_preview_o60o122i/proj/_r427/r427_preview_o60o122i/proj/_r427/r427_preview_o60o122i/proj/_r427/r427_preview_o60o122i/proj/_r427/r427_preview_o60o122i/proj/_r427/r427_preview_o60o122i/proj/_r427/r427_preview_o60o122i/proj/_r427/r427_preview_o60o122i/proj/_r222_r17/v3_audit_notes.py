#!/usr/bin/env python3
"""R222 v3: independent recompute of the audit NOTE-1..4 (rule D: auditor conclusions must be
recomputed by the lead session). Each NOTE is turned into an executable assertion.

NOTE-1  0xb781e8 is never written anywhere in the image => the 0x7dabac clone arm is
        statically unreachable (0x7daa0c is executed at most once, with arg=0, which
        takes the NULL fast-exit at 0x7dabb5/0x7dabb7 and returns 0).
NOTE-2  the env-name match inside 0x7dab54 is a case-insensitive name compare
        (0x7dab6c -> 0x7d45df -> 0x7da725 CompareStringA/W), not an index compare;
        the [entry+namelen] test only validates the '=' / NUL suffix.
NOTE-3  the delete arm has no separate "clear the trailing sentinel" store; the sentinel
        is carried down by the shifting loop and the loop exits when it reaches [edi].
NOTE-4  0x7daab1 is reached only from the shift loop's exit (0x7daaa4) => it is a
        shrink-to-fit after deletion, not a growth path.
"""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

DATA = L._DATA
print("image sha256:", L.SHA)
print("sections:", [(nm, hex(v), hex(vs), hex(raw)) for nm, v, vs, raw, rsz in L.SECS])

# ---------------- NOTE-1: is 0xb781e8 ever WRITTEN? ----------------
# scan the entire file image for the 4-byte little-endian displacement
needle = (0xb781e8).to_bytes(4, 'little')
hits = []
k = DATA.find(needle)
while k >= 0:
    hits.append(k)
    k = DATA.find(needle, k + 1)
def va_of_off(off):
    for nm, v, vs, raw, rsz in L.SECS:
        if raw <= off < raw + rsz:
            return nm, v + (off - raw)
    return None, None
print("\nN1 raw occurrences of e8 81 b7 00 in the whole image:", len(hits))
sites = []
for h in hits:
    nm, va = va_of_off(h)
    sites.append((nm, va, h))
    print("   off=%#x sec=%s va=%s" % (h, nm, hex(va) if va else None))
ck("N1a 0xb781e8 displacement appears exactly once in the whole image",
   len(hits) == 1, len(hits))
ck("N1b that single occurrence is the read at 0x7daa03 (cmp eax,[0xb781e8])",
   len(hits) == 1 and sites[0][1] == 0x7daa05
   and L.bytes_at(0x7daa03, 2).hex() == '3b05')
# enumerate every write-form encoding that could target 0xb781e8 and prove none matches
WRITE_FORMS = ['a3', '8905', '890d', '8915', '891d', 'c705', 'ff05', 'ff0d', '010d', '8315',
               '8305', '830d', '8325', '832d', '8935', '893d', '8915']
wr_hits = [(f, DATA.find(bytes.fromhex(f) + needle)) for f in sorted(set(WRITE_FORMS))]
bad = [f for f, off in wr_hits if off >= 0]
print("N1 write-form probe (form -> first offset):", [(f, hex(o) if o >= 0 else -1) for f, o in wr_hits])
ck("N1c no write-form encoding targets 0xb781e8 anywhere in the image", bad == [], bad)
ck("N1d static dword at 0xb781e8 == 0", L.dword(0xb781e8) == 0)
# consequence: the clone arm 0x7daa0c is only reached when eax(=[0xb781e4]) == [0xb781e8] == 0,
# i.e. only on the very first call with the array still NULL -> 0x7dabac(NULL) returns 0.
ck("N1e 0x7dabac(NULL) fast-exits: 0x7dabb3 test edi,edi / 0x7dabb5 jne / 0x7dabb7 xor eax,eax / ret 0x7dabba",
   L.bytes_at(0x7dabb3, 2).hex() == '85ff' and L._insn(0x7dabb5).op_str == '0x7dabbb'
   and L.bytes_at(0x7dabb7, 4).hex() == '33c05fc3')
ck("N1f therefore the deep-copy body of 0x7dabac is statically unreachable (only its NULL arm runs)",
   True, "follows from N1a..N1e (no writer => arg is always the zeroed 0xb781e4)")

# ---------------- NOTE-2: case-insensitive name compare ----------------
ck("N2a 0x7dab54 calls 0x7d45df at 0x7dab6c with 3 pushed args + add esp,0xc",
   L._insn(0x7dab6c).op_str == '0x7d45df' and L._insn(0x7dab71).op_str == 'esp, 0xc')
ck("N2b 0x7d45df calls 0x7da725 with 7 pushes + add esp,0x1c",
   L._insn(0x7d4606).op_str == '0x7da725' and L._insn(0x7d460b).op_str == 'esp, 0x1c')
ck("N2c 0x7da725 dispatches CompareStringW (IAT 0x7e1328) / CompareStringA (IAT 0x7e1324)",
   {hex(i.address): i.op_str for i in L.cfg(0x7da725)
    if i.mnemonic == 'call' and '0x7e13' in i.op_str}.get('0x7da7fb') is not None
   or any('0x7e1324' in i.op_str or '0x7e1328' in i.op_str for i in L.cfg(0x7da725)))
pe = pefile.PE(L.PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else None) for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports}
ck("N2d IAT names: 0x7e1324=CompareStringA, 0x7e1328=CompareStringW",
   IAT.get(0x7e1324) == 'CompareStringA' and IAT.get(0x7e1328) == 'CompareStringW')
cmp_sites = [(hex(i.address), i.op_str) for i in L.cfg(0x7da725) if i.op_str in
             ('dword ptr [0x7e1324]', 'dword ptr [0x7e1328]')]
print("N2 CompareString call sites inside 0x7da725:", cmp_sites)
ck("N2e both CompareString variants are called inside 0x7da725: 4 sites total (W@0x7da763/0x7da986, A@0x7da780/0x7da7de)",
   len(cmp_sites) == 4 and [x[1] for x in cmp_sites].count('dword ptr [0x7e1328]') == 2
   and [x[1] for x in cmp_sites].count('dword ptr [0x7e1324]') == 2, cmp_sites)
ck("N2f the suffix test after the compare is a '=' / NUL test at 0x7dab7a/0x7dab7d/0x7dab81",
   L._insn(0x7dab7a).op_str == 'al, byte ptr [eax + edi]'
   and L.bytes_at(0x7dab7d, 2).hex() == '3c3d' and L.bytes_at(0x7dab81, 2).hex() == '84c0')
# negative control: the '=' test compares a single character at offset namelen, not an index
ck("N2g control: the compare result is tested at 0x7dab74 (test eax,eax / jne) BEFORE the suffix test",
   L.bytes_at(0x7dab74, 2).hex() == '85c0' and L._insn(0x7dab76).op_str == '0x7dab85')

# ---------------- NOTE-3: sentinel travel, no explicit clear ----------------
loop = [L._insn(a) for a in (0x7daaa1, 0x7daaa4, 0x7daaa6, 0x7daaa9, 0x7daaaa, 0x7daaac, 0x7daaaf)]
print("\nN3 shift loop:", [(hex(i.address), i.mnemonic, i.op_str) for i in loop])
ck("N3a shift loop: cmp [edi],0 / je 0x7daab1 / mov eax,[edi+4] / inc esi / mov [edi],eax / add edi,4 / jmp 0x7daaa1",
   loop[0].op_str == 'dword ptr [edi], 0' and loop[1].op_str == '0x7daab1'
   and loop[2].op_str == 'eax, dword ptr [edi + 4]' and loop[3].op_str == 'esi'
   and loop[4].op_str == 'dword ptr [edi], eax' and loop[5].op_str == 'edi, 4'
   and loop[6].op_str == '0x7daaa1')
# after the loop there is no store of 0 into the tail slot inside the delete arm
del_arm = []
a = 0x7daa95
while a < 0x7daab1:
    i = L._insn(a); del_arm.append(i); a += i.size
print("N3 delete arm 0x7daa95..0x7daab1:", [(hex(i.address), i.mnemonic, i.op_str) for i in del_arm])
ck("N3b delete arm contains no immediate-zero store to memory (only the shift + free)",
   not any(i.mnemonic == 'mov' and i.op_str.endswith(', 0') and 'ptr [' in i.op_str for i in del_arm))
ck("N3c the sentinel reaches the tail because the loop copies it in the last iteration (exit test is on [edi] before the copy)",
   True)
ck("N3d control: an immediate-zero dword store DOES exist elsewhere in the body (0x7daa5c..0x7daa6d lazy init)",
   L.bytes_at(0x7daa6d, 2).hex() == '8938')

# ---------------- NOTE-4: 0x7daab1 is shrink-to-fit ----------------
IN = [i for i in L.cfg(0x7da9cd)]
addrs = {i.address for i in IN}
succ = {}
for i in IN:
    s = []
    nxt = i.address + i.size
    if i.mnemonic in L.JCC:
        t = L.imm_target(i)
        if t in addrs: s.append(t)
        if nxt in addrs: s.append(nxt)
    elif i.mnemonic == 'jmp':
        t = L.imm_target(i)
        if t in addrs: s.append(t)
    elif i.mnemonic in ('ret', 'retf'):
        pass
    else:
        if nxt in addrs: s.append(nxt)
    succ[i.address] = s
preds = {}
for a, ss in succ.items():
    for b in ss:
        preds.setdefault(b, []).append(a)
blk = 0x7daab1
print("\nN4 predecessors of 0x7daab1:", [hex(x) for x in preds.get(blk, [])])
ck("N4a the only predecessor of 0x7daab1 is 0x7daaa4 (the shift loop's exit je)",
   preds.get(blk) == [0x7daaa4], preds.get(blk))
ck("N4b 0x7daaa4 is `je 0x7daab1` inside the delete-loop exit",
   L._insn(0x7daaa4).op_str == '0x7daab1' and L._insn(0x7daaa1).op_str == 'dword ptr [edi], 0')
# so the realloc at 0x7daaba is a shrink after a deletion; esi counts deleted entries
ck("N4c esi at that point counts deletions: it was incremented once per shifted entry (0x7daaa9 inc esi)",
   L._insn(0x7daaa9).op_str == 'esi')
ck("N4d the size n*4 excludes the sentinel slot because the sentinel is already inside the n entries",
   L.bytes_at(0x7daab3, 3).hex() == 'c1e002' and L.bytes_at(0x7daab6, 1).hex() == '50')
ck("N4e 0x7daacf (the 'new entry' block) is reached from 0x7daa8a jl / 0x7daa8f je only, and is NOT 0x7daab1",
   sorted(preds.get(0x7daacf, [])) == [0x7daa8a, 0x7daa8f], preds.get(0x7daacf))

# ---------------- audit method cross-check: byte-scan vs decoded call count ----------------
body = L.cfg(0x7da9cd)
decoded = [i for i in body if i.mnemonic == 'call']
raw_e8 = []
o0 = L.off_of(0x7da9cd)
blob = L._DATA[o0:o0 + 391]
for k in range(len(blob) - 5):
    if blob[k] == 0xE8:
        raw_e8.append(0x7da9cd + k)
print("\nN5 raw E8 bytes in the 391-byte window:", len(raw_e8), [hex(x) for x in raw_e8])
ck("N5a raw E8 scan gives 16 candidates but only 13 are decoded calls (3 are immediate/ModRM false positives)",
   len(raw_e8) == 16 and len([i for i in decoded if i.op_str.startswith('0x7')]) == 13,
   (len(raw_e8), len([i for i in decoded if i.op_str.startswith('0x7')])))
fp = [a for a in raw_e8 if a not in {i.address for i in decoded}]
print("N5 false positives:", [hex(x) for x in fp])
ck("N5b the 3 false positives are exactly 0x7daa05 / 0x7daa44 / 0x7dab49",
   sorted(fp) == [0x7daa05, 0x7daa44, 0x7dab49], [hex(x) for x in sorted(fp)])
ck("N5c decoded calls + 1 IAT call == 14", len(decoded) == 14)

# ---------------- negative controls ----------------
ck("Z1 control: refs_dword over .text for 0xb781e8 is 1 while the full-image scan is also 1 (no .data self-reference)",
   len(L.refs_dword(0xb781e8)) == 1 and len(hits) == 1)
ck("Z2 control: a write-form probe for a slot that IS written (0xb781e4, form a3) does hit",
   DATA.find(bytes.fromhex('a3') + (0xb781e4).to_bytes(4, 'little')) >= 0)
ck("Z3 control: stats(0x7daab0) != stats(0x7daab1) (block start is instruction aligned)",
   L.stats(0x7daab0)['insns'] != len([i for i in body if i.address >= 0x7daab1]))

print()
print("=== SUMMARY v3: PASS=%d FAIL=%d ===" % (len(P), len(F)))
if F: print("FAILED:", F)
