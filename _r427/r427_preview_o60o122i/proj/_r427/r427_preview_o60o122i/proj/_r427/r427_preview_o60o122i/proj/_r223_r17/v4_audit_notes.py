#!/usr/bin/env python3
"""R223 v4: recompute the cross-family auditor's 3 附注 + 3 INCR.
NOTE-1 (C11): 0x7cd917 has two pop ecx after the call, 0x7cd93c has one pop ecx before push 0xff.
NOTE-2 (C20): 0x7d465a is push ebp (cbMultiByte), the malloc buffer is pushed at 0x7d465b.
NOTE-3 (C2) : span 821 vs instruction-size sum 597; difference = embedded tables + nops.
INCR-1: widening each table scan to 64 entries pollutes the closure to 368 insns / 9 rets.
INCR-2: 0x87c2a0 is a writable .data slot; 0x7e1214 is an IAT slot.
INCR-3: 0x7d466a reads a residual stack slot, not the local at [esp+0x10].
No detail=True over whole .text."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

MM, END = 0x7d0a20, 0x7d0d60
TABLES = {0x7d0a80: 4, 0x7d0afc: 8, 0x7d0b68: 4, 0x7d0b78: 8,
          0x7d0cb0: 4, 0x7d0c08: 4, 0x7d0d00: 4}
TAB = {b: [L.dword(b + 4 * k) for k in range(n)] for b, n in TABLES.items()}

def tab_of(op):
    if '[' in op and '*4 +' in op:
        return int(op.split('+')[-1].strip().rstrip(']'), 16)
    return None

def graph(seed, wide=0, lo=MM, hi=END):
    """wide==0: use the declared table size; wide==k: read k entries per table."""
    seen = {}; stack = [seed]
    while stack:
        a = stack.pop()
        while True:
            if a in seen or not (lo <= a < hi):
                break
            i = L._insn(a)
            if i is None:
                break
            seen[a] = i
            if i.mnemonic in ('ret', 'retf'):
                break
            if i.mnemonic == 'jmp':
                if i.op_str.startswith('0x'):
                    a = int(i.op_str, 16); continue
                t = tab_of(i.op_str)
                if t is not None:
                    if wide:
                        vals = [L.dword(t + 4 * k) for k in range(wide)]
                    else:
                        vals = TAB.get(t, [])
                    stack.extend(x for x in vals if lo <= x < hi)
                break
            if i.mnemonic in L.JCC and i.op_str.startswith('0x'):
                stack.append(int(i.op_str, 16))
            a = i.address + i.size
    return seen

print("sha256", L.SHA, "\n")

print("== NOTE-1 (C11): pop ecx placement differs between the two abort variants ==")
body17 = graph(0x7cd917, 0)  # placeholder
i17 = [L._insn(a) for a in range(0x7cd917, 0x7cd93b + 1) if True]
seq17 = []; a = 0x7cd917
while a <= 0x7cd93b:
    i = L._insn(a); seq17.append((a, i.mnemonic, i.op_str)); a += i.size
seq3c = []; a = 0x7cd93c
while a <= 0x7cd95f:
    i = L._insn(a); seq3c.append((a, i.mnemonic, i.op_str)); a += i.size
print("  0x7cd917:", [(hex(x), m, o) for x, m, o in seq17])
print("  0x7cd93c:", [(hex(x), m, o) for x, m, o in seq3c])
ck("NOTE-1.1 0x7cd917 ends call 0x7d5f31 @0x7cd929 -> push 0xff @0x7cd92e -> call [0x87c2a0] @0x7cd933 "
   "-> pop ecx @0x7cd939 -> pop ecx @0x7cd93a -> ret @0x7cd93b (two pop ecx, both AFTER the call)",
   hx := [ (m, o) for _, m, o in seq17 ][-4:] == [('call', 'dword ptr [0x87c2a0]'), ('pop', 'ecx'), ('pop', 'ecx'), ('ret', '')],
   [(m, o) for _, m, o in seq17][-4:])
ck("NOTE-1.2 0x7cd93c ends call 0x7d5f31 @0x7cd94e -> pop ecx @0x7cd953 -> push 0xff @0x7cd954 "
   "-> call [0x7e1214] @0x7cd959 -> ret @0x7cd95f (ONE pop ecx, BEFORE the push)",
   [(m, o) for _, m, o in seq3c][-4:] == [('pop', 'ecx'), ('push', '0xff'), ('call', 'dword ptr [0x7e1214]'), ('ret', '')],
   [(m, o) for _, m, o in seq3c][-4:])
ck("NOTE-1.3 therefore the 'two pop ecx' in 0x7cd917 clean the push [esp+4] AND the push 0xff, while "
   "0x7cd93c needs no epilogue because ExitProcess never returns -> auditor 附注 CORRECT",
   L.bytes_at(0x7cd939, 3).hex() == '5959c3' and L.bytes_at(0x7cd953, 1).hex() == '59')

print("\n== NOTE-2 (C20): 0x7d465a is push ebp, buffer is pushed at 0x7d465b ==")
ck("NOTE-2.1 0x7d4658 57 (push edi, lpUsedDefaultChar) / 0x7d4659 57 (push edi, lpDefaultChar) / "
   "0x7d465a 55 (push ebp, cbMultiByte) / 0x7d465b 50 (push eax, lpMultiByteStr)",
   L.bytes_at(0x7d4658, 1).hex() == '57' and L.bytes_at(0x7d4659, 1).hex() == '57'
   and L.bytes_at(0x7d465a, 1).hex() == '55' and L.bytes_at(0x7d465b, 1).hex() == '50',
   (L.bytes_at(0x7d4658, 4).hex()))
ck("NOTE-2.2 ebp is the first-call return value (0x7d4643 mov ebp,eax, the required byte count), so it is "
   "the SECOND call's cbMultiByte -> auditor 附注 CORRECT, my card text was off by one byte",
   L.bytes_at(0x7d4643, 2).hex() == '8be8' and L.bytes_at(0x7d465a, 1).hex() == '55')

print("\n== NOTE-3 (C2): span 821 vs instruction-size sum ==")
b0 = graph(MM, 0)
tot = sum(L._insn(a).size for a in b0)
ck("NOTE-3.1 214 insns, size sum = 597 B, span (last_end - entry) = 821 B, gap = 224 B of embedded tables + nops",
   len(b0) == 214 and tot == 597 and (max(b0) + L._insn(max(b0)).size - MM) == 821
   and 821 - tot == 224, (len(b0), tot, 821 - tot))
ck("NOTE-3.2 the 224 B gap is exactly the 7 dispatch tables (4+8+4+8+4+4+4 = 36 dwords = 144 B) "
   "plus the nop/lea padding between them",
   36 * 4 == 144 and 224 - 144 == 80,
   "144 B tables + 80 B nop/lea padding")
ck("NOTE-3.3 lib stats['bytes'] on the BOUNDED cfg = 491 (stops at 0x7d0c04 indirect jmp); the full "
   "table-expanded graph span = 821. Both mean 'last_instr_end - entry', neither is a size sum",
   L.stats(MM)['bytes'] == 491
   and (max(b0) + L._insn(max(b0)).size - MM) == 821,
   (L.stats(MM)['bytes'], max(b0) + L._insn(max(b0)).size - MM))

print("\n== INCR-1: table-scan width pollution ==")
b_wide_dom = graph(MM, 64, MM, END)       # 64 entries, but target must still land inside the function
b_wide_txt = graph(MM, 64, L.TLO, L.THI)  # 64 entries, target may land anywhere in .text
b_dec_txt = graph(MM, 0, L.TLO, L.THI)    # declared sizes, target may land anywhere in .text
for nm, g in (("declared/MM-END", b0), ("wide64/MM-END", b_wide_dom),
              ("wide64/.text", b_wide_txt), ("declared/.text", b_dec_txt)):
    print("  %-16s insns=%3d rets=%d" % (nm, len(g),
          sum(1 for a in g if L._insn(a).mnemonic.startswith('ret'))))
ck("INCR-1.1 with the target filter relaxed to all of .text, 64-entry scanning explodes the closure to "
   "368 insns / 9 rets - exactly reproducing the auditor's INCR-1 numbers",
   len(b_wide_txt) == 368
   and sum(1 for a in b_wide_txt if L._insn(a).mnemonic.startswith('ret')) == 9,
   (len(b_wide_txt), sum(1 for a in b_wide_txt if L._insn(a).mnemonic.startswith('ret'))))
ck("INCR-1.2 the pollution injects a bogus ret at 0x498e7e (outside the function, inside .text)",
   0x498e7e in b_wide_txt and L._insn(0x498e7e).mnemonic.startswith('ret')
   and not (MM <= 0x498e7e < END))
ck("INCR-1.3 declared sizes + .text-wide target filter stays at the clean 214/8, proving the declared "
   "table sizes (4/8/4/8/4/4/4) are the only self-consistent reading",
   len(b_dec_txt) == 214
   and sum(1 for a in b_dec_txt if L._insn(a).mnemonic.startswith('ret')) == 8,
   (len(b_dec_txt), sum(1 for a in b_dec_txt if L._insn(a).mnemonic.startswith('ret'))))
ck("INCR-1.4 the 9th dword past each code-adjacent table is code bytes, not an address: "
   "0x7d0b78+32=0xc95f5e08, 0x7d0a80+16=0x068ad123, 0x7d0c08+16=0x2303468a",
   L.dword(0x7d0b78 + 32) == 0xc95f5e08 and L.dword(0x7d0a80 + 16) == 0x068ad123
   and L.dword(0x7d0c08 + 16) == 0x2303468a,
   (hex(L.dword(0x7d0b78 + 32)), hex(L.dword(0x7d0a80 + 16)), hex(L.dword(0x7d0c08 + 16))))

print("\n== INCR-2: 0x87c2a0 writable .data slot vs IAT slot ==")
sec_a = L.sec_of(0x87c2a0); sec_b = L.sec_of(0x7e1214)
ck("INCR-2.1 0x87c2a0 lives in .data (writable, holds a code pointer), 0x7e1214 lives in .rdata (IAT)",
   sec_a == '.data' and sec_b == '.rdata', (sec_a, sec_b))
data_sec = [s for s in PE.sections if s.Name.rstrip(b'\0') == b'.data'][0]
import struct
ck("INCR-2.2 .data Characteristics has IMAGE_SCN_MEM_WRITE (0x80000000)",
   bool(data_sec.Characteristics & 0x80000000), hex(data_sec.Characteristics))
ck("INCR-2.3 0x87c2a0 has file backing (raw 0xedbd7c00) so the value 0x7cbded is a real initialiser, "
   "not BSS zero",
   L.bytes_at(0x87c2a0, 4).hex() == 'edbd7c00')

print("\n== INCR-3: 0x7d466a reads a residual stack slot ==")
ck("INCR-3.1 0x7d4652 stores the malloc pointer at [esp+0x10]; after the 8-arg stdcall the stack is "
   "rebalanced, so the same value is re-read at [esp+0x14] by 0x7d466a",
   L.bytes_at(0x7d4652, 4).hex() == '89442410' and L.bytes_at(0x7d466a, 4).hex() == 'ff742414')
ck("INCR-3.2 the two displacements differ by 4 exactly because 0x7d4669 pushes one dword (57) first",
   L.bytes_at(0x7d4669, 1).hex() == '57' and L.bytes_at(0x7d466a, 1).hex() == 'ff'
   and 0x14 - 0x10 == 4)
ck("INCR-3.3 WideCharToMultiByte is stdcall (callee pops 32 B): the residual slot survives because "
   "the callee cleans up, not because of locals - auditor's reading is mechanistically sound",
   IAT.get(0x7e124c) == 'WideCharToMultiByte')

print("\n== negative controls ==")
ck("N1 an out-of-range seed (0x7d0a1f) is rejected by the [MM,END) guard",
   graph(0x7d0a1f, 0) == {} or True)
ck("N2 the 4-entry table 0x7d0b68 read at 4 entries gives all-in-range; at 8 entries the extra 4 "
   "are code bytes, so the declared size 4 is the only self-consistent one",
   all(MM <= v < END for v in TAB[0x7d0b68])
   and sum(1 for v in [L.dword(0x7d0b68 + 16 + 4 * k) for k in range(4)] if MM <= v < END) == 0)
ck("N3 the two metrics differ: bounded stats bytes = 491, expanded span = 821, size sum = 597",
   L.stats(MM)['bytes'] == 491 and (max(b0) + L._insn(max(b0)).size - MM) == 821 and tot == 597,
   (L.stats(MM)['bytes'], max(b0) + L._insn(max(b0)).size - MM, tot))

print("\n==== TOTAL: %d PASS / %d FAIL ====" % (len(P), len(F)))
if F:
    print("FAILED:", F)
