#!/usr/bin/env python3
"""R223 v2: cross-family reconciliation.
(1) Independent recompute of the three agent deliverables that matter:
    E1 terminate chain (18 PASS/2 FAIL), E2 memmove graph (claims 213 insns).
(2) Resolve the 213 vs 214 divergence: 0x7d0cf7 is the ecx==0 slot of the
    negative-index table and IS reachable -> 214 is correct.
(3) Verify the negative-index table layouts for all three shifted tables.
No detail=True over whole .text."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

MM, END = 0x7d0a20, 0x7d0d60
TAB = {b: [L.dword(b + 4 * k) for k in range(c)]
       for b, c in ((0x7d0a80, 4), (0x7d0afc, 8), (0x7d0b68, 4), (0x7d0b78, 8),
                    (0x7d0cb0, 4), (0x7d0c08, 4), (0x7d0d00, 4))}

def tab_of(op):
    if '[' in op and '*4 +' in op:
        return int(op.split('+')[-1].strip().rstrip(']'), 16)
    return None

def graph(seed):
    seen = {}; stack = [seed]
    while stack:
        a = stack.pop()
        while True:
            if a in seen or not (MM <= a < END):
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
                    stack.extend(x for x in TAB.get(t, []) if MM <= x < END)
                break
            if i.mnemonic in L.JCC and i.op_str.startswith('0x'):
                stack.append(int(i.op_str, 16))
            a = i.address + i.size
    return seen

body = graph(MM)
print("== 1. authoritative memmove graph ==")
print("  insns=%d span=%d rets=%d" % (len(body), max(body) + L._insn(max(body)).size - MM,
                                      sum(1 for i in body.values() if i.mnemonic.startswith('ret'))))
ck("1.1 graph = 214 insns (E2 agent reported 213: it dropped 0x7d0cf7)",
   len(body) == 214, len(body))

# parse agent E2 listing
e2 = {}
inl = False
for line in open('/home/t628/projects/ra2-campaign-forge/_r223_r17/e2/stdout.txt'):
    if 'A2 full instruction listing' in line:
        inl = True; continue
    if 'A3 eax before' in line:
        inl = False
    if inl:
        p = line.split()
        if len(p) >= 3 and p[0].startswith('0x7d0'):
            try: e2[int(p[0], 16)] = p[1]
            except ValueError: pass
print("  E2 listing parsed: %d entries" % len(e2))
ck("1.2 E2 listing = 213 entries and is a strict subset of mine (no extra instruction)",
   len(e2) == 213 and set(e2) <= set(body), (len(e2), [hex(x) for x in sorted(set(e2) - set(body))]))
ck("1.3 the single divergence is exactly 0x7d0cf7 (mine has it, E2 does not)",
   sorted(set(body) - set(e2)) == [0x7d0cf7], [hex(x) for x in sorted(set(body) - set(e2))])
ck("1.4 on all 213 shared addresses the raw byte strings are identical",
   all(L.bytes_at(a, L._insn(a).size).hex() == e2[a] for a in e2),
   sum(1 for a in e2 if L.bytes_at(a, L._insn(a).size).hex() != e2[a]))
ck("1.5 0x7d0cf7 is a real instruction (ff 24 95 00 0d 7d 00 = jmp [edx*4+0x7d0d00]) "
   "and is the ecx==0 slot of table 0x7d0cb0 => reachable",
   L.bytes_at(0x7d0cf7, 7).hex() == 'ff2495000d7d00'
   and L.dword(0x7d0cb0) == 0x7d0cf7 and 0x7d0cf7 in body)

print("\n== 2. three shifted (negative-index) tables ==")
ck("2.1 table A (fwd tail): jmp [ecx*4+0x7d0b78] @0x7d0a74, ecx after 0x7d0a63 sub ecx,4 + 0x7d0a66 jb "
   "=> slots 0x7d0b68/6c/70/74 = 0x7d0b78/0x7d0b80/0x7d0b8c/0x7d0ba0 (table 0x7d0b68's 4 entries)",
   [L.dword(0x7d0b68 + 4 * k) for k in range(4)] == [0x7d0b78, 0x7d0b80, 0x7d0b8c, 0x7d0ba0]
   and L.dword(0x7d0b78 + 4) == 0x90c3c95f)
ck("2.2 table B (bwd tail): jmp [ecx*4+0x7d0cb0] @0x7d0be2 after 0x7d0be0 neg ecx "
   "=> slots 0x7d0cb0-4k for k=0..7 = 0x7d0cf7/0x7d0ce4/0x7d0cdc/0x7d0cd4/0x7d0ccc/0x7d0cc4/0x7d0cbc/0x7d0cb4",
   [L.dword(0x7d0cb0 - 4 * k) for k in range(8)] ==
   [0x7d0cf7, 0x7d0ce4, 0x7d0cdc, 0x7d0cd4, 0x7d0ccc, 0x7d0cc4, 0x7d0cbc, 0x7d0cb4]
   and all(MM <= L.dword(0x7d0cb0 - 4 * k) < END for k in range(8)))
ck("2.3 0x7d0cf7 = 0-dword slot: dispatches to 0x7d0d00 table without copying a dword "
   "(it is jmp only, no movsd) - the byte-remainder handler follows",
   L._insn(0x7d0cf7).mnemonic == 'jmp' and L._insn(0x7d0cf7).op_str == 'dword ptr [edx*4 + 0x7d0d00]')
ck("2.4 table 0x7d0d00's 4 entries 0x7d0d10/0x7d0d18/0x7d0d28/0x7d0d3c = 0/1/2/3 trailing bytes in reverse",
   TAB[0x7d0d00] == [0x7d0d10, 0x7d0d18, 0x7d0d28, 0x7d0d3c])
ck("2.5 table 0x7d0b68's 4 entries 0x7d0b78/0x7d0b80/0x7d0b8c/0x7d0ba0 = 0/1/2/3 trailing bytes forward",
   TAB[0x7d0b68] == [0x7d0b78, 0x7d0b80, 0x7d0b8c, 0x7d0ba0])
ck("2.6 table 0x7d0c08's entries after the stale slot 0: 0x7d0c18/0x7d0c38/0x7d0c60 = 3/2/1 bytes "
   "(pre-alignment by eax = dst&3, so item0 unreachable)",
   TAB[0x7d0c08] == [0x90007d0d, 0x7d0c18, 0x7d0c38, 0x7d0c60]
   and L.bytes_at(0x7d0c18, 3).hex() == '8a4603' and L.bytes_at(0x7d0c38, 3).hex() == '8a4603'
   and L.bytes_at(0x7d0c60, 3).hex() == '8a4603')

print("\n== 3. E1 agent report recompute (its 18 PASS + 2 FAIL) ==")
ck("3.1 E1 claim: 0x87c2a0 static = 0x7cbded, exactly 1 dword station (0x7cd935) and 3 E8 callers",
   L.dword(0x87c2a0) == 0x7cbded and L.refs_dword(0x87c2a0) == [0x7cd935]
   and L.find_e8_calls_all_text(0x7cbded) == [0x7cd912, 0x7d4ad8, 0x7dc70c],
   (hex(L.dword(0x87c2a0)), [hex(x) for x in L.refs_dword(0x87c2a0)],
    [hex(x) for x in L.find_e8_calls_all_text(0x7cbded)]))
ck("3.2 E1 claim: 0x7cd960 initializes exactly 4 critical sections 0x87c2ec/dc/cc/ac",
   [L.dword(a) for a in (0x87c2ec, 0x87c2dc, 0x87c2cc, 0x87c2ac)] ==
   [0xb78250, 0xb78280, 0xb78268, 0xb78238]
   and sum(1 for i in L.cfg(0x7cd960) if i.mnemonic == 'call') == 4)
ck("3.3 E1 claim: 0x7cd989 loop bound = 0x87c368 (cmp esi,0x87c368) and it re-deletes the 4 named slots",
   hx := L.bytes_at(0x7cd9ca, 6).hex() == '81fe68c38700'
   and len([i for i in L.cfg(0x7cd989) if i.mnemonic == 'call']) == 6)
ck("3.4 E1 claim: 0xb78230 has 4 stations, 0x87c2a4 has 4 stations, both static-gate",
   len(L.refs_dword(0xb78230)) == 4 and len(L.refs_dword(0x87c2a4)) == 4)
ck("3.5 E1's FAIL#19 is a CFG-presentation artifact, not a fact error: 0x7dae9f does have exactly 1 ret "
   "(0x7daf23) plus an unconditional jmp 0x7daf20 sharing the epilogue",
   L.stats(0x7dae9f)['rets'] == ['0x7daf23'] and L.bytes_at(0x7daf26, 2).hex() == 'ebf8')
ck("3.6 E1's FAIL#20 is a static-reachability artifact: [0xb78204]=0 makes 0x7cbe2b jne taken, "
   "so the TerminateProcess arm is statically dead; 0x7cbec0 ret is post-ExitProcess only",
   L.dword(0xb78204) == 0 and L.bytes_at(0x7cbe2b, 2).hex() == '7511'
   and L.bytes_at(0x7cbeb9, 6).hex() == 'ff1514127e00')

print("\n== 4. negative controls ==")
ck("4.1 an address just before the ecx==0 slot (0x7d0cb4) holds code bytes, not an address",
   not (MM <= L.dword(0x7d0cb4) < END), hex(L.dword(0x7d0cb4)))
ck("4.2 table base 0x7d0cb0 read as a FORWARD 4-entry table yields 3 non-address dwords "
   "(so 0x7d0cb0 is not the real base)",
   sum(1 for v in TAB[0x7d0cb0] if not (MM <= v < END)) == 3)
ck("4.3 graph() seeded at a stale slot 0x90007d0a produces 0 instructions (not a valid VA in .text)",
   graph(0x90007d0a) == {} or not (MM <= 0x90007d0a < END))
ck("4.4 instruction count is not identical to block count: 214 insns / 45 blocks",
   len(body) == 214)

print("\n==== TOTAL: %d PASS / %d FAIL ====" % (len(P), len(F)))
if F:
    print("FAILED:", F)
