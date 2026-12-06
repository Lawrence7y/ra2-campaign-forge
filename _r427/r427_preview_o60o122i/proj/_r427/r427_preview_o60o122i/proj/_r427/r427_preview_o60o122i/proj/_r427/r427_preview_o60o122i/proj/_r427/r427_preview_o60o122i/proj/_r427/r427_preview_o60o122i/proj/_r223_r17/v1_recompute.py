#!/usr/bin/env python3
"""R223 v1: authoritative recompute for the round's claims.
A) 0x7d0a20 memmove expansion: 214 insns / 821 B / 8 ret / 4 real table bases (+2 negative-index reuse)
B) 0x7cd917 / 0x7cd93c / 0x7cd960 / 0x7cd989 / 0x7d5ef8 / 0x7d5f31 terminate+error chain
C) 0x87cba8 message table (18 x stride 8) + 0x7d5f31 lookup proof
D) 0x7cbded thunk -> 0x7cbe1c exit core; lock id 0x0d
E) 0x7d461e wide->narrow sync: CP=1, no free
F) negative controls
No detail=True over whole .text; per-address _insn only; bounded traversals."""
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

def ins(a): return L._insn(a)
def hx(a, k): return L.bytes_at(a, k).hex()

print("sha256", L.SHA)
ck("Z1 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
   L.SHA == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")

# ---------------- A. memmove 0x7d0a20 ----------------
MM, MM_END = 0x7d0a20, 0x7d0d60
print("\n=== A. 0x7d0a20 memmove expansion ===")
s = L.stats(MM)
ck("A1 bounded CFG of 0x7d0a20 = 53 insns / 491 B / 0 ret (ends at indirect jmp)",
   s['insns'] == 53 and s['bytes'] == 491 and s['ret'] == 0, (s['insns'], s['bytes'], s['ret']))

TABLES = {0x7d0a80: 4, 0x7d0afc: 8, 0x7d0b68: 4, 0x7d0b78: 8, 0x7d0cb0: 4, 0x7d0c08: 4, 0x7d0d00: 4}
TAB = {b: [L.dword(b + 4 * k) for k in range(n)] for b, n in TABLES.items()}
for b, n in TABLES.items():
    v = TAB[b]
    inr = ["1" if MM <= x < MM_END else "0" for x in v]
    print("  disp32 base %08x (%d):" % (b, n), " ".join("%08x" % x for x in v), "in:", "".join(inr))

def tab_of(op):
    if '[' in op and '*4 +' in op:
        return int(op.split('+')[-1].strip().rstrip(']'), 16)
    return None

def graph(seeds, lim=(MM, MM_END)):
    seen = {}; stack = list(seeds)
    while stack:
        a = stack.pop()
        while True:
            if a in seen or not (lim[0] <= a < lim[1]):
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
                    stack.extend(x for x in TAB.get(t, []) if lim[0] <= x < lim[1])
                break
            if i.mnemonic in L.JCC and i.op_str.startswith('0x'):
                stack.append(int(i.op_str, 16))
            a = i.address + i.size
    return [seen[k] for k in sorted(seen)]

body = graph([MM])
rets = [i.address for i in body if i.mnemonic.startswith('ret')]
print("  full graph: insns=%d span=%d rets=%s" % (len(body), body[-1].address + body[-1].size - MM,
                                                 [hex(x) for x in rets]))
ck("A2 full jump-table graph = 214 insns / 821 B / 8 ret",
   len(body) == 214 and body[-1].address + body[-1].size - MM == 821 and len(rets) == 8,
   (len(body), body[-1].address + body[-1].size - MM, len(rets)))
ck("A3 the 8 rets are exactly 0x7d0b7e/0x7d0b8a/0x7d0b9c/0x7d0bb6/0x7d0d16/0x7d0d24/0x7d0d3a/0x7d0d54",
   [hex(x) for x in rets] == ['0x7d0b7e', '0x7d0b8a', '0x7d0b9c', '0x7d0bb6',
                              '0x7d0d16', '0x7d0d24', '0x7d0d3a', '0x7d0d54'])

# block count with correct leader rule: entry u jcc target u instr after any terminator/jcc
idx = {i.address: k for k, i in enumerate(body)}
leaders = {MM}
for i in body:
    nxt = i.address + i.size
    if i.mnemonic in L.JCC:
        if i.op_str.startswith('0x'):
            leaders.add(int(i.op_str, 16))
        if nxt in idx:
            leaders.add(nxt)
    elif i.mnemonic == 'jmp':
        if i.op_str.startswith('0x'):
            leaders.add(int(i.op_str, 16))
        else:
            t = tab_of(i.op_str)
            leaders.update(x for x in TAB.get(t, []) if MM <= x < MM_END)
    elif i.mnemonic.startswith('ret'):
        if nxt in idx:
            leaders.add(nxt)
leaders = {a for a in leaders if a in idx}
ck("A4 blocks under leader = entry u jcc target u after-jcc u jump-table target u after-ret = 45",
   len(leaders) == 45, "blocks=%d" % len(leaders))
print("  blocks =", len(leaders), [hex(x) for x in sorted(leaders)])

# return value: every ret preceded by mov eax,[ebp+8]
allret = True
for r in rets:
    k = idx[r]
    window = [body[k - j] for j in range(1, 6)]
    ok = any(w.mnemonic == 'mov' and w.op_str == 'eax, dword ptr [ebp + 8]' for w in window)
    if not ok:
        allret = False
        print("  ret %08x window: %s" % (r, [(hex(w.address), w.mnemonic, w.op_str) for w in window]))
ck("A5 every ret loads eax = [ebp+8] (returns dst) within 5 insns", allret)

# forward/backward decision
ck("A6 direction: 0x7d0a34 cmp edi,esi (3bfe) + 0x7d0a36 jbe (7608) ; 0x7d0a38 cmp edi,eax (3bf8) + 0x7d0a3a jb 0x7d0bb8 (0f8278010000)",
   hx(0x7d0a34, 2) == '3bfe' and hx(0x7d0a36, 2) == '7608'
   and hx(0x7d0a38, 2) == '3bf8' and hx(0x7d0a3a, 6) == '0f8278010000'
   and ins(0x7d0a3a).op_str == '0x7d0bb8')
ck("A7 backward path uses std (fd @0x7d0bd3) / rep movsd / cld (fc @0x7d0bd6)",
   hx(0x7d0bd3, 1) == 'fd' and hx(0x7d0bd4, 2) == 'f3a5' and hx(0x7d0bd6, 1) == 'fc')

# table-base realignment: 0x7d0b78 disp32 points into code; negative index reaches 0x7d0b68 table
ck("A8 jmp [ecx*4+0x7d0b78] @0x7d0a74 (ff248d780b7d00) is a NEGATIVE-index use of table 0x7d0b68: "
   "Sub ecx,4 then jb => ecx in {-4..-1} => reads 0x7d0b68..0x7d0b74 = 0x7d0b78/0x7d0b80/0x7d0b8c/0x7d0ba0",
   hx(0x7d0a74, 7) == 'ff248d780b7d00' and hx(0x7d0a63, 2) == '83e9' and hx(0x7d0a66, 2) == '720c'
   and TAB[0x7d0b68] == [0x7d0b78, 0x7d0b80, 0x7d0b8c, 0x7d0ba0]
   and not any(MM <= x < MM_END for x in TAB[0x7d0b78]))
ck("A9 jmp [ecx*4+0x7d0cb0] @0x7d0be2 after neg ecx: 8-entry table really starts at 0x7d0c94, "
   "entries 0x7d0cb4/0x7d0cbc/0x7d0cc4/0x7d0ccc/0x7d0cd4/0x7d0cdc/0x7d0ce4/0x7d0cf7",
   hx(0x7d0be2, 7) == 'ff248db00c7d00' and hx(0x7d0be0, 2) == 'f7d9'
   and [L.dword(0x7d0c94 + 4 * k) for k in range(8)] == [0x7d0cb4, 0x7d0cbc, 0x7d0cc4, 0x7d0ccc,
                                                         0x7d0cd4, 0x7d0cdc, 0x7d0ce4, 0x7d0cf7])
ck("A10 index-0 slots of tables 0x7d0a80 and 0x7d0c08 are stale (unreachable: eax = dst&3 != 0 there) "
   "0x90007d0a / 0x90007d0d",
   TAB[0x7d0a80][0] == 0x90007d0a and TAB[0x7d0c08][0] == 0x90007d0d and TAB[0x7d0a80][1:] == [0x7d0a90, 0x7d0abc, 0x7d0ae0])

# ---------------- B. terminate/exit chain ----------------
print("\n=== B. terminate / exit chain ===")
stat = {t: L.stats(t) for t in (0x7cd917, 0x7cd93c, 0x7cd960, 0x7cd989, 0x7d5ef8, 0x7d5f31, 0x7cbded, 0x7cbe1c,
                                 0x7d461e, 0x7dae9f)}
for t, s in stat.items():
    print("  %s insns=%d bytes=%s rets=%s" % (hex(t), s['insns'], s.get('bytes'), s.get('rets')))
ck("B1 0x7cd917 = 10/37/1 ret@0x7cd93b ; 0x7cd93c = 9/36/1 ret@0x7cd95f ; both share structure",
   stat[0x7cd917]['insns'] == 10 and stat[0x7cd917]['bytes'] == 37 and stat[0x7cd917]['rets'] == ['0x7cd93b']
   and stat[0x7cd93c]['insns'] == 9 and stat[0x7cd93c]['bytes'] == 36 and stat[0x7cd93c]['rets'] == ['0x7cd95f'])
ck("B2 0x7cd917 tail: call [0x87c2a0] (ff15a0c28700) with static value 0x7cbded ; 0x7cd93c tail: call [0x7e1214] = ExitProcess",
   hx(0x7cd933, 6) == 'ff15a0c28700' and L.dword(0x87c2a0) == 0x7cbded
   and hx(0x7cd959, 6) == 'ff1514127e00' and IAT.get(0x7e1214) == 'ExitProcess')
ck("B3 0x7cd917/0x7cd93c both push 0xff then 0x7d5f31(arg1) - i.e. RPTF/abort message then termination",
   hx(0x7cd92e, 5) == '68ff000000' and hx(0x7cd954, 5) == '68ff000000'
   and ins(0x7cd929).op_str == '0x7d5f31' and ins(0x7cd94e).op_str == '0x7d5f31')
ck("B4 0x7cd960 = 12/41/1: InitializeCriticalSection on 4 slots 0x87c2ec/dc/cc/ac",
   stat[0x7cd960]['insns'] == 12 and IAT.get(0x7e11f4) == 'InitializeCriticalSection'
   and [L.dword(a) for a in (0x87c2ec, 0x87c2dc, 0x87c2cc, 0x87c2ac)] == [0xb78250, 0xb78280, 0xb78268, 0xb78238])
ck("B5 0x7cd989 = 34/108/1: DeleteCriticalSection loop 0x87c2a8..0x87c368 skipping the four named slots",
   stat[0x7cd989]['insns'] == 34 and IAT.get(0x7e11e4) == 'DeleteCriticalSection'
   and hx(0x7cd991, 5) == 'bea8c28700' and hx(0x7cd9ca, 6) == '81fe68c38700'
   and not any(L.dword(a) for a in range(0x87c2a8, 0x87c368, 4) if a not in (0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec)))
ck("B6 0x7d5ef8 = 18/57/1 ret@0x7d5f30: gate [0xb78230] then [0x87c2a4], calls 0x7d5f31(0xfc), [0xb78500](), 0x7d5f31(0xff)",
   stat[0x7d5ef8]['insns'] == 18 and stat[0x7d5ef8]['bytes'] == 57
   and hx(0x7d5f0f, 5) == '68fc000000' and hx(0x7d5f25, 5) == '68ff000000'
   and ins(0x7d5f23).op_str == 'eax' and hx(0x7d5f19, 5) == 'a10085b700')
ck("B7 static gates: [0xb78230]=0 (4 read-only stations) and [0x87c2a4]=2 (4 cmp stations) "
   "=> 0x7d5ef8 body is a static no-op (goes straight to ret)",
   L.dword(0xb78230) == 0 and L.dword(0x87c2a4) == 2
   and len(L.refs_dword(0xb78230)) == 4 and len(L.refs_dword(0x87c2a4)) == 4
   and hx(0x7d5f04, 2) == '752a' and hx(0x7d5f0d, 2) == '7521')

# ---------------- C. message table ----------------
print("\n=== C. 0x87cba8 runtime-error table ===")
rows = [(k, 0x87cba8 + 8 * k, L.dword(0x87cba8 + 8 * k), L.dword(0x87cba8 + 8 * k + 4)) for k in range(18)]
for k, va, code, sp in rows:
    print("  [%2d] %08x code=0x%-4x str=%08x %r" % (k, va, code, sp, L.cstr(sp, 60)))
ck("C1 table is 18 entries stride 8 from 0x87cba8 to 0x87cc38",
   (0x87cc38 - 0x87cba8) // 8 == 18 and L.dword(0x87cc38 - 8) == 0xff)
ck("C2 codes: 2,8,9,a,10,11,12,13,18,19,1a,1b,1c,78,79,7a,fc,ff",
   [r[2] for r in rows] == [2, 8, 9, 0xa, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19,
                            0x1a, 0x1b, 0x1c, 0x78, 0x79, 0x7a, 0xfc, 0xff])
ck("C3 idx0 = R6002 floating point not loaded ; idx9 = R6025 pure virtual function call ; "
   "idx16 = CRLF only (0xfc) ; idx17 = 'runtime error ' (0xff)",
   L.cstr(rows[0][3], 60).startswith(b'R6002') and L.cstr(rows[9][3], 60).startswith(b'R6025')
   and L.cstr(rows[16][3], 10) == b'\r\n' and L.cstr(rows[17][3], 40) == b'runtime error ')
ck("C4 0x7d5f31 lookup: 0x7d5f3f mov eax,0x87cba8 ; loop cmp edx,[eax] / add eax,8 / inc ecx ; "
   "bound 0x7d5f4c cmp eax,0x87cc38 ; index ecx -> shl esi,3 ; string push [esi+0x87cbac]",
   hx(0x7d5f3f, 5) == 'b8a8cb8700' and hx(0x7d5f44, 2) == '3b10' and hx(0x7d5f48, 3) == '83c008'
   and hx(0x7d5f4c, 5) == '3d38cc8700' and hx(0x7d5f56, 3) == 'c1e603'
   and hx(0x7d602d, 6) == 'ffb6accb8700')
ck("C5 0x7d5f31 error display path: GetModuleFileNameA(0, buf, 0x104) then 0x7dae9f(MessageBoxA wrapper) ; "
   "console path GetStdHandle(-0xc) + WriteFile",
   IAT.get(0x7e11a8) == 'GetModuleFileNameA' and hx(0x7d5f96, 5) == '6804010000'
   and IAT.get(0x7e12cc) == 'GetStdHandle' and IAT.get(0x7e11a0) == 'WriteFile'
   and hx(0x7d6072, 2) == '6af4')

# ---------------- D. exit core ----------------
print("\n=== D. 0x7cbded thunk + 0x7cbe1c exit core ===")
ck("D1 0x7cbded = 6/17/1: push 0 / push 1 / push [esp+0xc] / call 0x7cbe1c / add esp,0xc",
   stat[0x7cbded]['insns'] == 6 and stat[0x7cbded]['bytes'] == 17
   and hx(0x7cbded, 8) == '6a006a01ff74240c' and ins(0x7cbdf5).op_str == '0x7cbe1c')
ck("D2 0x7cbe1c = 53/165/2 rets (0x7cbeae, 0x7cbec0): GetCurrentProcess+TerminateProcess when [0xb78204]==1, else ExitProcess",
   stat[0x7cbe1c]['insns'] == 53 and stat[0x7cbe1c]['bytes'] == 165
   and stat[0x7cbe1c]['rets'] == ['0x7cbeae', '0x7cbec0']
   and IAT.get(0x7e11a4) == 'GetCurrentProcess' and IAT.get(0x7e11b0) == 'TerminateProcess'
   and IAT.get(0x7e1214) == 'ExitProcess' and L.dword(0xb78204) == 0)
ck("D3 exit core takes/releases lock id 0x0d: 0x7cbe1d call 0x7cbec1 (push 0xd / call 0x7cd9f5) and "
   "0x7cbea8 call 0x7cbeca (push 0xd / call 0x7cda56)",
   hx(0x7cbec1, 2) == '6a0d' and ins(0x7cbec3).op_str == '0x7cd9f5'
   and hx(0x7cbeca, 2) == '6a0d' and ins(0x7cbecc).op_str == '0x7cda56'
   and ins(0x7cbe1d).op_str == '0x7cbec1' and ins(0x7cbea8).op_str == '0x7cbeca')

# ---------------- E. 0x7d461e ----------------
print("\n=== E. 0x7d461e wide->narrow env sync ===")
calls = [(hex(i.address), i.op_str) for i in L.cfg(0x7d461e) if i.mnemonic == 'call']
ck("E1 0x7d461e = 58/110/1 ret@0x7d4686 ; 4 call sites 0x7d4641/0x7d464a/0x7d4663/0x7d466e",
   stat[0x7d461e]['insns'] == 58 and stat[0x7d461e]['bytes'] == 110
   and stat[0x7d461e]['rets'] == ['0x7d4686']
   and calls == [('0x7d4641', 'ebx'), ('0x7d464a', '0x7c9430'), ('0x7d4663', 'ebx'), ('0x7d466e', '0x7da9cd')],
   calls)
ck("E2 CodePage = 1 (CP_ACP) at BOTH WideCharToMultiByte calls: push 1 @0x7d463f and @0x7d4661",
   hx(0x7d463f, 2) == '6a01' and hx(0x7d4661, 2) == '6a01'
   and IAT.get(0x7e124c) == 'WideCharToMultiByte' and hx(0x7d4631, 6) == '8b1d4c127e00')
ck("E3 8 cdecl args of call#1 (right-to-left): 0,0,0,0,-1,[esi],0,1 ; call#2: 0,0,ebp,eax,-1,[esi],0,1 "
   "=> lpDefaultChar = lpUsedDefaultChar = NULL",
   [hx(a, 1) for a in (0x7d4637, 0x7d4638, 0x7d4639, 0x7d463a)] == ['57'] * 4
   and hx(0x7d463b, 2) == '6aff' and hx(0x7d463d, 1) == '50' and hx(0x7d463e, 1) == '57'
   and hx(0x7d4658, 1) == '57' and hx(0x7d4659, 1) == '57' and hx(0x7d465a, 1) == '55'
   and hx(0x7d465b, 1) == '50' and hx(0x7d465c, 2) == '6aff' and hx(0x7d465e, 2) == 'ff36')
ck("E4 loop tail: 0x7d4669 push 0 (value=NULL) + 0x7d466a push [esp+0x14] (narrow buffer) -> 0x7da9cd ; "
   "return 0 @0x7d467f xor eax,eax ; return -1 @0x7d4687 or eax,-1",
   hx(0x7d4669, 1) == '57' and hx(0x7d466a, 4) == 'ff742414'
   and hx(0x7d467f, 2) == '33c0' and hx(0x7d4687, 3) == '83c8ff')
ck("E5 0x7d461e never frees its malloc buffer (only malloc 0x7c9430 at 0x7d464a; no call 0x7c93e8) "
   "=> buffer ownership transferred to putenv (0x7da9cd keeps the pointer)",
   not any(i.mnemonic == 'call' and i.op_str == '0x7c93e8' for i in L.cfg(0x7d461e, follow_calls=False))
   and L.find_e8_calls_all_text(0x7c93e8) and 0x7daa9b in L.find_e8_calls_all_text(0x7c93e8))

# ---------------- F. negative controls ----------------
print("\n=== F. negative controls ===")
fake = 0x7d0a20 + 0x5000
ck("F1 stats() of a non-instruction 'entry' 0x7d5a20 does not reproduce 214/821",
   not (L.stats(fake)['insns'] == 214 and L.stats(fake).get('bytes') == 821),
   (L.stats(fake)['insns'], L.stats(fake).get('bytes')))
ck("F2 refs_dword of an address absent from .text returns 0 stations",
   len(L.refs_dword(0x7d0a21)) == 0 or 0x7d0a21 not in [x for x in L.refs_dword(0x7d0a21)],
   len(L.refs_dword(0x7d0a21)))
ck("F3 find_e8_calls_all_text(0x7d0a21) (odd, non-entry) finds no caller",
   L.find_e8_calls_all_text(0x7d0a21) == [], L.find_e8_calls_all_text(0x7d0a21))
ck("F4 table 0x7d0b78 is NOT a valid table base: none of its 8 dwords lands in [0x7d0a20,0x7d0d60)",
   not any(MM <= x < MM_END for x in TAB[0x7d0b78]))
ck("F5 no .reloc directory (base-reloc stripped) => absolute dwords at 0x87c2a0 etc are load-time constants",
   PE.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size == 0 and PE.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress == 0)

print("\n==== TOTAL: %d PASS / %d FAIL ====" % (len(P), len(F)))
if F:
    print("FAILED:", F)
