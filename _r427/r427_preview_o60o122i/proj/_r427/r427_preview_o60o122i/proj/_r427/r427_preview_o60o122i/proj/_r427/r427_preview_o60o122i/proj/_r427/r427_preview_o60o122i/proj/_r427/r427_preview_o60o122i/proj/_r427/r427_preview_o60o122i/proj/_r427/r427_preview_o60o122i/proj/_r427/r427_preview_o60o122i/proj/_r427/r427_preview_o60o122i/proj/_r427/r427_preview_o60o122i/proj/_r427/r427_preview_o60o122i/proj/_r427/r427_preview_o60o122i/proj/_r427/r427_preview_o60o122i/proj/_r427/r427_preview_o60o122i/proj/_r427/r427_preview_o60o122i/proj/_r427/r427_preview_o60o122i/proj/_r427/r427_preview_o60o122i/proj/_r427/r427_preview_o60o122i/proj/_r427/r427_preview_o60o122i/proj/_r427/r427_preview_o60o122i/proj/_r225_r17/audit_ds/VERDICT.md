R225 AUDIT (deepseek / audit role) - READ-ONLY RECHECK
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  (MATCH)
binary size = 4825360 = 0x49a110
rounds used: 6 scripted passes (v1..v7), all evidence archived in this dir.

METHOD NOTE
Every number below was produced by my own scripts, not copied from m5..m8 / e1 / e2.
Passes: v1_struct.py (CFG/span/C8/C12/C15), v2_args.py (raw call-site windows),
v4_slots.py + v5_final.py (push/pop-debt-aware arg simulation -> slot table),
v7_scope.py (authoritative 62-site arg table including flag provenance).
Arg-4 rule used: 0x7daf28 is cdecl (single byte c3 ret, no imm, caller does add esp,0x30/0x34/0x40),
frame slots are +8=flag, +0xc=lcid, +0x10=id, +0x14=dest; dest is therefore the FIRST (deepest)
of the 4 pushes. A push consumed by a later pop is not an argument.

Two of my early passes were wrong before being fixed (parser bugs: bracket stripping, decimal
vs hex immediates, host register-save pushes counted as args). Final numbers below come only
from the corrected passes; the buggy intermediate output is kept in v4_out.txt / v5_out.txt for
auditability but is superseded.

===========================================================================
VERDICT TABLE
===========================================================================

C1 = TRUE | 334 insns / 846 B (846 = sum of insn sizes = span) / 1 ret = 0x7d6493;
    raw E8->0x7daf28 scan inside [0x7d6146,0x7d6494) = 43 sites, all on instruction
    boundaries, opcode set = {0xE8} |
    repro: L.stats(0x7d6146); raw 43 E8 hits cross-checked against cfg insn-start set

C2 = TRUE | 43/43 resolved, distinct = 43, set == {0x0} U {0x4..0xa4 step 4} U {0xa8}
    (missing 0, extra 0); slot 0x0 count = 1, slot 0xa8 count = 1 |
    repro: v5_final.py section D -> "resolved 43/43 distinct=43",
           "set=={0}u{4..0xa4}u{0xa8}: True", "slot 0x0 count=1 slot 0xa8 count=1"

C3 = TRUE | 43 sites, 43 mutually distinct ids; set == {0x1f,0x20,0x1003} U {0x28..0x4f};
    0x28..0x4f present = 40/40; missing = [] extra = [] |
    repro: v5_final.py section D last 3 lines

C4 = TRUE | all 7 sub-claims PASS independently:
    0x0->0x37; 0x4..0x18->0x31..0x36; 0x1c->0x30; 0x20..0x34->0x2a..0x2f;
    0x38..0x64->0x44..0x4f; 0x68..0x94->0x38..0x43;
    0x98/0x9c/0xa0/0xa4/0xa8 -> 0x28/0x29/0x1f/0x20/0x1003 |
    full map: 0:37 4:31 8:32 c:33 10:34 14:35 18:36 1c:30 20:2a 24:2b 28:2c 2c:2d 30:2e 34:2f
    38:44 3c:45 40:46 44:47 48:48 4c:49 50:4a 54:4b 58:4c 5c:4d 60:4e 64:4f
    68:38 6c:39 70:3a 74:3b 78:3c 7c:3d 80:3e 84:3f 88:40 8c:41 90:42 94:43
    98:28 9c:29 a0:1f a4:20 a8:1003 |
    repro: v5_final.py section E (7/7 PASS)

C5 = TRUE | CFG 124 insns / 290 B / unique ret 0x7d6a1c; E8->0x7daf28 inside body = 15 sites;
    flag=1 (literal push 1) offsets = 0xc,0x10,0x14,0x18,0x1c,0x20,0x24 (7 dword slots);
    flag=0 (literal push 0) offsets = 0x28..0x2f (8 consecutive byte slots) |
    repro: v2_args.py section B (15 raw windows); v7_scope.py section B

C6 = TRUE | flag=0 8 ids == {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57}; flag=1 7 ids ==
    {0x14,0x15,0x16,0x17,0x18,0x50,0x51}; 15 distinct, overlap = {} |
    repro: v7_scope.py section B (all three sub-checks True)

C7 = TRUE | 0x7d68fc mov esi,[esp+8] (object base) ; 0x7d6a04 83c62f add esi,0x2f ;
    0x7d6a09 56 push esi ; 0x7d6a0f call 0x7daf28 -> slot 0x2f, NOT [esi+0x2f]
    (there is no displacement in the final site at all - the +0x2f was folded by the add) |
    repro: v3_sim.py section F; bytes 83c62f at 0x7d6a04

C8 = PARTIAL | 27 insns / 55 B / unique ret 0x7d6a3c / no call in body / exactly 1 E8 site in
    whole .text = 0x7d696b and it IS inside 0x7d68fb  ->  all TRUE.
    BUT cmp immediate count is 4, not 3:
      0x7d6a28 3c30 cmp al,0x30
      0x7d6a2c 3c39 cmp al,0x39
      0x7d6a3d 3c3b cmp al,0x3b
      0x7d6a4d 803800 cmp byte ptr [eax],0     <- 4th cmp, zero-terminator test
    The claim is only TRUE under the narrower reading "cmp al,imm8 with immediates" (3 of them).
    Also: cfg()['last'] = 0x7d6a52 jmp 0x7d6a35, i.e. linear flow runs PAST the ret; the body is
    reachable-bounded, not contiguous. |
    repro: v1_struct.py section I; byte dump 0x7d6a1d..0x7d6a53

C9 = TRUE | 62 E8 sites to 0x7daf28 in whole .text; flag=1: 53 ; flag=0: 9 ; unresolved: []
    flag=0 ids == {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57,0x1004} (exact match);
    flag=1 ids 53 distinct; overall 62/62 distinct |
    repro: v7_scope.py section A ("C9 flag split 53/9 -> 53/9 match=True")

C10 = TRUE | cfg insns = 264 / 275 / 259; unique rets = 0x7cfb12 / 0x7cfe1b / 0x7d02bd;
    call dword ptr [slot] type calls: 0x7cf7e8 -> 1 (0x7cfaac dword ptr [0x7e127c]=HeapFree),
    0x7cfb13 -> 0, 0x7cffc8 -> 0; total == 1.
    Caveat: 0x7cf7e8 additionally has 2 register-indirect calls (0x7cfa3f call edi,
    0x7cfa9a call edi); total indirect = 3. TRUE only for the "[slot]" wording. |
    repro: v1_struct.py section A + section C

C11 = TRUE | 0x7cfe1c: 53 insns / 177 B / unique ret 0x7cfecc / 0 direct E8 calls /
    4 indirect (0x7e12a4 HeapReAlloc, 0x7e1278 HeapAlloc, 0x7e1294 VirtualAlloc,
    0x7e127c HeapFree); 0x7cfecd: 85 insns / 251 B / unique ret 0x7cffc7 / 0 direct E8 /
    1 indirect (0x7e1294 VirtualAlloc);
    E8 callers: 0x7cfe1c <- 0x7cfbdf (1, unique); 0x7cfecd <- 0x7cfbee (1, unique) |
    repro: v1_struct.py sections A/C/D

C12 = TRUE | cfg(0x7ca090) = 53 insns, 0 ret, last = 0x7ca274
    jmp dword ptr [ecx*4 + 0x7ca370]; linear decode from 0x7ca090 = 113 insns ending
    ret 0x7ca1ee; [ebp+N] inside cfg = {+8 (0x7ca09b), +0xc (0x7ca095), +0x10 (0x7ca098)} = 3 |
    repro: v1_struct.py section H; v2_args.py section D

C13 = PARTIAL | counts are TRUE: instruction-level references to the six-slot window
    inside each body = 20 (0x7cf7e8) / 7 (0x7cfb13) / 0 (0x7cffc8).
    BUT "静态值全 0" is VACUOUS: all six slots live past end-of-file.
    file size = 0x49a110; off_of(0xb78b88) = 7834504 > filesize;
    bytes_at(0xb78b88,4) returns b"" (len 0) and dword() therefore silently yields 0.
    .data has vsize 0x367be4 but rawsize only 0x6c000, so 0xb78b88 is BSS inside .data -
    loader-zeroed, not "initialized to 0 in the file". The correct statement is
    "BSS-resident, zero-initialised at load", and the negative result carries no
    information about the initialiser (there is no file image to inspect). |
    repro: v3_sim.py section E; os.path.getsize vs L.off_of(0xb78b88)

C14 = TRUE | E8->0x7cf7e8: 3 sites = 0x7c9406 / 0x7d0fd8 / 0x7d101c;
    E8->0x7cfb13: 3 sites = 0x7c9484 / 0x7d0fb6 / 0x7d33ab;
    E8->0x7cffc8: 1 site = 0x7d0fa5;
    refs_dword(<entry>) = 0 for all three (no dword immediate / table entry points at them) |
    repro: v1_struct.py section D

C15 = TRUE | 3 lctype sites in 0x7d6624, ids 0xe / 0xf / 0x10, all flag(arg1)=1,
    arg4 = 0xb78508 / 0xb7850c / 0xb78510 (three DISTINCT globals, no struct slot, no lea);
    unique ret = 0x7d67f8 |
    repro: v7_scope.py section C

TALLY: TRUE 12 (C1,C2,C3,C4,C5,C6,C7,C9,C10,C11,C12,C14,C15 -> 13 entries incl. C15)
       PARTIAL 2 (C8, C13)
       FALSE 0
       (13 + 2 = 15 claims; C1..C15)

===========================================================================
3 INCREMENTS THE MAIN SESSION MAY HAVE MISSED
===========================================================================

I-1. BSS trap invalidates the "static value = 0" idiom anywhere in this binary.
     0xb78b88/8c/90/94/98/9c all sit past end-of-file (file 0x49a110, need 0xb78b88+4).
     lib_r220.dword() maps a past-EOF VA to a zero-length slice and returns 0 instead of
     raising, so "value == 0" is indistinguishable from "address not in file". Any future
     claim of the form "global X is statically 0" must first assert
     L.off_of(X) + 4 <= filesize. The same silent-zero path also affects L.u8/u16/cstr.

I-2. 0x7d6a1d is not a comparator, it is a destructive in-place text rewrite.
     0x7d6a30 sub al,0x30 / 0x7d6a32 mov byte ptr [ecx],al converts ASCII digits to binary
     nibbles in the caller's buffer; 0x7d6a3d-0x7d6a50 finds 0x3b (';') and memmoves the tail
     down by one byte (mov byte ptr [eax],dl loop). So the LCType 0x53 site at 0x7d6a0f
     passes the *mutable tail* of the 0xa8 object (esi+0x2f) into a parser that
     rewrites it, and the only caller is 0x7d696b inside 0x7d68fb. Treat 0x53's payload as
     "digit string, ';'-stripped" rather than as an opaque dword/byte.

I-3. Host 0x7d6624 does NOT participate in the 0xa8-object scheme, and it clobbers ebp.
     0x7d6647 is pop ebp (5d) following push 1 (6a01), so ebp = 1 for the remainder; all three
     lctype calls then pass arg1 = ebp = 1 (flag=1). arg4 is a bare absolute address
     (push 0xb78508 / 0x...0c / 0x...10) pushed as the deepest arg, i.e. dest = the global
     itself. 0x7d6146 passes dest = lea ecx,[esi+...] (a struct field). So the "LCType id ->
     dword slot in a 0xa8 struct" model applies to 0x7d6146 and 0x7d68fb only; the 0xe/0xf/0x10
     trio writes to three standalone globals. Do not generalise the slot table to it.

===========================================================================
3 MOST LIKELY MISREAD CALIBRATIONS
===========================================================================

M-1. "体内 E8 调 0x7daf28 恰 N 个站点" is a filtered count, not a call count.
     0x7d68fb contains 16 call instructions: the 15 lctype sites plus
     call 0x7d6a1d at 0x7d696b. The claim "15 个站点" is correct for the filtered set but
     "15 calls in the body" would be wrong. Same shape in 0x7d6aa2 (16 calls: 15 lctype +
     1 call dword ptr [0x7e12d4]) and 0x7daf28 itself (11 calls: 10 E8 + 1 indirect).

M-2. "indirect call" must be split into call dword ptr [slot] vs call reg.
     0x7cf7e8 has 1 [slot] indirect (0x7cfaac HeapFree) and 2 register-indirect
     (0x7cfa3f / 0x7cfa9a, both call edi). C10's "合计恰好 1 处" is only defensible for
     the [slot] form; total indirect is 3. 0x7cffc8 has zero calls of any kind, so its
     "没有直接 E8 call" is true but weak - it is a pure arithmetic leaf.

M-3. cfg()['bytes'] and "unique ret" are not what they look like.
     stats()['bytes'] = last-insn-end - entry, where 'last' is the HIGHEST-ADDRESS insn in the
     reachable set, not a fall-through end. For 0x7d6a1d and 0x7daf28 'last' is a jmp
     (0x7d6a52 / 0x7db05b) sitting past the ret, so the quoted span overshoots the function
     extent. For 0x7ca090 stats() reports bytes=491 while the sum of instruction sizes is
     only 176 (2.8x inflation) because the jump-table targets are scattered up to 0x7ca274.
     Conversely m7_out.txt H5 decoded 0x7d68fb's tail misaligned (starting at 0x7d6a15 inside
     add esp,0x30), producing a phantom ret at 0x7d6a18; the correct tail is
     0x7d6a14 add esp,0x30 / 0x7d6a17 or eax,ebx / 0x7d6a19 pop ebx / 0x7d6a1a pop edi /
     0x7d6a1b pop esi / 0x7d6a1c ret. Trusting that phantom ret would have contradicted
     "unique ret 0x7d6a1c" and it has to be discarded.

===========================================================================
MINIMAL RE-PROOF COMMANDS (one line each, from /home/t628/projects/ra2-campaign-forge)
===========================================================================
C1,C5,C8,C10,C11,C12,C15 :  timeout 300 python3 _r225_r17/audit_ds/v1_struct.py
C2,C3,C4                 :  timeout 300 python3 _r225_r17/audit_ds/v5_final.py
C5,C6,C9,C15             :  timeout 300 python3 _r225_r17/audit_ds/v7_scope.py
C7                       :  timeout 300 python3 _r225_r17/audit_ds/v3_sim.py
C13 (BSS)                :  timeout 300 python3 _r225_r17/audit_ds/v3_sim.py   (section E)

BLOCKING ISSUE: none. No claim is FALSE. C8 needs its cmp count restated as 4
(or explicitly qualified as cmp-with-immediate); C13 needs "BSS, loader-zeroed"
instead of "statically 0".

No managed document was modified. No git command was run. Only files under
_r225_r17/audit_ds/ were written.
