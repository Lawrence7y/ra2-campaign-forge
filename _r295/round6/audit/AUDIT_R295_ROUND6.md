# R295 Round6 Audit - shared operand and callee role conclusions

Auditor: R17 subagent, role=audit, family=deepseek, model work/cn:deepseek-v4.1-flash.
Mode: read only. No invariant file was edited. Outputs written: this file only.

Inputs audited: _r295/round6/a/evidence.py, _r295/round6/a/result.txt, _r295/round6/a/SUMMARY_A.md,
_r295/round6/b/evidence_b.py, _r295/round6/b/result.txt, _r295/round6/b/SUMMARY_B.md.

## Headline verdict

H1 ("a single shared operand value reaches both callees") is REFUTED as stated, on a provenance defect.
All numeric claims (rel32, instruction counts, E8 counts, ret widths, caller counts) reproduce exactly.

- The register-transport half of H1 is CORRECT and I confirm it: one esi value, set at 0x5d7655 and not
  overwritten between 0x5d7662 and 0x5d76a1, is pushed to both callees.
- The provenance half - that this esi comes from the edx saved by the prologue at 0x5d759a - is FALSE.
  The stack slot read at 0x5d7655 is not the slot written at 0x5d759a. Its only writer in the whole
  function is mov dword ptr [esp + 0x68], esi at 0x5d75aa, whose source is ecx (esi left ecx-sourced at
  0x5d7598 and is not written again before 0x5d75aa). The shared operand is an ecx-derived value, not a
  saved-edx value.

The E8 target identity (H1's "same operand" is at least the same callee pair) is untouched: H1's core
discovery, that one value is handed to both 0x526d90 and 0x528c00, stands.

## Claim-by-claim

| # | Claim (source) | Verdict | Numbers |
|---|---|---|---|
| 1 | rel32 at 0x5d766b and 0x5d76a9 resolve to 0x526d90 and 0x528c00 (A T1, B T1) | PASS | e820f7f4ff rel32 -723168 -> 0x526d90; e85215f5ff rel32 -715438 -> 0x528c00 |
| 2a | 0x526d90: 84 instructions, 6 direct E8, 0 FF, ret 0xc (A T2, B T3) | PASS | 84 / 6 / 0 / ret 0xc at 0x526e6f, body 0x526d90..0x526e72 |
| 2b | 0x528c00: 146 instructions, 11 direct E8, 0 FF, ret 0x10 (A T2, B T3) | PASS | 146 / 11 / 0 / ret 0x10 at 0x528dbd, body 0x528c00..0x528dc0 |
| 3a | callers of 0x526d90 = 3 (A T3, B) | PASS | 0x5cf479, 0x5d766b, 0x76caab |
| 3b | callers of 0x528c00 = 67 (A T3, B) | PASS | 67 addresses, first 0x4f1d7b, includes 0x5d76a9 |
| 4 | PE sha256 matches (A, B) | PASS | 73201cc0...cf67476, size 4825360 |
| 5 | A script / output hashes (A "Hashes") | PASS | script 5d864cfe...3ccc4, result.txt 7d7ffb1b...86a70 - both match recompute |
| 6 | B script / output hashes (B "Hashes") | PASS | script 95522bd4...f093; declared body hash b3f0b617...23e3 equals sha256 of result.txt bytes before the hash line (5637 bytes) |
| 7 | positive and negative controls as declared (A T5, B T5) | PASS | see Control audit |
| 8 | no esi write strictly between 0x5d7662 and 0x5d76a1 (A T4, B T2) | PASS | window 0x5d7655..0x5d76b2 decodes to 27 insns; esi writes at 0x5d7655 and 0x5d76b2 only; 0 in between |
| 9 | shared operand value originates from the edx saved at prologue 0x5d759a (A T4, B T2) | REFUTED | slots differ by 8 bytes; writer is 0x5d75aa from ecx |
| 10 | "0x5d7655 executes on first fallthrough only; each loop iteration uses the retained esi value" (A T1 note) | REFUTED | 0x5d7653 is a 2-byte jmp to 0x5d7659, so 0x5d7655 is not reached by fallthrough; it is only reached by jl 0x5d7c7a |

Verdict key: PASS means reproduced with an independent method. REFUTED means the stated claim is false as
written in the card summary.

## Check 1 - raw E8 rel32 from PE bytes

Computed from file bytes only, no decoder, little-endian signed 32-bit:

- 0x5d766b bytes e820f7f4ff, rel32 -723168 (0xfff4f720), 0x5d766b + 5 - 723168 = 0x526d90.
- 0x5d76a9 bytes e85215f5ff, rel32 -715438 (0xfff51552), 0x5d76a9 + 5 - 715438 = 0x528c00.

Matches A T1 and B T1 exactly, including B's decimal rel32 values.

## Check 2 - esi writes and push esi in 0x5d7655..0x5d76b2

Window decoded with detail-capable decoder, 27 instructions from 0x5d7655 through 0x5d76b2 inclusive:

- esi writes: 0x5d7655 (mov esi, dword ptr [esp + 0x6c]) and 0x5d76b2 (mov esi, eax).
- push esi: 0x5d7662 and 0x5d76a1, exactly two, both before the two calls.
- no memory store through esi in the window, so no aliasing write to the register's source.
- esi writes strictly between 0x5d7662 and 0x5d76a1: 0. CONFIRMED.
- Calls between the two pushes (0x7b6280, 0x7b4620, 0x7b4630) do not write esi: 0x7b6280 and 0x7b4620 are
  leaf stubs with no esi access, and 0x7b4630 saves esi with push esi at 0x7b4631 and restores it.

Register-transport claim PASS.

## Check 2b - provenance of the esi value (the decisive check)

Exact esp model over 0x5d7590..0x5d7c92, with effective address taken before push and after pop, and call
net effect equal to the callee's ret immediate:

- esp at 0x5d759a (prologue edx save): rel 0. Slot written: rel -176 (-0xb0), reference [esp + 0x6c].
- esp at 0x5d7655 (the esi load): rel -8. Slot read: rel -184 (-0xb8), reference [esp + 0x6c].
- -176 is not -184. The two references use the same displacement with different esp, so they name
  different slots.

The load slot rel -184 has exactly one writer in the entire function: 0x5d75aa,
mov dword ptr [esp + 0x68], esi, where esp is rel -4, giving -4 + 0x68 = -184. The value stored there is
esi, and esi was last written at 0x5d7598 as mov esi, ecx. There is no other esi write on the path
0x5d7598 -> 0x5d75aa (only push esi reads at 0x5d7597 and 0x5d7632).

Therefore the operand shared by the two callees is an ecx-derived object pointer (the this-pointer class
handle), not the saved edx. Both cards assert the edx provenance:

- SUMMARY_A: "both callees consume the esi loaded at 0x5d7655 from [esp+0x6c] (edx saved at prologue 0x5d759a)".
- SUMMARY_B: "the saved-edx-derived esi operand at 0x5d7590 feeds both callees" and title "raw rel32 call
  decode" section restated as "saved-edx-derived".

Both are REFUTED. Note B's phrasing in its own T2 table is actually correct (it labels 0x5d7655 only as
"mov esi, dword ptr [esp + 0x6c]", WRITE) - the error is in B's headline/Task 2 narrative and in A's T4
line "T4 0x5d7655 loads esi from [esp+0x6c]" presented as the same slot as 0x5d759a.

Mechanism of the error: a displacement match was treated as a slot match while esp differed by 8 bytes
(one push 0x5d759e at 0x5d759e relative to the later two pushes ebp/edi at 0x5d764c/0x5d764d that remain
unpopped at 0x5d7655). There are zero pop and zero add esp in 0x5d759e..0x5d7655, and 7 pushes, so the
8-byte difference cannot be restored before the load.

## Check 2c - card A's fallthrough note

SUMMARY_A states the 0x5d7653 jmp "skips over 0x5d7655 and re-enters the loop at 0x5d7659, so the mov at
0x5d7655 executes on first fallthrough only". This is backwards:

- 0x5d7653 is eb04, a 2-byte jmp, so control never falls through into 0x5d7655.
- The only reference to 0x5d7655 in the function is jl 0x5d7c7a, the loop backedge.
- 0x5d7655 therefore executes on every loop iteration and never on entry.

The conclusion A draws from it (the loop reuses a retained esi value) is not supported. Every iteration
reloads esi from the slot. The register-transport conclusion is unaffected because the reload always reads
the same slot, which has a single writer, but the stated control-flow rationale is REFUTED.

Secondary observation, recorded not scored: esp at the backedge 0x5d7c7a is rel -344 while esp at the loop
head 0x5d7655 is rel -292, an imbalance of 52 bytes that the in-range esp model does not close (it may be
closed by cleanup on the paths that leave the loop body, which I did not exhaustively enumerate). This does
not affect any count in this audit, but it means A's and my own esp model are not claimed to be globally
balanced; the slot identity result above depends only on the segment 0x5d759a..0x5d7655, which has no pop,
no add esp and 7 pushes and is therefore exact.

## Check 3 - callee bodies

Independent forward decode to first ret:

- 0x526d90: 84 instructions, last 0x526e6f ret 0xc, body bytes 0x526d90..0x526e72 (226 bytes). Only ret in
  body is 0x526e6f. Direct E8 calls 6 at 0x526da0, 0x526dd9, 0x526df5, 0x526e05, 0x526e1c, 0x526e62 with
  targets 0x7b5440, 0x4a1de0, 0x52b600, 0x52b620, 0x52b430, 0x7b4630. FF indirect 0. push 9.
- 0x528c00: 146 instructions, last 0x528dbd ret 0x10, body bytes 0x528c00..0x528dc0 (448 bytes). Only ret in
  body is 0x528dbd. Direct E8 calls 11 with targets 0x7b5440 x3, 0x4a1de0 x2, 0x52b4f0, 0x52b170, 0x52b600,
  0x52b620, 0x52b390, 0x7b48d0. FF indirect 0. push 14.

All six figures match both cards, including A's push counts 9 and 14 and B's byte spans. PASS.

Role labels: A calls these "INI-enumeration-like" and "INI-string-retrieval-like" and B endorses
"distinguishable static roles". The structural separation (84 vs 146 instructions, 6 vs 11 direct calls,
ret 0xc vs ret 0x10) is objective and reproduced. The semantic labels are interpretive; I did not attempt
to confirm them and they are out of scope for this audit. The ret widths are what make the two caller push
counts (3 and 4) consistent, and that consistency holds.

Stack-argument consistency: 0x526d90 ret 0xc implies 12 bytes of stdcall cleanup, matching the 3 pushes at
0x5d7661, 0x5d7662, 0x5d7663. 0x528c00 ret 0x10 implies 16 bytes, matching pushes at 0x5d769a, 0x5d769f,
0x5d76a0, 0x5d76a1. Both cards' argument accounting PASS.

## Check 4 - caller recount over the whole .text

Two fully independent methods, both scanning 0x401000..0x7e038d:

- Method M1, byte anchored: scan every raw 0xE8 in .text (81635 occurrences), decode rel32, keep matches.
- Method M2, shadow decode: linear decode of .text in 4096-byte chunks with 16-byte overlap to avoid the
  chunk-boundary alignment drift A warned about, keep call instructions whose opcode byte is 0xE8.

Result, sets identical between M1 and M2, zero divergence in either direction:

- 0x526d90: 3 callers - 0x5cf479, 0x5d766b, 0x76caab. PASS.
- 0x528c00: 67 callers - 0x4f1d7b, 0x4f1fe1, 0x4f208e, 0x4f2ced, 0x4f2d5c, 0x4f32a4, 0x4f32e9, 0x4f332e,
  0x4f337c, 0x4f33ca, 0x4f38f9, 0x4f39c1, 0x4f3bf3, 0x5cefc9, 0x5cf10e, 0x5cf162, 0x5cf284, 0x5cf2e0,
  0x5cf42c, 0x5cf4c7, 0x5cf9f0, 0x5cfa65, 0x5cfaf0, 0x5cfb63, 0x5cfbef, 0x5cfcf4, 0x5cfd69, 0x5cfe50,
  0x5cffb5, 0x5d76a9, 0x69a659, 0x768236, 0x768287, 0x7682dc, 0x768343, 0x768643, 0x768713, 0x7687a0,
  0x76881a, 0x7688d8, 0x768a21, 0x768ae1, 0x768b84, 0x768bc9, 0x768c0f, 0x768c7e, 0x768cc3, 0x768dd9,
  0x768f91, 0x76c555, 0x76cae0, 0x76cc4b, 0x76ccbb, 0x76cd0d, 0x770655, 0x770774, 0x77089d, 0x771114,
  0x7711fd, 0x77884f, 0x77890c, 0x778956, 0x778bcf, 0x778dd1, 0x778e24, 0x779c3d, 0x779ebd. PASS.

The prefix of 30 in A's result.txt is consistent with this full list. Both counts PASS.

Process note: my first M2 attempt returned 0 for both targets due to a bug in my own chunk handling
(min() of a byte slice with an empty literal). I did not accept that result and re-ran with the corrected
overlap sweep; the corrected M2 reproduces M1 exactly. Recorded so the reader can distinguish the bug from
the finding.

## Check 5 - PE hash and controls

- PE ra2bench/gamemd.exe: size 4825360, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476,
  identical to both cards. PASS.
- A script sha256 5d864cfe5cfa2698056569a6e86762fd0bc37210bebad730d8bfcb2ca9bbccc4, A result.txt sha256
  7d7ffb1b5c43e1beb0302a845e3571b96465f3d2278773ff0be7e1cbca786a70 - both reproduce. PASS.
- B script sha256 95522bd4d88776237768cafacc3e27b8fd5c2ffa532c48db13a8e26c17c0f093 reproduces. B's declared
  OUTPUT BODY SHA256 b3f0b617ea0f7e416107633d7e89f382aff0dc27d2af8eca7547c75003f823e3 reproduces as the
  sha256 of the first 5637 bytes of result.txt (everything before its own hash line). Self-referential by
  construction but internally consistent. PASS, with the note that the exact hashed region is not stated
  in B's summary and only the prefix interpretation reproduces.
- Positive control 0x7b4630: bytes 53568b74240c8bd9 for 8 bytes, and full first 10 are 53568b74240c8bd985f6.
  A and B both quote the 8-byte prefix; my first probe compared 10 bytes against their 8-byte literal and
  reported a false mismatch, which was my error, not theirs. With matching widths: PASS.
- Positive control 0x5d766b = e820f7f4ff: PASS.
- Positive control 0x5d7590 = 81ec14010000: PASS (B only; A does not test this one).
- Negative, corrupt rel32 00000000 at 0x5d766b resolves to 0x5d7670, not 0x526d90: PASS.
- Negative, fabricated 0x59999999 is outside .text (0x401000..0x7e038d), yields no bytes and no callers:
  PASS.
- Negative, pattern deadbeef absent from whole file: 0 occurrences, consistent with both cards. PASS.
- symbols.json does not index 0x526d90 or 0x528c00: 0 substring hits for either address in hex form or with
  0x prefix, confirming A's statement. PASS.

## What is not claimed

- No runtime identity, vtable slot, or class ownership is asserted anywhere in this audit.
- The ecx-derived operand is not named to a specific object. I state only that its static source is ecx via
  0x5d7598 and the slot at 0x5d75aa, and that it is not edx.
- Semantic role labels (INI enumeration vs string retrieval) are reproduced structurally, not confirmed
  semantically.
- The 52-byte esp imbalance at the loop backedge is noted but not resolved.

## Minimum reproducible commands

Single command, byte-anchored, prints rel32, esi def-use, both callee profiles and the PE hash:

    python3 -c "
    import struct,hashlib
    from capstone import *
    d=open('ra2bench/gamemd.exe','rb').read()
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    O=lambda v:v-0x400000
    for v in (0x5d766b,0x5d76a9):
        b=d[O(v):O(v)+5]; r=struct.unpack('<i',b[1:5])[0]
        print('rel32',hex(v),b.hex(),r,hex((v+5+r)&0xffffffff))
    w=[(a,m,o) for a,s,m,o in md.disasm_lite(d[O(0x5d7655):O(0x5d7655)+0x70],0x5d7655) if a<=0x5d76b2]
    print('win_insns',len(w))
    print('esi_writes',[hex(a) for a,m,o in w if m in('mov','lea','xor','pop','movzx') and o.split(',')[0].strip()=='esi'])
    print('push_esi',[hex(a) for a,m,o in w if m=='push' and o.strip()=='esi'])
    print('esi_writes_between',[hex(a) for a,m,o in w if m in('mov','lea','xor','pop','movzx') and o.split(',')[0].strip()=='esi' and 0x5d7662<a<0x5d76a1])
    for st in (0x526d90,0x528c00):
        ins=[]
        for a,s,m,o in md.disasm_lite(d[O(st):O(st)+0x200],st):
            ins.append((a,m,o))
            if m.startswith('ret'): break
        print('callee',hex(st),'insns',len(ins),'e8',sum(1 for a,m,o in ins if m=='call' and d[O(a)]==0xe8),'ff',sum(1 for a,m,o in ins if m=='call' and d[O(a)]==0xff),'ret',ins[-1][1],ins[-1][2],'push',sum(1 for a,m,o in ins if m=='push'))
    print('sha256',hashlib.sha256(d).hexdigest())
    "

Observed output: rel32 0x5d766b e820f7f4ff -723168 0x526d90; rel32 0x5d76a9 e85215f5ff -715438 0x528c00;
win_insns 27; esi_writes ['0x5d7655', '0x5d76b2']; push_esi ['0x5d7662', '0x5d76a1']; esi_writes_between [];
callee 0x526d90 insns 84 e8 6 ff 0 ret ret 0xc push 9; callee 0x528c00 insns 146 e8 11 ff 0 ret ret 0x10
push 14; sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Second command, caller recount by shadow decode over the whole .text:

    python3 -c "
    from capstone import *
    d=open('ra2bench/gamemd.exe','rb').read()
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    LO,HI=0x401000,0x7e038d
    tg={0x526d90:set(),0x528c00:set()}
    s=LO
    while s<HI:
        e=min(s+0x1000,HI); off=s-0x400000
        for a,sz,m,o in md.disasm_lite(d[off:off+(e-s)+16],s):
            if a>=e: break
            if m=='call' and d[a-0x400000]==0xe8:
                t=int(o,16)
                if t in tg: tg[t].add(a)
        s=e
    for t in sorted(tg): print('callers',hex(t),len(tg[t]),sorted(hex(x) for x in tg[t])[:4])
    "

Observed output: callers 0x526d90 3 ['0x5cf479', '0x5d766b', '0x76caab']; callers 0x528c00 67
['0x4f1d7b', '0x4f1fe1', '0x4f208e', '0x4f2ced'].

Third command, the provenance check that refutes claim 9 (prints the two slots and the single writer):

    python3 -c "
    import re
    from capstone import *
    d=open('ra2bench/gamemd.exe','rb').read()
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    def bts(v,n): return d[v-0x400000:v-0x400000+n]
    def retimm(c):
        for a,s,m,o in md.disasm_lite(bts(c,900),c):
            if m.startswith('ret'): return int(o,16) if o else 0
    ins=[(a,s,m,o) for a,s,m,o in md.disasm_lite(bts(0x5d7590,0x7c92-0x7590+16),0x5d7590)]
    esp=0; esp_at={}; rows=[]
    for a,s,m,o in ins:
        ea=esp+(4 if m=='pop' else 0)
        mm=re.match(r'^(?:dword ptr |byte ptr |word ptr )?\[esp \+ (0x[0-9a-f]+|\d+)\]',o)
        if mm: rows.append((a,ea+int(mm.group(1),0),m,o))
        if m=='push': esp-=4
        elif m=='pop': esp+=4
        elif m=='sub' and re.fullmatch(r'esp, (0x[0-9a-f]+|\d+)',o): esp-=int(o.split(',')[1],0)
        elif m=='add' and re.fullmatch(r'esp, (0x[0-9a-f]+|\d+)',o): esp+=int(o.split(',')[1],0)
        elif m=='call' and re.fullmatch(r'0x[0-9a-f]+',o): esp+=(retimm(int(o,16)) or 0)
        elif m=='call': esp-=4
        esp_at[a]=esp
    E=esp_at[0x5d759a]
    print('save_slot',E+0x6c,'load_slot',esp_at[0x5d7655]+0x6c,'same',E+0x6c==esp_at[0x5d7655]+0x6c)
    print('writers_of_load_slot',[(hex(a),m,o) for a,ab,m,o in rows if ab==esp_at[0x5d7655]+0x6c and a<0x5d7655])
    print('esi_source',[(hex(a),m,o) for a,s,m,o in ins if a<=0x5d75aa and m in('mov','lea','xor','pop') and o.split(',')[0].strip()=='esi'])
    print('refs_to_0x5d7655',[(hex(a),m,o) for a,s,m,o in ins if m.startswith('j') and o=='0x5d7655'])
    "

Observed output: save_slot -176 load_slot -184 same False; writers_of_load_slot
[('0x5d75aa', 'mov', 'dword ptr [esp + 0x68], esi')]; esi_source
[('0x5d7598', 'mov', 'esi, ecx')]; refs_to_0x5d7655 [('0x5d7c7a', 'jl', '0x5d7655')].

## Recommended follow-up for the lead

1. Retract the edx provenance in both round6 summaries. The correct statement is: both callees receive an
   operand derived from ecx (this pointer, saved as esi at 0x5d7598, spilled at 0x5d75aa) and reloaded at
   0x5d7655.
2. H1 may be re-issued as register-transport only, with the provenance sentence removed.
3. Drop A's fallthrough note; 0x5d7655 is a loop-head label reached solely by the jl backedge.
4. Card B's own Task 2 table is right; only its narrative is wrong. A's T4 needs a slot-offset line added
   (prologue save -0xb0 versus load -0xb8) so the defect is not repeated.

No invariant file was modified. This audit wrote exactly one file, this one.

DONE
