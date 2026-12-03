# AUDIT S295-R20-AUD (deepseek · read-only cross-family)

Auditor: work/cn:deepseek-v4.1-flash. Round: R295 round20. Method: pefile + capstone streaming
disassembly, TSV record lookup, sha256, grep -a (R14_COMMON.md contains 43 NUL bytes, plain grep
returns rc=1 and must not be used). No gamemd.exe launch, no write to any managed file.

## VERDICTS

V1 PASS  sha256(ra2bench/gamemd.exe)=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches; also re-stated identically by both cards).

V2 PASS  sha256(_r281_lead/insn.tsv)=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; 1392706 data lines + 0 header (first line is 401000 push ebx, no header row).

V3 PASS  TSV line 1357842 "7c8e17 6a01 push 1"; raw PE byte at VA 0x7c8e17 = 6a; first instruction bytes 6a01 identical to TSV record.

V4 PASS  0x7c8e17..0x7c8e24 body = 6 insns (push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret). Zero ecx- or esi-based memory operands, so zero this+0 vptr reads; the only call is E8 rel32 to immediate 0x7c9442; no indirect call and no jmp of any kind. (Card A printed instruction_count=5, i.e. it excluded the trailing ret; harmless.)

V5 FAIL  Measured this-relative write offset set in the 0x7c8e17 body is the EMPTY set. The "all offsets within {0,4,8,0xc,0xd,0x10}" half is only vacuously true and the "at least offset 4 occurs" half is false. Card A's own positive control printed this_write_off4=False and protocol_write4_PASS=False. A COMMON_PROTOCOL label resting on this predicate is not established.

V6 PASS  Setter 0x5d8590 ret-bounded body 0x5d8590..0x5d85d2 (28 insns) contains 0x5d85b6 e85c081f00 -> 0x7c8e17. Setter 0x5d8730 body 0x5d8730..0x5d87d4 (67 insns) contains 0x5d8752 e8c0061f00 -> 0x7c8e17 (plus 0x5d8799 -> 0x7c8b3d). Both direct E8, both inside the first-ret window. Caveat (pre-existing, R14_COMMON line 20694/20702): 0x5d8590 truly extends to 0x5d863b with three rets; the call site still lies in the first segment.

V7 FAIL  In the 0x5d86d0..0x5d872a window the two stores are c70640ed7e00 @0x5d86eb and c70620ed7e00 @0x5d8713, i.e. C7 06 [esi], imm32 = 0x7eed40 then 0x7eed20. Target is the object pointer in esi, NOT the immediate global 0xabfda0; the disp32 a0fdab00 does not occur anywhere in the window (contains_abfda0_disp_in_window=False). The two stores to absolute 0xabfda0 exist elsewhere: pattern c705a0fdab0020ed7e00 x8 at 0x5d5af1,0x5d5e45,0x5d5ea5,0x5d5f01,0x5d604d,0x5d60a0,0x5d6181,0x5d61d4 and c705a0fdab0040ed7e00 x1 at 0x5d5b28. Card B flagged this explicitly (CARD_LITERAL_POS_CONTROL literal_pass=False at both addresses). The claim as written in the card is wrong about the target; the executor's corrected measurement is right.

V8 PASS  Window conditional jumps are exactly 0x5d86f1 je 0x5d8713 and 0x5d86f9 je 0x5d8700. 0x5d86f1 lands ON the derived store; 0x5d86f9 targets an instruction between the stores and rejoins through 0x5d86fe eb13 jmp 0x5d8713. Jumps targeting past 0x5d8713: none. The base store 0x5d86eb precedes any branch. So both stores execute on every path from entry and FIXED_OVERRIDE holds at the static level. The branch only selects [esi+4] fill (ecx vs heap), never the vptr.

V9 PASS  dwords @0x7eed20 = 5d8900,5d8550,5d8730,5d8110 ; @0x7eed40 = 5d88b0,5d8550,5d8590,5d8640; raw 16-byte blocks differ. COL 0x7eed1c -> TD 0x806f28 -> symbols.json class ?$DynamicVectorClass@PAVMultiplayerGameMode@@ (vtable_va 007EED20, col_va 00806F28, td 008307F0). COL 0x7eed3c -> TD 0x806f58 -> ?$VectorClass@PAVMultiplayerGameMode@@ (vtable_va 007EED40, col_va 00806F58, td 008307B8). Names resolve from symbols.json COL/TD fields, not from an in-place TD+12 string pointer (TD+12 raw = 3f244479 / 3f245665, i.e. not a name pointer in this build) — both cards state this correctly.

V10 PASS  Card A result_a.txt prints "positive_control: ... protocol_write4_PASS=False", "negative_control: fake_addr=0x7c8e18 present_in_tsv=False; PASS=True", "SELFCHECK cited=71 mismatches=0". Card B result_b.txt prints "CARD_LITERAL_POS_CONTROL ... literal_pass=False", "MEASURED_POS_CONTROL ... pass=True" (x2), "NEG_CONTROL global=00abfdfc corpus_abs_hits=0 pass=True", "SELFCHECK cited=28 mismatch=0". All three line classes exist in both. Caveat: in each card the positive control passes only after the executor redefined it; the card-literal control fails in both. "Controls passing" is therefore true only of the redefined controls.

V11 PASS  sha256(lead/next_re_20261117_r14/check_disc.py)=5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153 (unchanged, mtime 2026-12-03 06:24, before the round). R14_COMMON.md still carries the CR 1081 token 18 times (grep -a). Executor scripts write only OUT: evidence_a.py OUT=_r295/round20/cardA/result_a.txt, evidence_b.py OUT=_r295/round20/cardB/result_b.txt; no other open(...,'w') target. Discrepancy noted below: R14_COMMON.md and STATUS_BOARD.md do change at 22:21, but that is the lead's own four-piece append (backup R17_LEAD_BASELINE/R14_COMMON.md.20261203T222122_R295_ROUND20.bak), 1 minute after the last executor artifact, and FACT_INDEX_CURRENT.md (12:42) and check_disc.py are untouched.

V12 FAIL  Card B is clean: SUMMARY_B.md VPTR_VERDICT FIXED_OVERRIDE matches result_b.txt, is scoped to the measured init site, and SUMMARY_B.md plus result_b.txt NOTE both correct the card's absolute-global premise, so no runtime-identity overclaim; its two self-hashes match disk byte for byte (evidence_b.py cfa08af1..., result_b.txt 8c6ea4b7...). Card A fails on three counts: (a) _r295/round20/cardA/SUMMARY_A.md DOES NOT EXIST (cardA/ holds only evidence_a.py and result_a.txt), so there is no card-A verdict string to audit; (b) the artifact that does exist says "HELPER_VERDICT: UNDETERMINED" with REASON "the literal fixed-offset-write protocol is NOT established for this helper", which directly contradicts the card's asserted HELPER_VERDICT COMMON_PROTOCOL; (c) result_a.txt is not self-consistent: it claims result_sha256=6c79f7a2f08aa3a250cdd15e9e71f98ca16e8c35b88fb06edef8b727ce562194 and script_sha256=e2478aee0a1fa63ecc1af75937ca88be425ab43d5a98893496e3ea5d1fe6527c, while disk holds result_a.txt=712e7ed52dbaa87fee4d1cf941514ee452c70afb0bc4b98147524f4a2df306b7 and evidence_a.py=37868411a4bb6db4dad8ef7e477c37a6b46d6ef3a8bc97bfdf46dabef1d48ddf. Neither the full file, nor the body before "=== FINAL HASHES ===", nor the rstripped body reproduces the claimed result hash.

## DISCREPANCIES (ranked)

D1 (material) Card A's verdict in the card text (COMMON_PROTOCOL) is not what its executor produced (UNDETERMINED) and its summary file was never written. The executor was in fact right to refuse: V5 shows the helper writes no this-relative field at all, so the fixed-offset predicate is unsatisfiable for 0x7c8e17. Treat HELPER_VERDICT COMMON_PROTOCOL as REFUTED, and UNDETERMINED as the defensible label.

D2 (material) Card B's premise "stores into 0xabfda0" is byte-false. The 0x5d86d0 window writes C7 06 [esi] instance vptrs. Card B caught and documented this; FIXED_OVERRIDE survives because it is restated over the measured [esi] stores.

D3 (material) result_a.txt self-hash mismatch (see V12c): the file was edited or regenerated after its FINAL HASHES block was written. Card B has no such defect. Any lead recompute must not trust card A's FINAL HASHES block.

D4 (minor) Card A instruction_count=5 for a 6-instruction body (trailing ret dropped); the TSV record at 7c8e24 c3 ret is unambiguous.

D5 (minor) "both cards report positive controls passing" holds only after each executor redefined the control; the card-literal positive control fails in both (card A: protocol_write4_PASS=False; card B: literal_pass=False at both addresses).

D6 (minor, reproducibility) R14_COMMON.md contains 43 NUL bytes, so grep treats it as binary and exits 1; the CR 1081 check needs grep -a. R14_COMMON.md and STATUS_BOARD.md both change at 22:21 (lead four-piece append after executor artifacts closed at 22:20), while check_disc.py and FACT_INDEX_CURRENT.md are unchanged. No executor-caused invariant edit is detectable.

D7 (informational, not scored) The real growth policy is not in 0x7c8e17 at all. 0x7c8e17 is a 6-insn forwarder; 0x7c8e25..0x7c8eaf is the body with two indirect calls through the caller-supplied callback at [ebp+0x18] (0x7c8e62 and 0x7c8ea1), zero this+0 vptr reads, zero this-relative writes. Any COMMON_PROTOCOL-style label has to be argued on 0x7c8e25, and even there the callback argument, not the vtable, decides growth. Lead EVIDENCE_R295_ROUND20.md states this correctly.

## MINIMAL RECOMPUTE (read-only, one pass each)

    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv lead/next_re_20261117_r14/check_disc.py
    grep -a -o -E 'CR[ =:]{1,3}1081' lead/next_re_20261117_r14/R14_COMMON.md | wc -l   # expect 18
    sed -n '1357842,1357847p' _r281_lead/insn.tsv                                      # V3
    sed -n '667032,667050p' _r281_lead/insn.tsv                                        # V7/V8 window
    python3 -c "import re;d=open('ra2bench/gamemd.exe','rb').read();print([len(re.findall(re.escape(p),d)) for p in (b'\xc7\x05\xa0\xfd\xab\x00\x20\xed\x7e\x00',b'\xc7\x05\xa0\xfd\xab\x00\x40\xed\x7e\x00')])"  # expect [8, 1]
    python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe');print(hex(pe.OPTIONAL_HEADER.ImageBase))"

Capstone one-liner for V4/V5/V6/V8 (streaming, no md.detail cache):

    python3 -c "
import pefile,capstone
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
S=[(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
d=open('ra2bench/gamemd.exe','rb').read()
def rd(v,n):
    for a,vs,sr,pr in S:
        if a<=v-IB<a+max(vs,sr): return d[pr+(v-IB-a):pr+(v-IB-a)+n]
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for st in (0x7c8e17,0x5d86d0,0x5d8590,0x5d8730):
    print(hex(st),[(hex(i.address),i.mnemonic,i.op_str) for i in m.disasm(rd(st,600),st)][:70])
"

## AUDIT_FINAL: PARTIAL

Static ground truth (V1, V2, V3, V4, V6, V8, V9, V11) is confirmed and independently recomputed. Two claims are refuted as written: V5 (helper has zero this-relative writes, so no offset-4 write and no fixed-offset protocol) and V7 (the 0x5d86d0 stores target [esi], not 0xabfda0). V12 fails for card A: SUMMARY_A.md is absent, its real verdict is UNDETERMINED not COMMON_PROTOCOL, and result_a.txt's FINAL HASHES block does not match the bytes on disk. Card B's VPTR_VERDICT FIXED_OVERRIDE is supported at the static level once the target is corrected to the object pointer; card A's HELPER_VERDICT COMMON_PROTOCOL is not supported by any artifact and should be replaced by UNDETERMINED.
