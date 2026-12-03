# R295 round10 audit: vt slot tables and RTTI chains

Role: audit, family deepseek, model work/cn:deepseek-v4.1-flash. Read-only. No gamemd.exe launch, no capstone, no runtime object identity, no gate or FACT_INDEX writes.

AUDIT_VERDICT=PASS
Q_A_VERDICT=H2
Q_B_VERDICT=H2

Artifacts:
- _r295/round10/audit/audit.py (single-run audit script)
- _r295/round10/audit/audit.txt (full stdout, LF only, ends with DONE-AUDIT)

Minimal recompute command:

    python3 _r295/round10/audit/audit.py

The script writes its own audit.txt and exits 0. Every number below is printed by that one run.

## 1. Input integrity (3 of 3 PASS)

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches.
- Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches.
- Corpus line count 1392706, matches.
- Sections re-read through pefile: .text 0x401000..0x7e038d, .rdata 0x7e1000..0x811074, .data 0x812000..0xb79be4, .rsrc, .detour. ImageBase 0x400000.

## 2. Q-A: slot tables (H2 confirmed, independently derived)

Each of the four targets begins a window of eight aligned dwords whose first seven entries are all .text function pointers and whose eighth (vt+28) is an .rdata dword.

Slot0 values confirm exactly as claimed:

- 0x7eeb54 slot0 raw 10175d00 = 0x5d1710
- 0x7eeb34 slot0 raw b0175d00 = 0x5d17b0
- 0x7eeb14 slot0 raw 50185d00 = 0x5d1850
- 0x7eea54 slot0 raw 301a5d00 = 0x5d1a30

All 28 audited slot values are distinct (28 of 28), and the four slot0 values are 4 of 4 distinct. Pairwise set intersection between the four tables is empty on all six pairs, so the four tables are distinct as requested.

Fake control 0x7eeb00 has only 6 of 7 positions 0 through 6 in .text; position 4 is 0x806af0, an .rdata COL pointer. Structural check fails, as claimed.

Two findings that strengthen rather than weaken H2, both derived here:

- The dword at vt+28 of every audited table is itself a COL-shaped pointer (signature 0, pTD in .data, pCHD in .rdata). For the two contiguous pairs it is exactly the next table vt-4 value, so the seven-slot end is corroborated by an independent syntactic marker and not just by guessing.
- A bounded enumeration of 0x7ee800..0x7eec00 at four-byte granularity finds 23 COL-fronted seven-.text-slot tables, i.e. the group is larger than the four audited members and is delimited on both sides.

Fake window provenance, derived: 0x7eeb00 is not a distinct table. It sits 0x0c before the real table at 0x7eeaf4; its slots 0 through 3 are slots 3 through 6 of that table, slot 4 is that table trailing COL pointer 0x806af0, and slots 5 through 6 are slots 0 through 1 of the next real table 0x7eeb14. It therefore tests window alignment, not table membership. That is exactly why it must fail, and it does.

## 3. Q-B: RTTI chains (H2 confirmed, independently derived)

All four vt-4 dwords point into .rdata and resolve to complete MSVC x86 CompleteObjectLocator chains:

- 0x7eeb54: vt-4 0x7eeb50 = 0x806a88; COL sig 0, offset 0, ctorDisp 0, pTD 0x8303a8, pCHD 0x806a78; TD in .data, name .?AV?$DynamicVectorClass@VPoint2D@@@@; CHD sig 0, nbase 2, BCA 0x806a68, BCD[0].pTD == TD.
- 0x7eeb34: vt-4 0x7eeb30 = 0x806b58; pTD 0x830470 name .?AV?$DynamicVectorClass@PAVMSTextEntry@@@@; CHD 0x806b48, BCA 0x806b38, BCD[0].pTD == TD.
- 0x7eeb14: vt-4 0x7eeb10 = 0x806af0; pTD 0x830408 name .?AV?$DynamicVectorClass@PAVMapSelection@@@@; CHD 0x806ae0, BCA 0x806ad0, BCD[0].pTD == TD.
- 0x7eea54: vt-4 0x7eea50 = 0x806990; pTD 0x830298 name .?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@; CHD 0x806980, BCA 0x806970, BCD[0].pTD == TD.

Fake control: vt-4 0x7eeafc holds 0x5d14a0 in .text; the bytes at 0x5d14a0 are 53558b6c240c5685ed578bf1..., first dword 0x6c8b5553, so the COL signature is not zero and there is no resolvable TD or CHD. Not a valid COL, as claimed.

Decisive supplementary finding: in the enumerated family, 0x5d14a0 is slot2 of the real table at 0x7eeaf4. The fake vt-4 therefore points at a function body, which is the strongest available static statement that it is not a COL. No runtime object identity is claimed or used.

Note on the COL layout: in this build pTD is at COL offset 12 and pCHD at offset 16; the CHD sits at COL minus 0x10 for all four. The pCHD field is by construction equal to the CHD it points at, so card B equals-TRUE check for that identity is tautological; it was not used as independent support here.

## 4. Card versus lead cross-check (34 of 34 PASS, no mismatch on key numbers)

Checked present and agreeing in card A, card B and the lead recompute: PE sha, corpus sha, corpus lines, all four slot0 values, all four COL addresses, all four TypeDescriptor names, fake vt-4 0x5d14a0, six-of-seven fake .text slots, 28-of-28 distinctness, positive control 0x5c5990, lead raw bytes 90595c00. All three sources agree with each other and with this audit own derivation.

One label difference, reported and not fatal: the lead SECTIONS line uses the token raw_end for virtual-address-plus-rawsize (for example .data raw_end=0x87e000), whereas cards A and B report file offsets (card A .data raw_end=0x47e000, card B raw_ptr=0x412000). Both are arithmetically correct; only the label differs. It does not touch any Q-A or Q-B number.

One interpretive caveat, reported and not fatal: card A treats zero overlap among the audited slots as the H1 falsifier. Within the four audited targets overlap is indeed zero, but across the 23-table enumerated family there are 17 shared slot values, 8 of which touch an audited target (for example 0x5d07f0 in both 0x7eeb54 and 0x7eeb74). The H2 conclusion is still correct, but the sound discriminator is per-table slot0 distinctness plus the COL frontal marker, not global slot disjointness. The card conclusion is not refuted; its stated reasoning is scope-limited.

## 5. Controls (11 of 11 PASS, none failed)

- Positive 0x7ee350 slot0 raw 90595c00 = 0x5c5990: PASS.
- Negative fake 0x7eeb00 vt-4 = 0x5d14a0 in .text and not a valid COL: PASS.
- Fake has 6 of 7 .text slots in positions 0 through 6: PASS.
- All four real tables have seven .text slots: PASS.
- Slot0 all distinct, 4 of 4: PASS.
- All 28 audited slots distinct: PASS.
- Four tables pairwise distinct, all six pairs: PASS.
- All four real RTTI chains structurally valid: PASS.
- Slot direct-caller map empty for all 28 targets (0 E8, 0 E9 over 1392706 corpus lines): PASS.
- PE sha256: PASS. Corpus sha256: PASS. Corpus line count: PASS.

No CONTROLS_FAILED emitted.

## Scope

Q-A and Q-B are answered for the four given vptr values and the given fake control. The audit additionally established that the family extends beyond them and that a longer family does not alter either verdict. No claim is made about which C++ objects instantiate these tables at runtime; that is a dynamic question and out of scope here.
