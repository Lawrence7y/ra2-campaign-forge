# R301 Card A Summary — INoticeSink / INoticeSource shared slot0

Role: exec, family=hy4, model=work/cn:hy4flash-free. Turns used: 6 (recon, symbols/PE, class/VA/TSV probe, definitive result.txt, call-edge scan, verification). All evidence in `_r301/cardA/result.txt` (LF only, zero CR, zero backticks, final sha256 verified).

## Verdict: H1

H1 = the two vtables genuinely share slot0 `0x004C9150`, and the same single inherited interface implementation is reused by two distinct RTTI class identities. All static evidence supports this: identical one-element vfunc arrays `["004C9150"]`, distinct type descriptors (`00816B50` vs `008177E8`), distinct COLs (`007FAFC0` vs `007FB160`), distinct vtable VAs (`007E1FBC` vs `007E1FB4`), and slot0 bytes `50914c00` at both addresses. No dynamic/runtime dispatch claim is made.

## Hashes and row count (Section 1)

| Artifact | SHA-256 | Match |
|---|---|---|
| `ra2bench/gamemd.exe` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | PASS |
| `out/reverse/symbols.json` | `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688` | PASS |
| `_r281_lead/insn.tsv` | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` | PASS |

TSV decoded rows: 1,392,706 (expected 1,392,706, PASS).

## PE and VA dumps (Section 2)

Image base `0x00400000`; 5 sections; `.text` RVA `0x1000`/raw `0x1000`, `.rdata` RVA `0x3E1000`/raw `0x3E1000`. Bounded seeks only; no whole-text detail disassembly.

| VA | Section | File offset | 16 bytes |
|---|---|---|---|
| `0x007E1FB4` | `.rdata` | `0x3E1FB4` | `50914c00c0af7f0050914c0000000000` |
| `0x007E1FBC` | `.rdata` | `0x3E1FBC` | `50914c000000000000004e40399d52a2` |
| `0x004C9150` | `.text` | `0x0C9150` | `33c0c390909090909090909090909090` |

vtable-4 dwords resolve to COL pointers:
- `0x007E1FB0` -> `0x007FB160` -> `INoticeSource`.
- `0x007E1FB8` -> `0x007FAFC0` -> `INoticeSink`.

## Class records (Section 3)

| Field | INoticeSink | INoticeSource |
|---|---|---|
| name | INoticeSink | INoticeSource |
| kind | V | V |
| type_descriptor_va | `00816B50` | `008177E8` |
| col_va | `007FAFC0` | `007FB160` |
| vtable_va | `007E1FBC` | `007E1FB4` |
| vfunc_count | 1 | 1 |
| bases | `[INoticeSink]` | `[INoticeSource]` |
| vfuncs | `["004C9150"]` | `["004C9150"]` |

Checks: vfunc arrays exactly equal (PASS); type descriptors unequal (PASS); COLs unequal (PASS); vtable VAs unequal (PASS).

## TSV single-pass evidence (Section 4)

- Rows with address `0x4C9150`: 1 (line 284867, `4c9150` `33c0` `xor` `eax, eax`).
- Operand-token mentions of `0x4C9150`: 0.
- Direct E8/E9 edges into `0x4C9150`: 0. Scan of all 68,245 `E8` and 3,293 `E9` call/jmp rows found none; decoder self-test at line 1 (`40100a`, `e8f1600000` -> `0x407100`) PASS, so the absence is real, not a decoder bug.
- Immediate stores of `0x7E1FBC`: 5 (lines 24331 @`410174`, 24355 @`4101c2`, 626049 @`5be9bd`, 1009651 @`6cfe3c`, 1043672 @`6e8008`).
- Immediate stores of `0x7E1FB4`: 3 (lines 24332 @`41017b`, 24356 @`4101c9`, 1043673 @`6e800f`).
- Positive controls: the store sites at `410174`/`41017b`, `4101c2`/`4101c9`, `6e8008`/`6e800f` are genuine RTTI vptr initialization pairs writing both vtables. PASS.
- Negative controls: fake targets `0x4C9151`, `0x7E1FB5`, `0x7E1FBD` each 0 hits (operand or decoded destination). PASS.

## Ret-bounded body (Section 5)

At `0x4C9150`: 2 instructions, 3 bytes, full bytes `33c0c3` (`xor eax, eax` ; `ret`), followed by `0x90` padding (from the PE dump). Static facts only.

## Plus-one negative control (Section 6)

Card item 6 asks to check that `0x7E1FB0` and `0x7E1FB8` are "not COL-like pointers" — but by MSVC RTTI ABI the dword at vtable-4 IS the COL pointer. The PE bytes are `60b17f00` (`0x007FB160`, resolves to `INoticeSource`) and `c0af7f00` (`0x007FAFC0`, resolves to `INoticeSink`). They are exactly COL pointers, consistent with Section 2. This literal assertion is reported FAIL/contradictory in result.txt; the underlying data is self-consistent and supports H1.

## Control summary

| Control | Result |
|---|---|
| Hash assertions (3 artifacts) | PASS |
| TSV row count | PASS |
| vfunc arrays exactly equal | PASS |
| Distinct RTTI identities (TD/COL/vtable) | PASS |
| Positive store sites for both vtables | PASS |
| Decoder self-test (`e8` rel32) | PASS |
| Fake-target negative controls (3) | PASS |
| Plus-one "not COL-like" literal | FAIL (ABI contradiction; see above) |
| result.txt LF-only, 0 CR, 0 backticks, final sha256 verified | PASS (`50ec278b07e7dcd6fb2445956e4a15697be879045de04c4c833089adb198fb4a`) |

No `gamemd.exe` was launched; no whole-text detail disassembly was performed; only the two deliverable files were written under `_r301/cardA/`.
