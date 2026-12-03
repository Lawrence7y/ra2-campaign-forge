# R296-B Callers — SUMMARY_B

## Question / verdict

Static direct callers of thunk 0x7c8e17, and whether they supply the same callback value as the two named setters.

**CALLER_SET_VERDICT: EXTRA_CALLERS** (H1 confirmed). The thunk is a heavily reused allocator entry point: 2832 decoded direct E8/E9 calls target 0x7c8e17, not just the two setter functions. Of these, 2829 are outside the three setter call sites. Callback sources are highly heterogeneous: 171 distinct immediate values, 6 distinct global-memory sources, plus caller-argument and this-derived register sources. The two setters do not share a single fixed callback: setter base 0x5d8590 passes a capacity-scaled value derived from its incoming argument at [esp+0xc], setter derived 0x5d8730 likewise derives its value from its incoming argument at [esp+0xc]; their alternate paths pass an immediate-derived size (`shl eax, 2`). Across all callers there is no single fixed callback value. No runtime identity or success is claimed.

## Method

One self-contained script (`evidence.py`) streams all 1,392,706 TSV rows once, decodes every E8/E9 signed displacement, collects exact hits on 0x7c8e17 and the fake target 0x7c8e18, prints the 12 preceding instructions with raw bytes for every caller, classifies each callback source, verifies cited bytes through pefile VA-to-file mapping, then writes `result.txt` (51,256 lines). No gamemd.exe launch, no whole-.text detail disassembly, no background processes, no gates/invariants touched.

## Caller enumeration

- DECODED_HIT_COUNT = **2832** (E8 or E9 with computed target exactly 0x7c8e17).
- All 2832 are E8 calls; zero E9 tail-jumps. First 30 caller addresses: 0x4011d5, 0x4012c5, 0x401341, 0x4017e4, 0x4019ed, 0x402050, 0x402af7, 0x402cf3, 0x4063fa, 0x406c93, 0x406cb7, 0x4074e0, 0x4078a1, 0x407bb3, 0x407bf5, 0x408467, 0x408495, 0x4087f7, 0x408b7b, 0x408b9c, 0x408d8a, 0x408db3, 0x40a269, 0x40b1a7, 0x40b766, 0x40b8a2, 0x40b9c6, 0x40bb02, 0x40bd35, 0x40bf16. The complete list with raw bytes and per-caller windows is in `result.txt` (STEP 1 and STEP 3).
- Raw bytes of representative calls: 0x4011d5 `e83d7c3c00`, 0x4012c5 `e84d7b3c00`, 0x401341 `e8d17a3c00`, 0x5d8704 `e80e071f00`, 0x5d8752 `e8c0061f00`, 0x5d85b6 `e85c081f00`. All 2832 call byte strings are printed in result.txt STEP 1.

## Setter call sites (three, in two setter functions)

- Setter base entry 0x5d8590 (call site 0x5d85b6, bytes `e85c081f00`): callback source reported by the local classifier as `register-eax-untracked` because `lea` is not followed; source insn 0x5d85ae, `8d04ad00000000 lea eax, [ebp*4]` where ebp = [esp+0xc] (caller argument). Semantically this is caller-argument-derived, not a fixed callback.
- Setter derived entry 0x5d8730 (call site 0x5d8752, bytes `e8c0061f00`): callback source reported as `register-eax-untracked`; source insn 0x5d874a, `8d04ad00000000 lea eax, [ebp*4]` where ebp = [esp+0xc]. Both setters' primary call sites therefore derive their size argument from their incoming capacity argument, not a fixed callback value.
- Setter base alternate path 0x5d86cb (call site 0x5d8704, bytes `e80e071f00`): source `immediate` via `c1e002 shl eax, 2` at 0x5d8700.

## Callback source classification (all 2832 callers)

- immediate: 1957
- register-eax-untracked: 443
- register-ecx-untracked: 110
- register-edx-untracked: 98
- register-from-caller-argument: 61
- register-from-this: 43
- register-edi-untracked: 35
- source-not-in-window: 32
- register-esi-untracked: 27
- register-ebx-untracked: 9
- global-memory-load: 9
- register-ebp-untracked: 8

Distinct sources: **171 distinct immediates**, **6 distinct global-memory sources**, plus caller-argument and this-derived sources. Examples of immediate values: 0x124, 0xe8, 0x1c0, 0x60, 0x1e8, 0x148, 0x28, 0x816280, 0xf8, 0x24, 0x6c, 0x20, 0xa4, 0x3c, 0xe0. The complete per-caller classification with exact source instruction and bytes is in `result.txt` STEP 3/4.

Distinct global sources with exact raw context:
- `mov eax, dword ptr [0xabc554]` at caller 0x54523e
- `mov eax, dword ptr [0xaa1068]` at caller 0x545430
- `mov edx, dword ptr [0xabed14]` at caller 0x58dfca
- `mov eax, dword ptr [0xabed14]` at caller 0x58f109
- `mov ecx, dword ptr [0xb1d2a0]` at caller 0x74c4c7
- `mov eax, dword ptr [0xb1d2f0]` at callers 0x74c57e, 0x74c591, 0x74c883, 0x74c896

## Symbol lookups

Immediate callback candidates that are exact function entries in the TSV: **0** (list empty). All 137 distinct source strings checked were `function_entry_in_TSV=False`, so `symbols.json` yielded no named function for any immediate callback candidate. No runtime identity or success claimed.

## Controls

- Positive control: setter 0x5d8730 is a function entry (card G1); its E8 call site is 0x5d8752. Decoded caller at 0x5d8752 found = True. Raw bytes at 0x5d8752 = `e8c0061f00` from both PE mapping and TSV; displacement 0x1fc6 yields target 0x7c8e17. Positive control PASSED.
- Negative control: fake target 0x7c8e18 produced 0 decoded direct calls and 0 raw-pattern matches. PASSED.
- Raw byte-pattern count (informational, non-authoritative): 2832, equal to the decoded count. `RAW_PATTERN_MATCHES_DECODED=True`.

## Byte selfcheck

`SELFCHECK cited_count=36236 mismatch_count=0`. Every cited instruction address (12 preceding instructions plus each call) across all 2832 callers was re-read from the PE through pefile section mapping and compared against the TSV bytes; zero mismatches.

## Hashes

- Binary `ra2bench/gamemd.exe` sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- TSV `_r281_lead/insn.tsv` sha256: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- Script `_r296/cardB_callers/evidence.py` sha256: `5725cd57fe998b5945e6d75b76554c4a1ad385ce9ef66604ff6dd59050fdf11e`
- Result `_r296/cardB_callers/result.txt` sha256: `a345429b6b16758d826fb27edadb7ba1af12386f2711b8e10517059f5e42381e`

## Limitations

Callback classification is static and local: registers defined outside the 12-instruction window are reported as untracked rather than guessed. Immediate values are element counts or size computations, not proven callback function addresses. No claim of runtime callback identity or allocator success is made. All 2832 call sites and their 12-instruction windows are printed verbatim in `result.txt`.
