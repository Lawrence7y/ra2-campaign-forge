CARD R296-AUD · auditor · work/cn:deepseek-v4.1-flash · 50 turns

ROLE: read-only cross-family audit. Do not edit any file. One-shot: one command must emit every numbered verdict; lead will recompute all conclusions independently.

QUESTION. Audit two executor cards from R296 about the capacity thunk 0x7c8e17, the bridge 0x7c9442, the body 0x7c8e25 and the global direct caller set. Card A files _r296/cardA_callback/SUMMARY_A.md, result.txt, evidence.py. Card B files _r296/cardB_callers/SUMMARY_B.md, result.txt, evidence.py.

CLAIMS_TO_CHECK. A1: thunk 0x7c8e17 is 6 instructions and pushes constant 1 plus the caller dword before calling 0x7c9442. A2: the ret-bounded body of bridge 0x7c9442 calls only 0x7c946e and 0x7d06e8 and does not call 0x7c8e25. A3: body 0x7c8e25 has two indirect calls via [ebp+0x18]. A4: setters 0x5d8730 and 0x5d8590 feed the thunk with lea eax,[ebp*4] from their incoming [esp+0xc] argument. A5: because A2 holds, the setter dword never reaches 0x7c8e25 [ebp+0x18]; CALLBACK_VERDICT CALLER_DEPENDENT is supported at the static level. B1: there are exactly 2832 decoded E8/E9 direct calls targeting 0x7c8e17 in the corpus. B2: setter call sites are exactly three: 0x5d85b6, 0x5d8704, 0x5d8752. B3: 171 distinct immediate values and 6 distinct global-memory sources exist in the local callback classification. B4: no immediate callback candidate is a named function entry in symbols.json. Both cards report positive and negative controls passing and zero byte mismatches.

METHOD. Use read-only commands only: python3 with pefile/capstone, sha256sum, wc, grep. No gamemd.exe launch. No whole-text detail disassembly. Emit VERDICT lines V1..V16, each PASS or FAIL or UNDETERMINED with one-line evidence.

V1 binary sha256 equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
V2 TSV corpus sha256 equals 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
V3 raw bytes at 0x7c8e17 are 6a01 ff742408 e820060000 59 59 c3.
V4 the ret-bounded 0x7c9442 window contains no direct E8 or E9 to 0x7c8e25.
V5 body 0x7c8e25 has exactly two calls to dword ptr [ebp+0x18] before its first ret.
V6 setter 0x5d8730 has lea eax,[ebp*4] and push eax before E8 to 0x7c8e17 at 0x5d8752.
V7 setter 0x5d8590 has lea eax,[ebp*4] and push eax before E8 to 0x7c8e17 at 0x5d85b6.
V8 setter base has an additional E8 to 0x7c8e17 at 0x5d8704.
V9 decoded direct E8/E9 target count for 0x7c8e17 is exactly 2832 and fake target 0x7c8e18 has zero decoded calls.
V10 the three setter call sites are exactly 0x5d85b6, 0x5d8704 and 0x5d8752.
V11 callback immediate candidates have 171 distinct values under card B local classifier.
V12 global-memory callback sources have 6 distinct addresses under card B local classifier.
V13 no immediate callback candidate resolves to a named function in symbols.json classes or vfuncs.
V14 both cards explicitly printed a positive control, a negative control and a SELFCHECK zero-mismatch line.
V15 neither executor edited any invariant, gate file, FACT_INDEX or four-piece file; check_disc.py sha256 equals 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153 and R14_COMMON.md CR stays 1081.
V16 verdict strings in both summaries are supported by the recorded evidence and make no runtime identity claim.

OUTPUT. Write _r296/audit/AUDIT.md containing V1..V16, discrepancies, and a final AUDIT_FINAL line with CONFIRMED or PARTIAL or REFUTED. Your task should complete in one pass; do not spend turns probing individual claims one by one.
