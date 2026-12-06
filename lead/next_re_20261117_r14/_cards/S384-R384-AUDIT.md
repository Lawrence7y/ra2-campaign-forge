# S384 R384 AUDIT - cross-family recheck of two verdicts

You are a short read-only cross-family auditor on t628. Role: auditor. Turn limit: 65. Do not write any files. Use one bounded Python pass and answer with a concise verdict.

Task: independently recheck two executor claims from raw bytes of ra2bench/gamemd.exe using pefile and capstone. Do not trust the card JSON or lead recompute as evidence.

Claim A: 0x7ceaff is an API probe because it calls KERNEL32!GetModuleHandleA at IAT 0x7e1240 and KERNEL32!GetProcAddress at IAT 0x7e1250, pushing ASCII strings KERNEL32 and IsProcessorFeaturePresent; 0x7ceaaf is a size-argument call to 0x7cbf49 whose callee chain reaches FPU control-word instructions at 0x7cbf14; globals 0xb781a0 and 0x87c4d4 each have detail-verified .text read sites. Verify each of these four subclaims and list exact instruction addresses.

Claim B: among 71 direct E8 callers of 0x7cda56, 70 have no literal 0x87c2a8 or 0x87c368 in their 96-byte backward window; 19 of those 70 lack a direct E8 to 0x7cd9f5 in that window; the initializer 0x7cd9f5 uses per-index cmp/lea on 0x87c2a8 with a recursive call and no 48-slot bound constant. Verify the counts with your own raw E8 scan and detail decode.

Report: for each claim, PASS or FAIL with the specific number or instruction that decides it. Also state whether claim A's phrase FPU in 0x7ceaff is literally true or should be corrected to FPU in the wrapper chain. No hypotheses beyond the listed claims. No file writes.
