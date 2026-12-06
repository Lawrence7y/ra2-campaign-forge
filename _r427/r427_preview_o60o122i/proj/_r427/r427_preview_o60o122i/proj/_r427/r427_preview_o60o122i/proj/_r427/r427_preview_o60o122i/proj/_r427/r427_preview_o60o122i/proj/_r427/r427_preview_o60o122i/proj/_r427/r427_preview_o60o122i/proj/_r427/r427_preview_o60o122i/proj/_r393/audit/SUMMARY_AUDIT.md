# S393 R393 Audit Summary

- Role: auditor (hy4, work/cn:hy4flash-free), static only; gamemd.exe NOT launched.
- Actual harness turn count at script run: 13.
- Binary sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, match=True).
- Method: one bounded Python pass, capstone disasm_lite over full .text in 64KB chunks (1150117 instructions, 38 target mentions), detail=True only on 160-byte windows and 32-byte hit windows.
- Recomputed: raw dword censuses 0xb78a80=38, 0xb78b80=21, 0xdeadbeef=0; 52 branch targets recomputed (43 rel32 = start+5+signed disp32, 9 rel8 = start+2+signed disp8), all matched.
- Card A main verdict: **CONFIRMED**; Card B main verdict: **CONFIRMED**.
- Control verdicts: control_sha256=CONFIRMED, control_imagebase=CONFIRMED, control_sections=CONFIRMED, control_byte_anchors=CONFIRMED, control_deadbeef=CONFIRMED, control_fabricated_symbol=CONFIRMED, control_rel32=CONFIRMED, control_no_runtime_facts=CONFIRMED, control_shifted_va_exception=CONFIRMED
- Findings: 10 (see result.json `findings`; F-IAT-B-0x7e11e8:important; F-IAT-B-0x7e11ec:important; F-IAT-B-0x7e11f4:important; F-IAT-B-0x7e1318:important; F-IAT-B-0x7e12c4:important; F-IAT-B-0x7e1200:important; F-IAT-B-0x7e11c0:important; F-IAT-B-0x7e1214:important; F-IAT-B-0x7e1278:important; F-IAT-B-0x7e127c:important).

All outputs written under `_r393/audit` only. No baselines, gates, FACT_INDEX, LEDGER, STATUS_BOARD or execution cards were modified.
