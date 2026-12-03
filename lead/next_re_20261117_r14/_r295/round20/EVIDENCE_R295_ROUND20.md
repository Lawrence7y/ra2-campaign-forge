# R295 round20 static evidence: capacity helper thunk and fixed vptr override

Question. Does shared capacity helper 0x7c8e17 implement a vptr-independent protocol, and is the vptr at global 0xabfda0 chosen by a runtime branch?

Method. One self-contained script _r295/round20/lead/lead_recompute_v2.py reads the raw PE via pefile with image base 0x400000 and the 1392706-line TSV corpus _r281_lead/insn.tsv. It emits 17 checks with positive, negative and byte self-controls. Output: lead_stdout_v2.txt. No whole-text detail disassembly, no gamemd launch.

Key measurements:
- Binary sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- 0x7c8e17 is a six-instruction thunk: 6a01 / ff742408 / e820060000 / 59 / 59 / c3, tail-calling 0x7c9442 with a constant argument 1. It contains no object vptr read and no indirect call.
- Real allocator body 0x7c8e25..0x7c8eaf has two indirect calls through the caller-supplied callback at [ebp+0x18], addresses 0x7c8e62 and 0x7c8ea1, and zero reads of an object this+0 vptr. HELPER_VERDICT COMMON_PROTOCOL_CALLBACK_DEPENDENT: growth policy comes from the callback argument, not from the installed vtable.
- Setters 0x5d8730 and 0x5d8590 each directly call the thunk 0x7c8e17 at 0x5d8752 and 0x5d85b6.
- At 0x5d86d0, stores 0x5d86eb c70640ed7e00 writes 0x7eed40 into [esi], and 0x5d8713 c70620ed7e00 writes 0x7eed20 into [esi]; target esi, not an immediate global. Branches 0x5d86f1 je 0x5d8713 and 0x5d86f9 je 0x5d8700 exist; 0x5d86fe jmp 0x5d8713. Both paths converge at the derived store. VPTR_VERDICT FIXED_OVERRIDE_WITH_ZERO_CAPACITY_BRANCH at the static level.
- Vtable slot2 values are distinct: 0x7eed20 slot2 0x5d8730, 0x7eed40 slot2 0x5d8590.
- Controls: round19 bytes at 0x5cf987 and 0x76c3c1 re-verified, trailing LF bytes at 0x81c320 and 0x840bdc re-verified, fake VA 0xdeadbeef fails mapping.

Gate state: check_disc.py exit 1 with two FAIL groups C16 sections 348/350 and C16b 50 unpinned ids 416..465; C19/C20 green. Four-piece append only; no gate, FACT_INDEX or invariant body edit.

Subagents: free executor 1493 failed at 61 turns, 734 seconds, 12.23 minutes, with OVERTIME and error_max_turns, no artifacts. Free executor 1494 succeeded at 14 turns, 211 seconds, 3.52 minutes, no OVERTIME; verdict FIXED_OVERRIDE, 28 cited bytes with zero mismatches, and it correctly noted the card c705 global-store anchor was wrong because the measured stores are c706 into esi. DeepSeek audit 1495 succeeded at 17 turns, 223 seconds, 3.72 minutes, no OVERTIME; AUDIT_FINAL PARTIAL, confirming V1 V2 V3 V4 V6 V8 V9 V10 V11 and refuting V5 V7 V12, and independently finding the callback indirect calls at 0x7c8e62 and 0x7c8ea1. Reported subagent artifact paths were not persisted on disk, so no subagent claim was adopted without lead recompute. Lead recompute 17/17 PASS and rule-D audit recompute 13/13 PASS are the adopted results (_r295/round20/lead/audit_recompute.py).
