# R295 round18 evidence: all-slot dispatch chains and C16 floor re-pin simulation

## Questions and discriminators

Q-A: among the 121 distinct slot-value pointers of the 23 strict COL vtables, does a same-function three-instruction stack-slot provenance chain exist (table-base immediate store to a stack slot, load of that slot into the call base register, register-indirect call at the matching slot offset)? Q-B: is a deliberate re-pin of C16 floors to measured current body bytes sufficient to make check_disc.py exit 0 without touching FREEZE_SHA256 or GATE_VER?

## Inputs

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines
- lead/next_re_20261117_r14/check_disc.py sha256 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153, GATE_VER R166, FREEZE_SHA256 unchanged
- No gamemd.exe launch, no whole-text detail disassembly, no invariant or gate edits, no orphan processes.

## Card A result (corrected)

Free exec #1485 hy4flash-free delivered card A with CHAIN_VERDICT=H1 and one reported chain at 0x5d001c using store 0x5cf987, load 0x5d0012, table 0x7eeb14, slot 2. The DeepSeek audit #1487 found the chain is a false positive: 0x5cf987 writes [ebp] where ebp is established as mov ebp,ecx at 0x5cf8e6 and add ebp,0x54 at 0x5cf93e, i.e. a this-object member field not a stack slot. No mov ebp,esp or lea ebp,[esp..] exists in the window.

Lead rule-D recompute confirmed the audit from raw corpus: among 80 immediate table-base stores the base histogram is esi 70, edi 5, ecx 2, ebp 2, ebx 1, esp 0. Both ebp stores (0x5cf987, 0x76c3c1) have zero frame-pointer establishments in their ret/int3-bounded windows. Therefore zero qualified stack-slot base stores and zero fully qualified chains. Corrected verdict: CHAIN_VERDICT=H2. The audit also found a window-start regression: the card opened the window at 0x5cf8d5, inside the ret 4 instruction at 0x5cf8d4.

## Card B result

Free exec #1486 hy4flash-free delivered card B. Baseline gate exit 1 with exactly two FAIL groups: C16 hollow sections 348 (13706 bytes vs floor 13708) and 350 (12664 vs 12676), and C16b 48 unpinned sections 416..463 above the limit of 2. Simulated re-pin sets 348/350 to measured sizes and pins all 48 new sections at measured sizes; new normalized floor-table sha256 is 855db998d42e03ac8bf2ffab3ee289c4856b0f7b9da394289cce911fe93e8754. Simulated gate exit 0, zero FAIL, exactly two NOTE lines changed (both C16-owned), FREEZE_SHA256 and GATE_VER byte-identical. Positive control restoring floor 348 to 13708 makes the gate exit 1 with the C16 hollowed FAIL; negative control re-running the original gate reproduces both baseline FAILs. Real files unchanged before and after.

DeepSeek audit #1487 confirmed all B mechanical claims, including 48/48 measured sizes and the new floor-table sha. It noted a substantive caveat: the shrinkages came from deletion of literal newline escapes, and two edits changed byte-level claims (0x81c320 string lost its trailing newline escape in section 348 and the Main_Game string in section 350). Re-pinning fixes the gate mechanically but freezes those edited claims; that is a lead adjudication item, not an arithmetic error. Audit prose also said three FAIL groups where the gate reports two.

## Lead rule-D recompute

_r295/round18/lead/lead_recompute.py independently rebuilt the 23-table predicate, 161 slot addresses, 121 distinct slot values, empty address/value intersection, 80 table-base stores and 18893 register-indirect calls from raw inputs. Initial lead implementation had four errors (call-regex operand spacing, unreachable call loop after a continue, floor override scope, and chain ownership semantics); all were corrected before the 24/24 PASS run. Its broader bisect-only window model found 17 candidate chains including 0x5d001c. After the audit, lead separately verified that neither ebp-based store has a frame establishment, so the corrected strict stack-slot verdict is H2 with zero chains. Fake table 0x7eeb00 produces zero tables and zero chains; positive control 0x5cbd8d c70638e97e00 is recovered as a table-base store.

## Boundaries

Card A H2 is limited to the exact stack-frame-provenance predicate. Runtime-computed pointers and cross-function dataflow are not excluded. Card B establishes that a re-pin would make the gate green in simulation only; no live gate or four-piece file was modified this round. No FACT_INDEX changes. All numbers were measured before being written.
