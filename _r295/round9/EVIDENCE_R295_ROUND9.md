# R295 round9 evidence: vt-write object family and consumer-map method check

## Questions and discriminating observations

Q-A (card A): the 10 callers of 0x528c00 whose enclosing functions write the vtable values 0x7eeb54, 0x7eeb34, 0x7eeb14 or 0x7eea54 -- same object family as the 0x5c1470 initializer (H1) or a distinct second family (H2)? Discriminator: complete 67-caller list mapped to enclosing functions, all four vt-write sites with destination operand, and comparison against the 0x5c1470 / 0x5d5b60 / 0x5c5a30 path.

Q-B (card B): is the 0x5d76a9 arg1 provenance unique, and can the arg3/arg2/arg1 consumer map be reproduced by push-count alone? Discriminator: per-caller last write to the pushed esi register and a forward push-count scan of 0x528c00.

## Lead recompute

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines; direct E8 callers of 0x528c00 = 67; both anchors 0x5d76a9 and 0x4f1fe1 present.
- Four vt writes byte-exact: 0x5cf94e c70754eb7e00 mov [edi],0x7eeb54; 0x5cf967 c70634eb7e00 mov [esi],0x7eeb34; 0x5cf987 c7450014eb7e00 mov [ebp],0x7eeb14; 0x5cee2f c7464454ea7e00 mov [esi+0x44],0x7eea54. Fake vt 0x7eeb00 has zero operand hits (negative control PASS).
- 10 enclosing functions contain the four vt values: nine callers share enclosing function 0x5cf8e0 (0x5cf94e/0x5cf967/0x5cf987) and one caller 0x76c3c1 sits in function 0x76c393 (0x76c3c1 writes 0x7eea54 to [ebp]). None of 0x5c1470, 0x5d5b60, 0x5c5a30 writes any of the four vt values. Card A H2 confirmed: the vt-writing path is a distinct family from the 0x5c1470 initializer. Audit P5 adds a supporting observation: sibling constructor 0x5cedd0 writes 0x7eea94/0x7eea74/0x7eea54, placing 0x7eea54 in a 0x7eeaxx chain separate from the four 0x7eebxx values; this is reported as audit evidence, not promoted to FACT_INDEX.
- Last esi writes in the 40-instruction backward window: 0x5d7655 bytes 8b74246c mov esi,[esp+0x6c] for the 0x5d76a9 caller; 0x4f1fcf bytes 8b742424 mov esi,[esp+0x24] for the 0x4f1fe1 caller. Both are memory-displacement class but distinct operands, so the card B H2 group-level condition is not met; the operands themselves are distinct.
- 0x528c00 has exactly three calls to 0x7b5440: 0x528c13 e828c82800, 0x528c23 e818c82800, 0x528c35 e806c82800. Last ret is c21000 at 0x528dbd. Push-count alone sees four prologue pushes (ebx/ebp/esi/edi) and misses the `sub esp,0x418` and the `push edi` at 0x528c12; its map 0x528c13:arg2 0x528c23:arg2 0x528c35:arg3 is wrong. ESP-increment frame simulation gives 0x528c13:arg3 0x528c23:arg2 0x528c35:arg1, matching round8 and the audit. Push-count is structurally unreliable when the frame contains sub esp,N or intervening pushes.
- Card B negative control premise was wrong: 0x526d90 DOES call 0x7b5440 at 0x526da0 (e89be62800). Card B correctly printed CONTROLS_FAILED and withheld H1/H2; no verdict is issued for Q-B this round. The already established H2 second-caller fact from round8 (0x5d76a9 vs 0x4f1fe1 distinct esi sources) is reaffirmed by distinct operands, but the group-level claim is not advanced.

## Subagent deliverables and audit

- Free exec #1448 (hy4flash-free), 16 turns, 194 s, no OVERTIME: _r295/round9/a/evidence_a.py, result_a.txt, SUMMARY_A.md. Delivered FAMILY_VERDICT=H2, 67 callers, 10 vt-writing callers, two enclosing functions 0x5cf8e0/0x76c393, three controls PASS.
- Free exec #1449 (hy4flash-free), 18 turns, 149 s, no OVERTIME: _r295/round9/b/evidence_b.py, result_b.txt, SUMMARY_B.md. Delivered CONTROLS_FAILED / ARG1_VERDICT=INDETERMINATE with correct negative-control finding on 0x526da0 and an incorrect push-count consumer map.
- DeepSeek audit #1450, 25 turns, 460 s, no OVERTIME: _r295/round9/audit/audit.py, audit.txt (192 lines, CR=0), AUDIT.md. AUDIT_VERDICT=PARTIAL: P1-P6 PASS, P7-P8 FAIL. P5 confirms card A H2; P7 refutes card B push-count map and confirms the round8/audit ESP map.
- Rule D lead rerun of audit.py is byte-identical: sha256 cd07823574d984d8e20b87345989fe9a4ed14bffc50b0df0d9498df8705ca8e8. Lead independent recompute _r295/round9/lead/lead_recompute.py: 17 PASS / 3 FAIL on the ESI sub-checks; the FAILs were caused by a lead-script field error (mnemonic vs operand), not by the evidence. Corrected-field recompute: 3 PASS / 0 FAIL, 0x5d7655 [esp+0x6c] vs 0x4f1fcf [esp+0x24]. All other 17 checks in lead_recompute.py PASS.

## Verdict

Q-A resolved: the four vt-write values belong to a family distinct from the 0x5c1470 initializer (H2), byte- and function-boundary-evidenced. Q-B unresolved under its own control gate: push-count cannot reproduce the consumer map; ESP-increment simulation remains the correct method, and the 0x526d90 negative-control premise is retired as false. No runtime object identity, no concrete C++ class name, no FACT_INDEX promotion. Gate check_disc and FACT_INDEX untouched. No gamemd.exe launch, no full-text detail disassembly, no OOM, no orphan processes.

DONE
