# R317 Card C2: Static installer of thunk 0x7d06e8

Task ID: R317C2
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: Is the callback thunk 0x7d06e8 fed by a statically identifiable installer, or is its pointer supplied only through a runtime argument? Discriminating observation: exact operand-token xrefs to setter 0x7d06be or slot 0xb782c8 across .text, plus a call or lea that materializes either address into a register immediately before a call to the setter, versus zero such rows.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe (x86 PE).

Use capstone disasm_lite for any scan wider than 64KB. Never call md.disasm() on the whole .text with detail=True. Open detail only for a handful of hit addresses. All scripts go in /home/t628/projects/ra2-campaign-forge/_r317/cardC2/ and must carry both positive and negative self-controls. All numbers must be measured, never estimated.

Deliverables in _r317/cardC2/: evidence.py, evidence.json, AUDIT.md. One command from evidence.py must output every anchor, count, hash, token row, call edge and control result.

Specifically determine and report:
- exact operand-token census across .text for 0x7d06be, 0xb782c8, 0xb782c4 and 0x7d06e8, with fake-token negatives 0x7d06bf, 0xb782c9, 0x7d06e9;
- for each token row, the immediate preceding and following three instructions with exact bytes, classifying call versus lea versus pure data reference;
- the full 0x7d06be setter body and the 0x7d06e8 thunk body with exact bytes;
- all call xrefs to 0x7d06e8 and to 0x7d06be, with addresses and byte sequences;
- whether any register is loaded with 0x7d06e8 or its address before a call to 0x7d06be, and whether any indirect call uses the 0xb782c8 slot as its target;
- whether the setter argument comes from a code immediate, a memory operand or a caller-provided register;
- positive controls: the known sole write a3c882b700 at 0x7d06d2 and the three known thunk calls; negative controls: fake tokens and a deliberately wrong address.

Report the exact evidence.py invocation and complete output. No backticks in card or report.
