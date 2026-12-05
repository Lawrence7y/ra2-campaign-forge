# R332 Lead Static Evidence Summary
requested_turns: 80 cards R332-A, R332-B and R332-AUD
actual_harness_turns: not applicable, main session executed after subagent budget reached zero
OVERTIME: none
Deliverables: _r332/result.txt contains corpus/PE hashes, strict bodies, direct call census, PE anchors and verdicts for Q1 and Q2.
Q1 verdict H2: strict caller body 0x7cd80f..0x7cd90b, 81 decoded rows, has zero field-0x50 accesses, zero vptr immediate stores and zero direct calls into the known owner set; call 0x7cd87a to 0x7d1386 has only a prior push 0x1c as visible stack argument and no field-0x50 base setup.
Q2 verdict H2: strict bodies 0x7d0f45..0x7d107c and 0x7d3374..0x7d33fc contain the callback calls at 0x7d1063 and 0x7d33df, but neither directly calls 0x7c9442 or 0x7c946e; argument setup is stack and local arithmetic with globals 0x87c584, 0xb78b9c and 0xb782c4, distinct from the 0x7c9442 body.
No gamemd launch, no whole text detail disassembly, no dynamic inference.
