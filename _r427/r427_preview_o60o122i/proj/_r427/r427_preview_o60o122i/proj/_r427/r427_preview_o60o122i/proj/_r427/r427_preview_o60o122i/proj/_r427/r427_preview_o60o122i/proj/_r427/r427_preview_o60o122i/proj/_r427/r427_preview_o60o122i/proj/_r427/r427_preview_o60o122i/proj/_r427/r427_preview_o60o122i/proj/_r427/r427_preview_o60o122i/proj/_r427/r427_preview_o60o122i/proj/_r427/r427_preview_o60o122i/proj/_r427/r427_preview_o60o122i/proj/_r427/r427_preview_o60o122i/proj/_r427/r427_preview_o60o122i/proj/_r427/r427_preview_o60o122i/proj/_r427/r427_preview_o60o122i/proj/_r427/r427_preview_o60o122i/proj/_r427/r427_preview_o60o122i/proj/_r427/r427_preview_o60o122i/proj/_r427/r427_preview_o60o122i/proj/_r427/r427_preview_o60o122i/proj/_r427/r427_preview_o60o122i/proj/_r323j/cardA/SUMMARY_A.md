# R323J CARD A verdict

Task: r323j_a / R323J CARD A (exact vfunc entry installations and dispatch provenance).
Mode: static only. No gamemd.exe launch. Single TSV stream plus PE section walk.

Corpus hashes: TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; SYM 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
Hash assertion: PASS. Controls: 4/5 PASS. NEG_B caveat: 0x5c13cb is a real decoded branch target (jne at 0x5c138a), so the card fake-address assumption fails for that one address; see result.txt.

Exact MapSeedClass vtable 0x7ed8e4 with vfuncs 0x5ac270, 0x597a30, 0x597760, 0x597d50, 0x597d60, 0x597f80, 0x597fa0, 0x597fc0, 0x597fe0.
Exact MultiplayerBattleTeam vtable 0x7ee258 with vfuncs 0x5c10d0, 0x5c1090, 0x5c10b0.
The four anchors 0x597a2b, 0x597755, 0x597d5a, 0x5c13ca are NEARBY_ONLY ret instructions and are never labeled vfuncs.

Decoded exact operand hits: 3. Raw LE32 exact hits: 3. Exact E8/E9 transfers to exact vfunc entries: 0.
Verdict: H1. Exact decoded references or exact transfers name installation sites; see result.txt for every hit address and bytes.
Raw LE32 hits, if any, are reported separately and are never treated as decoded references.

Outputs: _r323j/cardA/result.txt, _r323j/cardA/SUMMARY_A.md, /home/t628/projects/ra2-campaign-forge/_r323j/cardA/evidence.py.
Report CR count: 0. Report backtick count: 0.
