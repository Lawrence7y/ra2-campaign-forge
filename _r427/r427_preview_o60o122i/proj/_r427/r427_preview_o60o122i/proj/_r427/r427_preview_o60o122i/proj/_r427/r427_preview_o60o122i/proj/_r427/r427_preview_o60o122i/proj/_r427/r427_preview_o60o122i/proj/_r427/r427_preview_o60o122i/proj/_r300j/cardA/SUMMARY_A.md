# R300J Card A summary

Verdict: H2.

The four exact 0xb782c8 operands are at 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8. They do not share one ret-bounded body with the gate: they fall in 3 ret-separated segments, and only 0x7d06e8 lies in the gate strict body 0x7d06e8..0x7d06ff (previous ret 0x7d06e7, 11 rows, 24 summed bytes). The larger requested scan from 0x7d0690 through the first c3 ret after the gate at 0x7d06ff has 49 rows and 111 summed bytes.

Classification: 0x7d06ca reads 0xb782c8 into esi; 0x7d06d2 writes eax into dword ptr [0xb782c8] with bytes a3c882b700; 0x7d06e2 reads 0xb782c8 into eax; 0x7d06e8 reads 0xb782c8 into eax. Thus H2 is supported both by split bodies and by a direct write of the global. The gate strict body itself has zero 0xb782c8 writes, one indirect call at 0x7d06f5 with operand eax, whose most recent defining instruction inside the gate body is mov eax, dword ptr [0xb782c8] at 0x7d06e8. The gate body has zero indirect jmps. One distinct indirect call source is decoded; no runtime callee identity is asserted.

Direct E8 in-edges to 0x7d06e8: 3 at 0x7c9461,0x7d1063,0x7d33df. Direct E9 in-edges: 0. Fake target 0x7d06e9 has E8 in-edges 0 and E9 in-edges 0.
Whole-corpus exact operand census: 0xb782c8=4, fake 0xb782c9=0, fake 0xb782c7=0, positive 0xb782c4=3.

Inputs: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706, bad column rows 0. All three 64-byte PE windows match decoded TSV bytes at every covered address after VA to file-offset mapping.
Positive controls at 0x7d1059, 0x7c9430, 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8 are present. Negative controls for fake tokens, fake direct target, CR bytes and backticks are enforced in result.txt.
Turn count: requested 80; actual tool turns at artifact write 23.
No gamemd launch and no whole-text detail disassembly were used.
