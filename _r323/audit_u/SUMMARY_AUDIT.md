R323U AUDIT SUMMARY

Verdicts
A: H3 because no decoded direct E8 call targets 0x665fe8 or 0x66607d; ret boundaries in 0x640000..0x680000 were bounded.
B: H1 because ESI is not reassigned in either interval and both stores use opcode c7 plus modrm 86 with only disp32 differing; imm32 is equal.

Exact counts
TSV rows: 1392706
All decoded direct E8 calls: 68245
Direct E8 calls to 0x665fe8: 0
Direct E8 calls to 0x66607d: 0
Direct E8 calls to 0x477be0: 88
Rets in 0x640000..0x680000: 1337
Strict body calls to 0x477be0: 53
Strict body writes to 0x6cc: 1
Strict body writes to 0x734: 1
ESI writes in 0x665fe8..0x665ff9: 0
ESI writes in 0x66607d..0x66608e: 0
Ret rows in 0x665fe8..0x665ff9: 0
Ret rows in 0x66607d..0x66608e: 0

Hashes
insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
symbols.json: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

Controls
Positive: hash match=True; row count=True; required exact rows=True; PE 0x665ff9 anchor match=True; PE 0x66608e anchor match=True; ret boundaries=True.
Negative: fake 0x665fe9 absent=True; fake 0x66607e absent=True; no callers=True; no interval rets=True; no interval ESI writes=True.

Turn accounting
Requested 80 turns; actual Bash invocations 8; framework turn count not exposed.

Method: one streaming TSV pass, bounded PE reads, bounded symbols hash, no process launch, no whole-text detail disassembly.
