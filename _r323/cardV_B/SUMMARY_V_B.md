R323V Card B static report

Verdict: H2

Scope: strict parent ret body 0x665647..0x667a26 in _r281_lead/insn.tsv. Static decoding only; no runtime execution-order claim, no object identity beyond the symbols mapping, no dynamic inference.

Why H2: the 55 decoded 0x7e4dd8 stores are reproducible in one bounded streaming pass, and the two constructor-to-slot adjacencies are clean, but the displacement set is not small and the two target displacements are not repeated. H1 requires at most 8 distinct displacement values and each of 0x6cc and 0x734 recurring at least twice. Observed: 55 distinct displacement values; 0x6cc and 0x734 each occur exactly once. H3 is excluded because all 55 writes decode as C7 immediate stores and the corpus hashes and exact control rows match.

Exact counts
- TSV physical lines: 1392706
- Body rows: 1628
- Ret rows inside body: 2 (0x665647 c20400 ret 4; 0x667a26 c3 ret)
- Decoded 0x7e4dd8 stores: 55 (all dword ptr, all opcode C7 /0)
- C7 forms: 54 mod=10 disp32 + 1 mod=01 disp8 (0x666388: c74500d84d7e00, dword ptr [ebp], 0x7e4dd8, effective disp 0x0)
- Direct E8 calls to 0x477be0 in body: 53
- Distinct displacement values overall: 55
- Distinct displacements by base: esi 54 stores / 54 distinct; ebp 1 store / 1 distinct
- 0x6cc occurrences: 1; 0x734 occurrences: 1
- Positions in address order: 0x6cc at position 11 (0x665ff9); 0x734 at position 12 (0x66608e); they are adjacent positions

Displacement multiset
- esi: 0x358, 0x374, 0x390, 0x3ac, 0x3c8, 0x3e4, 0x43c, 0x458, 0x474, 0x648, 0x6cc, 0x734, 0xc20, 0xc58, 0xc90, 0xcc8, 0xd80, 0xd9c, 0xdb8, 0xdd4, 0xe10, 0xe2c, 0xe4c, 0xe68, 0xe84, 0xea0, 0xec4, 0xee8, 0xf04, 0xf20, 0x1158, 0x1174, 0x1194, 0x11b0, 0x11cc, 0x11e8, 0x1204, 0x1220, 0x123c, 0x1258, 0x1274, 0x1290, 0x12ac, 0x12c8, 0x12e4, 0x1304, 0x1320, 0x133c, 0x1358, 0x1374, 0x1390, 0x13ac, 0x13c8, 0x13f0 (each count 1)
- ebp: 0x0 count 1

Address-ordered displacement sequence (compact)
0x358@esi,0x374@esi,0x390@esi,0x3ac@esi,0x3c8@esi,0x3e4@esi,0x43c@esi,0x458@esi,0x474@esi,0x648@esi,0x6cc@esi,0x734@esi,0x0@ebp,0xc20@esi,0xc58@esi,0xc90@esi,0xcc8@esi,0xd80@esi,0xd9c@esi,0xdb8@esi,0xdd4@esi,0xe10@esi,0xe2c@esi,0xe4c@esi,0xe68@esi,0xe84@esi,0xea0@esi,0xec4@esi,0xee8@esi,0xf04@esi,0xf20@esi,0x1158@esi,0x1174@esi,0x1194@esi,0x11b0@esi,0x11cc@esi,0x11e8@esi,0x1204@esi,0x1220@esi,0x123c@esi,0x1258@esi,0x1274@esi,0x1290@esi,0x12ac@esi,0x12c8@esi,0x12e4@esi,0x1304@esi,0x1320@esi,0x133c@esi,0x1358@esi,0x1374@esi,0x1390@esi,0x13ac@esi,0x13c8@esi,0x13f0@esi

Constructor-to-slot adjacency
- 0x665fe8 (e8f31be1ff, call 0x477be0): nearest following 0x7e4dd8 write is 0x665ff9 (esi+0x6cc). Intervening 0x477be0 calls: 0. Same-base writes between call and slot: 0. Call end to slot start: 12 bytes; call start to slot start: 17 bytes.
- 0x66607d (e85e1be1ff, call 0x477be0): nearest following 0x7e4dd8 write is 0x66608e (esi+0x734). Intervening 0x477be0 calls: 0. Same-base writes between call and slot: 0. Call end to slot start: 12 bytes; call start to slot start: 17 bytes.
- The two target writes are adjacent in the address-ordered sequence (positions 11 and 12), but they are unique displacements, not instances of a repeated small displacement set.

PE anchors
- image base 0x400000; .text RVA 0x1000 maps to file offset 0x1000
- 0x665ff9: RVA 0x265ff9, file offset 0x265ff9, bytes64 c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089ae0007000089ae0407000089ae08070000; decoded disp 0x6cc, immediate 0x7e4dd8; PE bytes match TSV row
- 0x66608e: RVA 0x26608e, file offset 0x26608e, bytes64 c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c7866407000000000840b80000f03f899e6807000089866c0700; decoded disp 0x734, immediate 0x7e4dd8; PE bytes match TSV row
- 0x666388: file offset 0x266388, bytes c74500d84d7e00, matches TSV row

Symbols mapping
- 0x7e4dd8 is vtable_va of ?$TypeList@H (kind V, col 007FCE30, type_descriptor 0081C080, 7 vfuncs)

Hashes
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

Controls
- Positive: body bounds exact at 0x665647 and 0x667a26; exact rows present at 0x665647, 0x665fe8, 0x665ff9, 0x66607d, 0x66608e, 0x667a26; 55 writes reproduced; target disp32 values decoded; PE anchors match TSV; both constructor/slot pairs have zero intervening calls and zero same-base writes.
- Negative: fake addresses 0x665fe9 and 0x66607e absent; all 55 decoded writes start with C7; no non-C7 decoded write; all files LF only with zero CR and zero backticks; no runtime execution-order or object-identity inference made.

H2 decision factors
- distinct<=8: no (55 distinct)
- targets recur>=2: no (each occurs once)
- adjacency clean: yes
- bounded scan reproducible: yes

Requested versus actual turn count: requested 80 turns; actual 18 turns including probes and final verification.
