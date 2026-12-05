# R323 Audit - independent recomputation of key-owner and vptr-consumption claims

You are a HY4 Flash Free auditor on t628. Requested budget: 80 turns. Deliver once all checks are reproduced. Do not trust executor summaries. Start from the raw PE, decoded TSV, symbols.json and the two result files only.

Claim set to refute or confirm:
C1: raw-rel32 E8 in-edges to 0x7d4b92 come from 0x7d48bd and 0x7d4a7b, and to 0x7d5a2e from 0x7d5903; fake 0x7d4b93 and 0x7d5a2f have zero exact operands and zero edges.
C2: exact global operand-token counts are 0x87cb98=4, 0x87cb9c=4, 0x87cba0=2, 0x87cba4=3; fake neighbors 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba5 are zero.
C3: strict caller bodies start at 0x7d482c, 0x7d4975 and 0x7d58f0; their call sites are 0x7d48bd and 0x7d4a7b to 0x7d4b92 and 0x7d5903 to 0x7d5a2e. The 0x7d4975 body has no 0x87cba0 or 0x87cba4 token and no record-field [base+0] or [base+4] use.
C4: card A verdict H2 is justified: the three caller bodies do not share one owning table based on base and count globals, so offsets 0 and 4 cannot be named as two key fields across the caller family.
C5: 0x7ed94c has one operand token at 0x595cf4, while 0x7ed92c has four tokens; fake 0x7ed94d has zero tokens. The only direct E8 edge into 0x595ce0 is from 0x596274.
C6: the 0x595ce0 body contains 0x595d5f call dword ptr [eax+8] with eax from [esp+0x20], whose stored value is 0x7ed94c from 0x595cf4, and 0x595dc2 call dword ptr [edx+8] with edx from [esp+0x18], also 0x7ed94c from 0x595cf4. symbols.json maps vfunc slot +8 to 0x5aca60 for both 0x7ed94c and 0x7ed92c.
C7: three push 0x140 sites are 0x595d04, 0x595d78 and 0x595ddb; each is followed by a call to 0x7c8e17. The first returned pointer is passed to FindFirstFileA at 0x7e1208, and subsequent pointers are passed to FindNextFileA at 0x7e120c. Vector element stores are dword ptr [ecx+eax*4] and dword ptr [ecx+eax*4-4].
C8: card B verdict H1 is justified for the narrow claim that a vptr-derived indirect call and 0x140-buffer field reads exist in the 0x595ce0 body; it does not prove runtime values or callback identity.

Materials:
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
Symbols /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
Executor results /home/t628/projects/ra2-campaign-forge/_r323/cardA/result.txt and /home/t628/projects/ra2-campaign-forge/_r323/cardB/result.txt are claims only.

Method: one Python script at /home/t628/projects/ra2-campaign-forge/_r323/audit/audit.py performing one streaming TSV pass, bounded PE reads and one symbols.json parse, output /home/t628/projects/ra2-campaign-forge/_r323/audit/audit_out.txt. For each of C1 through C8 print PASS or REFUTED with the exact rows and raw bytes behind the verdict. Print PE hash, TSV hash, symbols hash, row count, output CR count and output backtick count. No gamemd launch, no whole-text detail disassembly, no runtime claim. All files LF only, zero CR and zero backticks.
