# R301 HY4 audit: shared slot and derived hoist evidence

## Scope
Audit only the two R301 result artifacts and summaries under _r301/cardA/ and _r301/cardB/. Do not modify them. Use one Python verification command and return one report.

## Check
1. Verify PE, symbols and TSV sha256 and TSV 1392706 rows.
2. Verify PE bytes and symbols.json for INoticeSink 0x7E1FBC and INoticeSource 0x7E1FB4: slot0 0x4C9150, distinct TD, COL and vtable VA.
3. Verify PE bytes and symbols.json for LoadProgressMgr 0x7ECF64 and ProgressScreenClass 0x7F0064: slot0 0x554400 and 0x643E80, and own COL as vtable-4.
4. Verify 0x4C9150 body raw bytes 33C0C3, 0x554400 body 14 instructions 40 bytes, 0x643E80 body 3 instructions 10 bytes, from the TSV with ret and ret 8 handled.
5. Verify result.txt LF-only, zero CR, zero backticks and self-declared sha256 over the declared prefix.
6. Identify whether any reported number contradicts PE bytes or symbols.json. Especially check Card A summary phrase that the two vtables are 0x40 apart. State each check as PASS or FAIL with the observed number.

## Rule
Do not trust the summaries. Use bytes and files. No dynamic claim. No whole-text detail disassembly.
