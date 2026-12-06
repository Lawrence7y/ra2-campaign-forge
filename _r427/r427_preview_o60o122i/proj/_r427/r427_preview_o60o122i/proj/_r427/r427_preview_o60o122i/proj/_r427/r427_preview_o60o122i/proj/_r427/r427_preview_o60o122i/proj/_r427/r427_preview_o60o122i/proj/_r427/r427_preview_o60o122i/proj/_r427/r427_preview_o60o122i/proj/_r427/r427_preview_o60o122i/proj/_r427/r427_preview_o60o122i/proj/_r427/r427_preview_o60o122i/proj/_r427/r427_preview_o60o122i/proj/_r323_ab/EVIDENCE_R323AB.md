# R323AB Static Main Attack Evidence

Round R323AB, date 2026-12-05

## Questions and verdicts

Q1 consumer tail family H1: 0x66fe06, 0x66fe0c and 0x66fe26 lie in one ret-bounded body 0x66d527..0x671e8b with 5069 rows and exactly two boundary rets. esi is established once at 0x66d547 mov esi,ecx and no base-defining esi write occurs before 0x66fe26; push esi at 0x66d542 and pop esi at 0x671e86 are stack operations. Whole-corpus base-esi census at 0x13e8 and 0x13ec has exactly five rows, two parent writes and three consumer accesses, with displacement bytes e8130000 and ec130000 identical across both bodies. Static same-base tail family is supported; no runtime identity claim.

Q2 vtable cross-check H1: PE slots at 0x7e4e78 are 0x477b10 0x477c30 0x477e10 0x477840 0x477f10 0x477870 0x477890 followed by zero at 0x7e4e94, matching symbols class ?$DynamicVectorClass@H with vfunc_count 7. Anchors 0x477df3, 0x477df9 and 0x477e00 are exact and unique. All seven 0x7e4e78 slot targets have zero decoded direct callers; the 0x7e4db8 chain target 0x477d20 has 74 and 0x478440 has one. No slot or constructor anchor lies in the consumer body.

## Executor and auditor cards

Task 2039 executor card S323R5B2-A, work/cn:hy4flash-free with 80 requested turns: succeeded, 19 framework turns, 212 seconds, 3.53 minutes, no OVERTIME. Deliverables _r323_ab/cardA/evidence.py, result.txt and SUMMARY_A.md; verdict H1.
Task 2040 executor card S323R5B2-B, work/cn:hy4flash-free with 80 requested turns: succeeded, 12 framework turns, 99 seconds, 1.65 minutes, no OVERTIME. Deliverables _r323_ab/cardB/evidence.py, result.txt and SUMMARY_B.md; verdict H1. The harness self-reported 10 actual turns in the summary while wait_subagents reported 12 framework turns.
Task 2041 auditor card S323R5B2-AUD, work/cn:hy4flash-free with 80 requested turns: succeeded, 23 framework turns, 236 seconds, 3.93 minutes, no OVERTIME. Deliverables _r323_ab/audit/evidence.py, result.txt and SUMMARY_AUDIT.md; verdict AGREE on both cards after correcting two auditor-script defects.

## Lead rule-D recomputation

Lead script _r323_ab/lead/ruleD_recompute_ab.py streamed the TSV once, read bounded PE headers and slots, read symbols.json and checked executor output hygiene. Positive run 51/51 PASS, exit 0. Negative control with deliberately altered census and vtable expectations produced 49/51 PASS, exit 1, with exactly the two intended failures. Output _r323_ab/lead/ruleD_recompute_ab.out.

Controls: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS, 1392706 physical rows and zero parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS; symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 PASS with 988 records; PE slot bytes and exact symbol list equality PASS; exact anchor rows and byte-level PE anchors PASS; fake addresses absent PASS; output files LF only, zero CR and zero backticks PASS.

## Artifact hashes


- _r323_ab/lead/ruleD_recompute_ab.py sha256 9dd6e1ff17d46af0ae065f409838c0a1a2873f115847c411762c71669ad887f2 bytes 9486 CR 0 backticks 1
- _r323_ab/lead/ruleD_recompute_ab.out sha256 ad2808637f3b8aafe4dc4542abf18e3b9e3f5bb44ea5a0bffa9d037d0828271c bytes 3506 CR 0 backticks 0
- _r323_ab/cardA/evidence.py sha256 566d5ab0bbd40b17576923b220ae040a1347c525d4ecd6167a6ea64176c5f105 bytes 11967 CR 0 backticks 0
- _r323_ab/cardA/result.txt sha256 5d214ecc8fb19d73ad28054e2d2bf8a143babeb61a821198ceee67a9a15ff32a bytes 33002 CR 0 backticks 0
- _r323_ab/cardA/SUMMARY_A.md sha256 f461121f84bf8160d124ce6631ca27a1d4d7780cbd7d3dd7ad72ce3ca074f3eb bytes 3896 CR 0 backticks 0
- _r323_ab/cardB/evidence.py sha256 1bd7404f68a6328e4255dd1907d942cf3b7bc32c7372a0f93b69125ada0fd92a bytes 13402 CR 0 backticks 0
- _r323_ab/cardB/result.txt sha256 3aca86fa1bf05073c777245e8b638b06581da6bde699603e2d29388ce592711c bytes 16487 CR 0 backticks 0
- _r323_ab/cardB/SUMMARY_B.md sha256 88e115fa94228ab66ec77fb58cf0ed6bb44a6dd57114f384873e2de5d5a3dc89 bytes 4710 CR 0 backticks 0
- _r323_ab/audit/evidence.py sha256 cb15c05b4b496496cbd2ae873f03794a6b8b2b8182296a34b43d38b11bad6b31 bytes 20089 CR 0 backticks 0
- _r323_ab/audit/result.txt sha256 c1b3af90fc89fc6e7e575b5bf6f926a9e9567c76839042c15f707ef637ffa383 bytes 13108 CR 0 backticks 0
- _r323_ab/audit/SUMMARY_AUDIT.md sha256 ea6a998a7151dc66e7524989d208cc4119b90d76dc93f87ce4f7b85eb20d8f4f bytes 5414 CR 0 backticks 0

## Scope limits

Static byte-level evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. F23 and F35 remain unraised. No orphan forensic process remained at closeout.
