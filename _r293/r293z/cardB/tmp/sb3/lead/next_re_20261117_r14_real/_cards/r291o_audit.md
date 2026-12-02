# R291O Audit - deepseek - readonly cross-family verification

Readonly audit task on t628. Use at most 50 turns. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in the card output. Write only under /home/t628/projects/ra2-campaign-forge/_r291/r291o/audit. Use one Python command that emits every required check, statistics, and conclusion together. Do not modify cardA or cardB.

Audit these two static evidence files:
- /home/t628/projects/ra2-campaign-forge/_r291/r291o/cardA/cardA.py and cardA.txt
- /home/t628/projects/ra2-campaign-forge/_r291/r291o/cardB/cardB.py and cardB.txt

Cross-check independently against _r281_lead/insn.tsv, out/reverse/symbols.json, and ra2bench/gamemd.exe:
1. PE SHA256 and insn.tsv row count.
2. 0x7eed60 exact vtable_va class name, vfunc_count, slot0, slot3; 0x7eee54 exact class and vfunc_count.
3. Install counts for 0x7eed60, 0x7eee54, wrong 0x7eed61, wrong 0x7eee55, and wrong 0x7edf60. Use an exact operand regex anchored to the complete immediate hex value, not a loose substring. State explicitly whether cardB negative_install_count_7edf60=3 is a false positive from a loose regex.
4. All 13 direct references to 0x5d5d20 and their call/jmp split. Verify the three 0x7eed60 install addresses.
5. The function boundaries of the three 0x7eed60 install sites and whether their post-install normalized signatures are identical.
6. The PE byte anchors at 0x5d5d29, 0x5d5d2f, 0x5d5d36, 0x5d5d39, 0x5d5d4e, 0x5d5d56, 0x5d5d59, 0x5d5d89.
7. Check all four evidence files for literal backtick bytes and CR bytes.
8. Check whether either card makes a runtime claim that cannot be supported statically: runtime allocation, new size, runtime element instance, or dynamic call landing point. Only flag if such a claim is stated as fact.

Output an audit.txt with a line per check: PASS or FAIL with actual measured values, then a final conclusion listing only confirmed defects that change the cards conclusions. If a card self-check has a harmless labeling anomaly, say so but do not call it a conclusion-changing defect. No backticks in any file. All files LF only, zero CR.
