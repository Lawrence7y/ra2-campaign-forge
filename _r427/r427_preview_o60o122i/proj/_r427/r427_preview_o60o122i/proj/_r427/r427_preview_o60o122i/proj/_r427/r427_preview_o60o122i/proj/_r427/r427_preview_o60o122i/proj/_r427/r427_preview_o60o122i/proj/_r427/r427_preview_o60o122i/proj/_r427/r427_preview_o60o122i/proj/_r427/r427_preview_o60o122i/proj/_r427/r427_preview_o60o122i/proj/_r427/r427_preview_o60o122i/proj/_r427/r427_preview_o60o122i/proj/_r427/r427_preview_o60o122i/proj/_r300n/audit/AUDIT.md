R300N AUDIT REPORT (read-only cross-check, one script run)
REPO /home/t628/projects/ra2-campaign-forge
TSV_PATH _r281_lead/insn.tsv
TSV_SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV_LINES 1392706
PE_PATH ra2bench/gamemd.exe
PE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE_IMAGEBASE 0x400000
PE_SECTIONS 5
CARD_SNAPSHOT cardA/SUMMARY_A.md sha=42ad95b141ce1b40 size=987; cardA/evidence.py sha=MISSING size=0; cardA/result.txt sha=61f2b296392833a8 size=14339; cardB/SUMMARY_B.md sha=414feb71ce4c17e5 size=838; cardB/evidence.py sha=MISSING size=0; cardB/result.txt sha=c9d15a7903e606a5 size=3480

A1 PASS PE bytes @3 addresses; 0x7c9461 got=e882720000 exp=e882720000 sec=.text off=0x3c9461 OK; 0x7d1063 got=e880f6ffff exp=e880f6ffff sec=.text off=0x3d1063 OK; 0x7d33df got=e804d3ffff exp=e804d3ffff sec=.text off=0x3d33df OK
A2 PASS recount=3 addrs=['0x7c9461', '0x7d1063', '0x7d33df'] tsv_lines=[1358443, 1370239, 1373443] ; cardA reported count=3 addrs=['0x7c9461', '0x7d1063', '0x7d33df'] ; AGREE
A3 PASS fake target 0x7d06e9 decoded direct call count=0 expected=0 rows=[]
A4 PASS actual=61f2b296392833a840a6bb4e4edc732fbf2eb94daf1ad041d5cd501c2bca7465 printed=61f2b296392833a840a6bb4e4edc732fbf2eb94daf1ad041d5cd501c2bca7465 source=SUMMARY_A.md MATCH
A5 PASS body verdict=H2 summary verdict=H2 MATCH
B1 PASS PE bytes @2 addresses; 0x7c8a93 got=c70694957f00 exp=c70694957f00 sec=.text off=0x3c8a93 OK; 0x7c8d8e got=6a13e8604c0000 exp=6a13e8604c0000 sec=.text off=0x3c8d8e OK
B2 PASS recount=126 (0x7cd9f5=55, 0x7cda56=71) lines_first=['0x7c8a99', '0x7c8aaf', '0x7c8d90', '0x7c8de1', '0x7c93f3'] ; cardB reported total=126 (0x7cd9f5=55, 0x7cda56=71) ; AGREE
B3 PASS fake target 0x7cd9f6 decoded direct call count=0 expected=0 rows=[]
B4 FAIL actual=c9d15a7903e606a5501f54112eceacd2d5595ec42d74882ac919a97442365331 printed=7577f9494ffce7633258c252b0cf65de3cd0cba56535a1cd22d3628182cbb84b source=SUMMARY_B.md MISMATCH
B5 PASS body verdict=H2 summary verdict=H2 MATCH
C1_DETAIL cardA/result.txt CR=0 BACKTICK=0 bytes=14339
C1_DETAIL cardA/SUMMARY_A.md CR=0 BACKTICK=0 bytes=987
C1_DETAIL cardB/result.txt CR=0 BACKTICK=0 bytes=3480
C1_DETAIL cardB/SUMMARY_B.md CR=0 BACKTICK=0 bytes=838
C1 PASS CR/BACKTICK counts zero in all 4 files
C2_cardA MISSING cardA/evidence.py absent (no file to inspect)
C2_cardB MISSING cardB/evidence.py absent (no file to inspect)
INPUT_STABILITY all card files unchanged during run

TAG_SUMMARY A1=PASS, A2=PASS, A3=PASS, A4=PASS, A5=PASS, B1=PASS, B2=PASS, B3=PASS, B4=FAIL, B5=PASS, C1=PASS, C2_cardA=MISSING, C2_cardB=MISSING
NONPASS_CHECKS B4, C2_cardA, C2_cardB
AUDIT_FINAL PARTIAL
