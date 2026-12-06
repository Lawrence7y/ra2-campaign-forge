R303 AUDIT - read-only cross-family audit of card A and card B
auditor: family=deepseek role=audit provider=magpie-anthropic
generator: _r303/audit/audit.py   ground truth: _r281_lead/insn.tsv + ra2bench/gamemd.exe

== 0. GROUND TRUTH AND SNAPSHOT ==
insn.tsv rows=1392706 sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCHES_EXPECTED
gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCHES_EXPECTED
gamemd.exe image_base=0x400000 sections=5 .text:va0x401000:raw0x1000;.rdata:va0x7e1000:raw0x3e1000;.data:va0x812000:raw0x412000;.rsrc:va0xb7a000:raw0x47e000;.detour:va0xb93000:raw0x497000
tsv address span=0x401000..0x7e038c rows_with_addr_le_prev=0 (0 means strictly ascending)
instruction rows whose operand mentions 0x87c584=5 and 0x87c585=0
frozen snapshot (bytes hashed are the bytes parsed):
  A_src  _r303/cardA/evidence.py                    bytes=16443 sha256=2fbb37b9d474bdb10c92bb5ac666255376643109334134f0eb73852b9575d58c
  A_rep  _r303/cardA/result.txt                     bytes= 5368 sha256=17a044931d8f49127dcfd4a4922882a5e471f3da4bf9f9278f83c7a76cc0d704
  A_sum  _r303/cardA/SUMMARY_A.md                   bytes=  628 sha256=4d1e0b7d6b47e9b79e12353afacd280cec2eb9dedf893dd77a01974234220c99
  B_src  _r303/cardB/evidence.py                    bytes=14291 sha256=f2c57650fe9d729d9bc5dcb38c0e2fa9c38248770ece16d5209c3830c6748862
  B_rep  _r303/cardB/result.txt                     bytes= 6337 sha256=0da889b12d0bb7e0e708e3fdbf59a2b52d4d7f1db5b201550851645b203ec393
  B_sum  _r303/cardB/SUMMARY_B.md                   bytes=  906 sha256=0c3d41918570ee54beef02e6af20e218241ee4647b5feebae561c07fda32f412
missing_targets=NONE

== A1: PE bytes at the two card A positive-control addresses ==
A1 addr=0x007cf76c file_off=0x3cf76c expected=3df8030000 observed=3df8030000 MATCH tsv_row_bytes=3df8030000
A1 addr=0x007d0f9a file_off=0x3d0f9a expected=3b3584c58700 observed=3b3584c58700 MATCH tsv_row_bytes=3b3584c58700

== A2: recount direct calls into the two card A ranges ==
range definition is the audit card one: target in 0x7cf768-0x7cf84f OR 0x7d0f45-0x7d107c
independently derived first ret: setter=0x7cf775 comparator=0x7d107c (card A report states 0x7cf775 / 0x7d107c)
calls in corpus=68245  rows where decoded rel32 target != stored operand=0
recount by stored operand target : total=10 real_ranges=3
recount by decoded rel32 target  : total=10 real_ranges=3
  call addr=0x007c93f9 bytes=e8bf630000 target=0x007cf7bd CARD_RANGE_ONLY
  call addr=0x007c9406 bytes=e8dd630000 target=0x007cf7e8 CARD_RANGE_ONLY
  call addr=0x007c9745 bytes=e8fb770000 target=0x007d0f45 REAL_RANGE
  call addr=0x007cf6d1 bytes=e8a9000000 target=0x007cf77f CARD_RANGE_ONLY
  call addr=0x007d0f88 bytes=e830e8ffff target=0x007cf7bd CARD_RANGE_ONLY
  call addr=0x007d0fd8 bytes=e80be8ffff target=0x007cf7e8 CARD_RANGE_ONLY
  call addr=0x007d101c bytes=e8c7e7ffff target=0x007cf7e8 CARD_RANGE_ONLY
  call addr=0x007d108a bytes=e82ee7ffff target=0x007cf7bd CARD_RANGE_ONLY
  call addr=0x007daaba bytes=e88664ffff target=0x007d0f45 REAL_RANGE
  call addr=0x007daae2 bytes=e85e64ffff target=0x007d0f45 REAL_RANGE
card A report rows: call_site=3 card_range_only=7 total=10
set comparison against the card A report: call_site rows EQUAL, card_range_only rows EQUAL
note: SUMMARY_A label direct_calls_in_real_ranges=3 counts only the narrowed real ranges, which is the definition card A itself states, so it is not a miscount
recount_total=10 report_total=10 recount_real=3 report_call_site=3 decode_divergences=0

== A2 RANGE FINDING: the narrowing to the first ret cuts the store out of the setter ==
instructions 0x7cf768-0x7cf77e in the setter body:
  0x7cf768 8b442404 mov eax, dword ptr [esp + 4]
  0x7cf76c 3df8030000 cmp eax, 0x3f8
  0x7cf771 7603 jbe 0x7cf776
  0x7cf773 33c0 xor eax, eax
  0x7cf775 c3 ret 
  0x7cf776 6a01 push 1
  0x7cf778 a384c58700 mov dword ptr [0x87c584], eax
  0x7cf77d 58 pop eax
  0x7cf77e c3 ret 
the branch at the end of the compare path targets the second half of the same function: ['0x7cf771 jbe 0x7cf776']
store to the audited global inside the function body: ['0x7cf778 dword ptr [0x87c584], eax']
card A declares setter_real_range=0x7cf768-0x7cf775, which ends at the early-exit ret
and therefore excludes the store a384c58700 at 0x7cf778
effect on the T2 conclusion: calls targeting 0x7cf768-0x7cf775 = 0; calls targeting the wider body 0x7cf768-0x7cf77e = 0; calls at the entry 0x7cf768 itself = 0
so H2 is not overturned: widening the setter to its true end adds no caller and the caller
sets stay disjoint. What is refuted is the label setter_real_range, which describes a
fragment of the function that cannot perform the store it is named after.

== A3: absolute references to fake 0x87c585 across the whole TSV ==
tsv rows scanned=1392706
rows whose operand contains 87c585=0  rows whose operand is exactly 0x87c585=0  rows located at address 0x7cfe1d=0
decoded calls targeting 0x87c585=0
pe raw byte patterns: 85c58700=0  85c587=0  (contrast real global 84c58700=5)
control: the real address 0x87c584 is cited by these card A rows:
  0x007c9473 bytes=3b3584c58700 cmp esi, dword ptr [0x87c584]
    pe_bytes=3b3584c58700 MATCH
  0x007cf762 bytes=a184c58700 mov eax, dword ptr [0x87c584]
    pe_bytes=a184c58700 MATCH
  0x007cf778 bytes=a384c58700 mov dword ptr [0x87c584], eax
    pe_bytes=a384c58700 MATCH
  0x007d0f9a bytes=3b3584c58700 cmp esi, dword ptr [0x87c584]
    pe_bytes=3b3584c58700 MATCH
  0x007d339b bytes=3b1d84c58700 cmp ebx, dword ptr [0x87c584]
    pe_bytes=3b1d84c58700 MATCH

== A4: recompute sha256 of card A result.txt ==
recomputed sha256 of whole file              =17a044931d8f49127dcfd4a4922882a5e471f3da4bf9f9278f83c7a76cc0d704
recomputed sha256 of body (last line removed)=54b0ad3ca74de693cc6a626a67e2bc42d9a7cafee67a4cb92bd5941b15235fc4
value printed in result.txt                  =54b0ad3ca74de693cc6a626a67e2bc42d9a7cafee67a4cb92bd5941b15235fc4
value printed in SUMMARY_A.md                =54b0ad3ca74de693cc6a626a67e2bc42d9a7cafee67a4cb92bd5941b15235fc4
generator documents a body-only convention (sha256 with the final line removed)=YES
full file == printed NO   body == printed YES   result == summary YES

== A5: card A SUMMARY_A labels versus result.txt body ==
verdict: result.txt=H2 SUMMARY_A=H2 MATCH
label setter_callers_count               result.txt=0                      SUMMARY_A=0                      MATCH
label comparator_callers_count           result.txt=2                      SUMMARY_A=2                      MATCH
label shared_callers_count               result.txt=0                      SUMMARY_A=0                      MATCH
label card_range_only_direct_calls       result.txt=7                      SUMMARY_A=7                      MATCH
label controls_passed                    result.txt=3                      SUMMARY_A=3                      MATCH
label pe_verify cited/matched/mismatched result.txt=34/34/0                SUMMARY_A=34/34/0                MATCH
label setter_real_range                  result.txt=0x7cf768-0x7cf775      SUMMARY_A=0x7cf768-0x7cf775      MATCH
label comparator_real_range              result.txt=0x7d0f45-0x7d107c      SUMMARY_A=0x7d0f45-0x7d107c      MATCH
label sha256_script                      result.txt=2fbb37b9d474bdb10c92bb SUMMARY_A=2fbb37b9d474bdb10c92bb MATCH
label sha256_tsv                         result.txt=3677ef4c1fca87923c6cc4 SUMMARY_A=3677ef4c1fca87923c6cc4 MATCH
label sha256_pe                          result.txt=73201cc021497c9567742f SUMMARY_A=73201cc021497c9567742f MATCH
label sha256_result                      result.txt=54b0ad3ca74de693cc6a62 SUMMARY_A=54b0ad3ca74de693cc6a62 MATCH
label mismatches=NONE
label setter_real_range is internally consistent between the two files=YES, and both agree with the range card A derived from the first ret=YES
but that label is factually wrong about the code (see the A2 RANGE FINDING above): a label can be faithfully propagated between two files and still misname the function
independent PE verification of card A citations: unique_addresses=34 report_cited=34 verified=34 bad=0
cited_count reconciliation: the report cites 34 distinct addresses and its own PE check line claims 34, so the counter and the citation set are the same size=YES

== B1: PE bytes at the three card B control addresses ==
B1 addr=0x007cfe1c file_off=0x3cfe1c expected=a1948bb700 observed=a1948bb700 MATCH tsv_row_bytes=a1948bb700
B1 addr=0x007cfe80 file_off=0x3cfe80 expected=894610 observed=894610 MATCH tsv_row_bytes=894610
B1 addr=0x007cfebc file_off=0x3cfebc expected=ff05948bb700 observed=ff05948bb700 MATCH tsv_row_bytes=ff05948bb700

== B2: post-write reads of descriptor fields 0x0, 0x4, 0xc in 0x7cfe1c-0x7cfecc ==
window rows from TSV=53 (card B report window_instruction_count=53)
every instruction in the window that mentions esi (the descriptor base):
  0x7cfe27 56 push esi
  0x7cfe75 8d3481 lea esi, [ecx + eax*4]
  0x7cfe80 894610 mov dword ptr [esi + 0x10], eax
  0x7cfe9a 89460c mov dword ptr [esi + 0xc], eax
  0x7cfe9f ff7610 push dword ptr [esi + 0x10]
  0x7cfeb3 834e08ff or dword ptr [esi + 8], 0xffffffff
  0x7cfeb7 893e mov dword ptr [esi], edi
  0x7cfeb9 897e04 mov dword ptr [esi + 4], edi
  0x7cfec2 8b4610 mov eax, dword ptr [esi + 0x10]
  0x7cfec8 8bc6 mov eax, esi
  0x7cfecb 5e pop esi
offset 0x0: writes=1 reads=0 post_write_reads=0
  write 0x7cfeb7 893e mov dword ptr [esi], edi
offset 0x4: writes=1 reads=0 post_write_reads=0
  write 0x7cfeb9 897e04 mov dword ptr [esi + 4], edi
offset 0xc: writes=1 reads=0 post_write_reads=0
  write 0x7cfe9a 89460c mov dword ptr [esi + 0xc], eax
esi-relative accesses at offsets other than 0x0/0x4/0xc:
  0x7cfe80 894610 mov dword ptr [esi + 0x10], eax offset=0x10
  0x7cfe9f ff7610 push dword ptr [esi + 0x10] offset=0x10
  0x7cfeb3 834e08ff or dword ptr [esi + 8], 0xffffffff offset=0x8
  0x7cfec2 8b4610 mov eax, dword ptr [esi + 0x10] offset=0x10
card B report post_write_reads_for_0_4_c=[]
card B report per-offset has_read_after_write entries=3 all_false=True
window equality: report_rows=53 tsv_rows=53 identical=YES

== B3: decoded direct calls to fake 0x7cfe1d across the whole TSV ==
decoded direct calls total=68245  targeting 0x7cfe1d=0  rows addressing 0x7cfe1d=0
control: calls targeting the real entry 0x7cfe1c=1

== B4: recompute sha256 of card B result.txt ==
recomputed sha256 of whole file   =0da889b12d0bb7e0e708e3fdbf59a2b52d4d7f1db5b201550851645b203ec393
value printed in SUMMARY_B.md     =0da889b12d0bb7e0e708e3fdbf59a2b52d4d7f1db5b201550851645b203ec393
value printed inside result.txt   =ABSENT
generator explains the exclusion (hash printed only on stdout so the file hash stays stable)=YES

== B5: card B SUMMARY_B labels versus result.txt body ==
verdict: result.txt=H2 SUMMARY_B=H2 MATCH
label rows below are limited to quantities SUMMARY_B.md actually restates; window_instruction_count is absent from SUMMARY_B.md and is checked as a recount instead
label call_into_window_count           result.txt=1            SUMMARY_B=1            MATCH
label global_0xb78b94_total            result.txt=16           SUMMARY_B=16           MATCH
label global_0xb78b98_total            result.txt=13           SUMMARY_B=13           MATCH
label cited/matched/mismatched         result.txt=54/54/0      SUMMARY_B=54/54/0      MATCH
label controls_total/passed/failed     result.txt=4/4/0        SUMMARY_B=4/4/0        MATCH
independent recounts against the corpus: window instructions=53 (report 53) MATCH, global 0xb78b94=16 (report 16) MATCH, global 0xb78b98=13 (report 13) MATCH
independent PE verification: unique_addresses=54 report_cited=54 verified=54 bad=0

== C1: CR bytes and backtick characters in both result files and both summaries ==
C1 _r303/cardA/result.txt                   bytes= 5368 CR=0 backtick=0 OK
C1 _r303/cardA/SUMMARY_A.md                 bytes=  628 CR=0 backtick=0 OK
C1 _r303/cardB/result.txt                   bytes= 6337 CR=0 backtick=0 OK
C1 _r303/cardB/SUMMARY_B.md                 bytes=  906 CR=0 backtick=0 OK

== C2: no whole-section capstone detail disassembly, no subprocess launch ==
method: AST inspection of the code plus a length-masked token scan for the string
literals, so a docstring that merely says the word cannot mask or fake a real import
C2 _r303/cardA/evidence.py
   ast_parses=True  imports=['hashlib', 'os', 're', 'struct']
   banned_module_imports=NONE
   banned_process_calls=NONE
   capstone_api_calls=NONE  disassembler_object_detail_attrs=NONE
   capstone_string_mentions=0 lines=[]
   gamemd.exe_references=1 (path and hash use only): ['PE = "ra2bench/gamemd.exe"']
C2 _r303/cardB/evidence.py
   ast_parses=True  imports=['hashlib', 'os', 're', 'struct', 'sys']
   banned_module_imports=NONE
   banned_process_calls=NONE
   capstone_api_calls=NONE  disassembler_object_detail_attrs=NONE
   capstone_string_mentions=1 lines=[(7, 'No capstone detail; no PE execution; no modification of prior round artifacts.')]
   gamemd.exe_references=5 (path and hash use only): ['against ra2bench/gamemd.exe PE bytes, and hashes script + inputs + report.', 'EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")', '"gamemd.exe": sha256(EXE)}', 'for k in ("insn.tsv", "gamemd.exe", os.path.basename(SCRIPT)):', 'w("expected_gamemd_exe %s %s" % (EXE_EXPECT, "PASS" if sh["gamemd.exe"] == EXE_EXPECT else "FAIL"))']
interpretation: neither script imports a disassembler, neither opens a process, and no
ctypes or Windows process API appears. gamemd.exe appears only as a path that is read
and hashed, never as a program to launch. The single capstone word in card B is the
module docstring line 7 declaring that no capstone detail is used.

== OBSERVED ARTIFACT INSTABILITY (outside the lettered checks) ==
  _r303/cardA/evidence.py                    size=16443 mtime=2026-12-04 01:16:56 sha256=2fbb37b9d474bdb10c92bb5ac666255376643109334134f0eb73852b9575d58c
  _r303/cardA/result.txt                     size= 5368 mtime=2026-12-04 01:17:13 sha256=17a044931d8f49127dcfd4a4922882a5e471f3da4bf9f9278f83c7a76cc0d704
  _r303/cardA/SUMMARY_A.md                   size=  628 mtime=2026-12-04 01:17:13 sha256=4d1e0b7d6b47e9b79e12353afacd280cec2eb9dedf893dd77a01974234220c99
  _r303/cardB/evidence.py                    size=14291 mtime=2026-12-04 01:16:06 sha256=f2c57650fe9d729d9bc5dcb38c0e2fa9c38248770ece16d5209c3830c6748862
  _r303/cardB/result.txt                     size= 6337 mtime=2026-12-04 01:16:19 sha256=0da889b12d0bb7e0e708e3fdbf59a2b52d4d7f1db5b201550851645b203ec393
  _r303/cardB/SUMMARY_B.md                   size=  906 mtime=2026-12-04 01:16:19 sha256=0c3d41918570ee54beef02e6af20e218241ee4647b5feebae561c07fda32f412
files_changed_between_snapshot_and_end_of_run=NONE
first-hand observation: an early read of cardA/result.txt by this auditor returned
sha256_script=1d26b1c1... and sha256_result=13cae785..., while the 5368-byte file now on
disk contains sha256_script=2fbb37b9... and sha256_result=54b0ad3c...; cardA/evidence.py
shrank from 16489 to 16443 bytes at 01:16:56 and result.txt plus SUMMARY_A.md were
rewritten at 01:17:13, both inside this audit window.
consequence: card A was regenerated while its own audit ran. All card A checks above are
computed on one frozen snapshot, and the snapshot bytes are self-consistent, but a reader
cannot tell from the card A report which generation it describes. Card B was byte-identical
from 01:16:19 through the whole run.

== CHECK TAGS ==
the card defines 12 lettered checks; A5 is split into three tags for its verdict, label
and citation aspects, and A2-range is an auditor-added tag for a defect found while
performing A2, giving 15 rows below
A1            PASS  3df8030000 at 0x7cf76c and 3b3584c58700 at 0x7d0f9a both reproduced from PE bytes
A2            PASS  10 direct calls into the card ranges (3 into the narrowed real ranges), call-site sets identical to the report
A2-range      FAIL  setter_real_range 0x7cf768-0x7cf775 ends at the early-exit ret 0x7cf775 and excludes the store to 0x87c584 at 0x7cf778; the function actually continues via jbe 0x7cf776 and returns at 0x7cf77e, so the reported range is not the setter
A3            PASS  zero occurrences of 0x87c585 in 1392706 TSV rows and zero 85c58700 byte patterns in the PE
A4            PASS  printed 54b0ad3ca74de693.. equals the recomputed body-only hash and both files print the same value
A5-verdict    PASS  verdict H2 in both files; caller labels agree (0 setter / 2 comparator / 0 shared)
A5-labels     PASS  all 12 cross-file labels agree
A5-citations  PASS  34/34 cited byte pairs re-verified against gamemd.exe
B1            PASS  a1948bb700 at 0x7cfe1c, 894610 at 0x7cfe80, ff05948bb700 at 0x7cfebc all reproduced
B2            PASS  0 post-write reads over 3 writes at offsets 0x0/0x4/0xc; the 53-instruction window is byte-identical to the TSV
B3            PASS  0 of 68245 decoded direct calls target 0x7cfe1d
B4            PASS  recomputed 0da889b12d0bb7e0 equals the value printed in SUMMARY_B.md
B5            PASS  verdict H2 agrees, all 5 labels agree, 54/54 cited pairs verify, globals 16/13 and window 53 reproduced
C1            PASS  0 CR bytes and 0 backtick characters in both result files and both summaries
C2            PASS  no disassembler import or detail disassembly, no subprocess/exec/ctypes, gamemd.exe never launched by either script

counts: checks=15 pass=14 fail=1 missing=0 unsupported=0
failed_checks=A2-range

== MINIMAL RECOMPUTE COMMANDS ==
.text is mapped va=0x401000 raw=0x1000, so file offset = va - 0x400000 + 0x1000
A1: python3 -c "d=open('ra2bench/gamemd.exe','rb').read();print(d[0x3cf76c:0x3cf771].hex(), d[0x3d0f9a:0x3d0fa0].hex())"
A2: grep -cE '^(7c93f9|7c9406|7c9745|7cf6d1|7d0f88|7d0fd8|7d101c|7d108a|7daaba|7daae2)' _r281_lead/insn.tsv   -> 10 (the 3 rows whose target is in the narrowed real ranges are 7c9745, 7daaba, 7daae2)
A2 alt: python3 -c "import re;ok=lambda t:(0x7cf768<=t<=0x7cf84f) or (0x7d0f45<=t<=0x7d107c);print(sum(1 for l in open('_r281_lead/insn.tsv') if (lambda p:len(p)>3 and p[2]=='call' and re.fullmatch(r'0x[0-9a-f]+',p[3].strip()) and ok(int(p[3],16)))(l.split(chr(9)))))"
A2-range: rg -n '^7cf76c	|^7cf771	|^7cf773	|^7cf775	|^7cf776	|^7cf778	|^7cf77e	' _r281_lead/insn.tsv   (the ret at 7cf775 is jumped over by jbe 7cf776, so the function continues to the store at 7cf778 and the ret at 7cf77e)
A3: grep -c 87c585 _r281_lead/insn.tsv; grep -c 84c58700 _r281_lead/insn.tsv
A4: sha256sum _r303/cardA/result.txt; head -n -1 _r303/cardA/result.txt | sha256sum
A5: grep -nE '^(verdict|setter_callers|comparator_callers|shared_callers|sha256_result)' _r303/cardA/result.txt _r303/cardA/SUMMARY_A.md
B1: python3 -c "d=open('ra2bench/gamemd.exe','rb').read();print(d[0x3cfe1c:0x3cfe21].hex(), d[0x3cfe80:0x3cfe83].hex(), d[0x3cfebc:0x3cfec2].hex())"
B2: sed -n '/=== 1. FULL INSTRUCTION WINDOW ===/,/window_instruction_count/p' _r303/cardB/result.txt | grep -E 'esi|89460c|894610|893e|897e04'
B3: grep -c '^7cfe1d' _r281_lead/insn.tsv   -> 0, exit status 1 means no matching row; grep -c '0x7cfe1d' _r303/cardB/result.txt -> 1 (the negative-control line itself)
B4: sha256sum _r303/cardB/result.txt; grep 'sha256 result.txt' _r303/cardB/SUMMARY_B.md
B5: grep -nE 'call_into_window_count|total_count|cited_count|controls_total|window_instruction_count' _r303/cardB/result.txt _r303/cardB/SUMMARY_B.md
C1: python3 -c "import sys;[print(p, open(p,'rb').read().count(bytes([13])), open(p,'rb').read().count(bytes([96]))) for p in sys.argv[1:]]" _r303/cardA/result.txt _r303/cardA/SUMMARY_A.md _r303/cardB/result.txt _r303/cardB/SUMMARY_B.md
C2: grep -nEi 'capstone|subprocess|popen|os\.system|execv|createprocess' _r303/cardA/evidence.py _r303/cardB/evidence.py

AUDIT_FINAL PARTIAL
reason: 1 of 15 tags failed: A2-range

scope: read-only audit. No card file was modified (only _r303/audit/ was written),
gamemd.exe was never executed, no disassembler detail object was materialised, and the
TSV was read in exactly one streaming pass.
