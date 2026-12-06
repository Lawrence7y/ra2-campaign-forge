# R302 AUDIT - read-only cross-family audit of cards A and B

auditor lane: R17 audit, family=deepseek (non-primary), read-only
scope: no gamemd.exe execution, no capstone, no whole-.text decode,
       no writes outside _r302/audit/

inputs
  _r281_lead/insn.tsv  sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows=1392706
  ra2bench/gamemd.exe  sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 size=4825360 imagebase=0x400000 sections=5
    .text     va=0x1000 vsize=0x3df38d raw=0x1000 rsize=0x3e0000
    .rdata    va=0x3e1000 vsize=0x30074 raw=0x3e1000 rsize=0x31000
    .data     va=0x412000 vsize=0x367be4 raw=0x412000 rsize=0x6c000
    .rsrc     va=0x77a000 vsize=0x18128 raw=0x47e000 rsize=0x19000
    .detour   va=0x793000 vsize=0x2718 raw=0x497000 rsize=0x3000
  cardA result.txt present
  cardA SUMMARY_A.md present
  cardB result.txt present
  cardB SUMMARY_B.md present

== A1 writer bytes at 0x7cf76c and 0x7cf778 ==
  PE 0x7cf76c = 3df8030000  expect 3df8030000 -> MATCH
  PE 0x7cf778 = a384c58700  expect a384c58700 -> MATCH
  cue 0x7cf76b = 043df80300  (this is byte 4 of the mov at 0x7cf768 = 8b442404, i.e. 0x04; the cmp opcode starts at 0x7cf76c, so the cue address is off by +1)
  TSV 0x7cf76c = 3df8030000 cmp eax, 0x3f8 | 0x7cf778 = a384c58700 mov dword ptr [0x87c584], eax
A1: PASS - 0x7cf76c=3df8030000 (cmp eax,0x3f8), 0x7cf778=a384c58700 (mov [0x87c584],eax), PE+TSV agree; cue 0x7cf76b is mid-mov, real cmp at 0x7cf76c

== A2 raw bytes at 0x7cf768 and 0x7d0f45 vs card A report ==
  PE 0x7cf768 (4) = 8b442404
  PE 0x7d0f45 (3) = 558bec
  card A reported (address,bytes) rows = 122, PE re-verified ok=122 mismatched=0
  card A text for 0x7cf768 = 8b442404 (PE 8b442404)
  card A text for 0x7d0f45 = 55 (PE 55)
  note: card A cites 0x7d0f45 only as its one-byte instruction 55 (push ebp); the full window row is 558bec538b5d08565785db750e, all of which re-verifies
A2: PASS - 0x7cf768=8b442404 in card=True, 0x7d0f45=55 in card=True, all 122 reported rows re-verified

== A3 absolute references to fake 0x87c585 across the whole TSV ==
  scanned_rows=1392706
  hits(85c58700 in bytes or 0x87c585 in operands)=0 []
  context real global 0x87c584 (84c58700) absolute refs=5
    007c9473 3b3584c58700 cmp esi, dword ptr [0x87c584]
    007cf762 a184c58700 mov eax, dword ptr [0x87c584]
    007cf778 a384c58700 mov dword ptr [0x87c584], eax
    007d0f9a 3b3584c58700 cmp esi, dword ptr [0x87c584]
    007d339b 3b1d84c58700 cmp ebx, dword ptr [0x87c584]
  store-form refs (destination [0x87c584]) in whole TSV = 1 [('0x7cf778', 'a384c58700', 'dword ptr [0x87c584], eax')]
  premise check: the audit cue calls 0x7cf768 and 0x7d0f45 the two writers of 0x87c584, but the TSV holds exactly 1 storing instruction to that global and it sits at 0x7cf778; 0x7d0f45 is a function entry (55 push ebp) and 0x7d0f9a only reads the global with 3b3584c58700
A3: PASS - 0x87c585 absolute refs=0 over 1392706 rows (real 0x87c584 refs=5)

== A4 card A result.txt sha256 recomputation ==
  recomputed = 4ef2ee8c2abc7fea6f8aa6cea1725a1bfb85d854dbbb73d9421fc8a95489e2e7
  printed_in_report = NOT_PRINTED
  sha256 lines found in report:
    TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
    PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
    symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
  note: the file currently on disk hashes to 4ef2ee8c2abc7fea6f8aa6cea1725a1bfb85d854dbbb73d9421fc8a95489e2e7; card A never printed a hash of it, so requirement 4 of the card (print sha256 of the output report) is unmet and no comparison is possible
A4: UNSUPPORTED - card A prints no output_report sha256 (only TSV/PE/symbols hashes); recomputed 4ef2ee8c2abc7fea6f8aa6cea1725a1bfb85d854dbbb73d9421fc8a95489e2e7 has nothing to compare against

== A5 card A SUMMARY_A verdict vs report body ==
  summary verdict token = H2
  body    verdict token = H2
  summary name=LABEL pairs = []
  body    name=LABEL pairs = []
  classification labels in body = ['GUARDED_3F8', 'UNGUARDED_LOCAL']
  classification labels in summary = []
  PE counts summary=(18, 18, 0) body=(18, 18, 0)
  control counts summary=('5', '5') body=('5', '5')
  prose summary cites cmp 0x3f8 at 007cf76c            -> HOLDS
  prose summary cites jbe at 007cf771                  -> HOLDS
  prose summary cites store at 007cf778                -> HOLDS
  prose summary cites cmp at 007d0f9a                  -> HOLDS
  prose summary cites ja at 007d0fa0                   -> HOLDS
  prose summary cites ret 007d107c                     -> HOLDS
  prose summary says no 2nd store to [0x87c584]        -> HOLDS
  prose summary calls 007cf768/007d0f45 entries        -> HOLDS
  body site->classification map = [('007cf768', 'GUARDED_3F8'), ('007d0f45', 'UNGUARDED_LOCAL')]
  summary site bullets = [('007cf76c', 'cmp eax,0x3f8 (3df8030000) -> 007cf771 jbe -> 007cf778 store a384c58700: guarded setter.'), ('007d0f9a', 'cmp esi,[0x87c584] (3b3584c58700) -> 007d0fa0 ja: max-value comparator, not a bounded setter.')]
  premise note: the audit cue names 0x7cf768 and 0x7d0f45 as the two writers; both cards report these are function entries (0x7cf768 mov eax,[esp+4], 0x7d0f45 push ebp) and relocate the observable store to 0x7cf778 and the comparator to 0x7d0f9a (3b3584c58700). The body states this relocation; the summary only partially restates it.
A5: PASS - verdict=H2 in both, PE counts=(18, 18, 0) in both, controls=('5', '5') in both, 8/8 prose claims hold, no label mismatch

== B1 bytes at 0x7cfdf5 and 0x7cfe1c ==
  PE 0x7cfdf5 = 3b1d908bb700  expect 3b1d908bb700 -> MATCH
  PE 0x7cfe1c = a1948bb700  expect a1948bb700 -> MATCH
  TSV 0x7cfdf5 = 3b1d908bb700 ebx, dword ptr [0xb78b90] | 0x7cfe1c = a1948bb700 eax, dword ptr [0xb78b94]
B1: PASS - 0x7cfdf5=3b1d908bb700 (cmp ebx,[0xb78b90]), 0x7cfe1c=a1948bb700 (mov eax,[0xb78b94]), PE+TSV agree

== B2 jcc decode at 0x7cfdfb from raw PE bytes ==
  cue 0x7cfdf7 bytes = 908b (inside the cmp at 0x7cfdf5 = 3b1d908bb700; not an opcode)
  jcc 0x7cfdfb bytes = 7512 opcode=0x75 rel8=+18 -> target=0x7cfe0f
  TSV 0x7cfdfb = 7512 jne 0x7cfe0f
  card B report target = 0x7cfe0f
  first ret at/after target 0x7cfe0f = 0x7cfe1b bytes=c3
  instruction at target 0x7cfe0f = ('8b4dfc', 'mov', 'ecx, dword ptr [ebp - 4]')
  supplementary: card B reported (address,bytes) rows = 205, PE re-verified ok=205 mismatched=0
B2: PASS - 0x7cfdfb=7512 -> 0x7cfe0f, card reports 0x7cfe0f, 205/205 reported rows re-verified

== B3 decoded direct calls to fake 0x7cfe1d across the whole TSV ==
  scanned_rows=1392706
  hits=0 []
  note: 0x7cfe1c is the mov opcode a1; a call entry at 0x7cfe1d would split it, and no decoded call targets it
B3: PASS - 0x7cfe1d direct calls=0 over 1392706 rows

== B4 card B result.txt sha256 recomputation ==
  recomputed(sha256 of the shipped file) = 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e
  printed_in_report = 09fc723050291688a3f27388f3d54fa6131d3d473c719a40f4c3786cc9d627e4
  sha256 of file with the printed value re-masked to __OUTPUT_HASH__ = 09fc723050291688a3f27388f3d54fa6131d3d473c719a40f4c3786cc9d627e4
  intermediate-hash note: the printed value is the hash of the report taken BEFORE the placeholder substitution, not of the shipped bytes; a reader hashing result.txt cannot reproduce it
  SUMMARY_B.md stated report sha256 = 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e -> matches shipped file
  diagnosis: result.txt is written twice, first with the __OUTPUT_HASH__ placeholder and then with the placeholder replaced by the FIRST hash; the substitution changes the byte length, so the value frozen into the body is stale. SUMMARY_B.md carries the correct post-substitution hash.
B4: FAIL - printed 09fc723050291688a3f27388f3d54fa6131d3d473c719a40f4c3786cc9d627e4 vs recomputed 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e ; SUMMARY_B states 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e which matches the shipped file

== B5 card B SUMMARY_B verdicts vs report body ==
  summary pairs = [('tail_branch', 'EARLY_EXIT_GUARD'), ('body_0x7cfe1c', 'NEW_DESCRIPTOR_BUILD')]
  body    pairs = [('tail_branch', 'EARLY_EXIT_GUARD'), ('body_0x7cfe1c', 'NEW_DESCRIPTOR_BUILD'), ('mismatches', 'NONE')]
  mismatched = []
  claim body start 0x7cfe1c a1948bb700 -> HOLDS
  claim body first ret 0x7cfecc        -> HOLDS
  claim body ret bytes c3              -> HOLDS
  claim 0x7cfe5f 8b0d988bb700          -> HOLDS
  claim 0x7cfebc ff05948bb700          -> HOLDS
  claim 0x7cfec8 8bc6                  -> HOLDS
  claim 0x7cfe6c 8d0480                -> HOLDS
  claim 0x7cfe75 8d3481                -> HOLDS
  claim 0x7cfe08 8325908bb70000        -> HOLDS
  claim tail first ret 0x7cfe1b        -> HOLDS
  claim jcc target 0x7cfe0f            -> HOLDS
  claim 0x7cfe7e 894610                -> BROKEN
  claim 0x7cfe9a 89460c                -> HOLDS
  claim 0x7cfeb7 893e                  -> HOLDS
  claim 0x7cfeb9 897e04                -> HOLDS
  backward jumps in 0x7cfda0..0x7cff45 = 2 [('0x7cfee6', 'jmp', '0x7cfedf'), ('0x7cff07', 'jne', '0x7cfefd')]
  backward jumps landing at or below the jcc 0x7cfdfb = 0 []
  body instruction count 0x7cfe1c..0x7cfecc = 53
  summary claim 'shared epilogue 0x7cfe08..0x7cfe1b ends in ret c3' -> HOLDS
  mislabel: card B prose and SUMMARY_B line 11 attribute the [esi+0x10] store to 0x7cfe7e, but PE/TSV show 0x7cfe7e = 3bc7 (cmp eax,edi) and the store 894610 = mov [esi+0x10],eax is at 0x7cfe80. The instruction table rows in result.txt print it correctly at 0x7cfe80, so the error is confined to the ground lines and the summary.
B5: FAIL - labels {'tail_branch': 'EARLY_EXIT_GUARD', 'body_0x7cfe1c': 'NEW_DESCRIPTOR_BUILD'} consistent with body; 14/15 structural claims hold; tail-reaching backward jumps=0

== C1 CR bytes and backtick characters ==
  cardA/result.txt     bytes=10304 CR=0 backtick=0 -> PASS
  cardA/SUMMARY_A.md   bytes=585 CR=0 backtick=0 -> PASS
  cardB/result.txt     bytes=16600 CR=0 backtick=0 -> PASS
  cardB/SUMMARY_B.md   bytes=798 CR=0 backtick=0 -> PASS
C1: PASS - CR=0 backtick=0 in all 4 files: ['cardA/result.txt', 'cardA/SUMMARY_A.md', 'cardB/result.txt', 'cardB/SUMMARY_B.md']

== C2 evidence.py static scan ==
  cardA/evidence.py    bytes=18269
    import capstone            absent
    capstone Cs() constructor  absent
    detail=True                absent
    md.detail                  absent
    subprocess module          absent
    subprocess call            absent
    os.system                  absent
    Popen                      absent
    os.exec                    absent
    gamemd launch              absent
    bare 'detail' token        lines ['399', '400'] (control-report loop variable, not capstone flag)
    bounded-window marker      present
  cardB/evidence.py    bytes=13440
    import capstone            absent
    capstone Cs() constructor  absent
    detail=True                absent
    md.detail                  absent
    subprocess module          absent
    subprocess call            absent
    os.system                  absent
    Popen                      absent
    os.exec                    absent
    gamemd launch              absent
    bounded-window marker      present
C2: PASS - no capstone import/Cs()/detail=True/md.detail and no subprocess/os.system/Popen/os.exec in either script (['cardA/evidence.py', 'cardB/evidence.py'])

== RESULT TABLE ==

chk  verdict     note
A1   PASS        0x7cf76c=3df8030000 (cmp eax,0x3f8), 0x7cf778=a384c58700 (mov [0x87c584],eax), PE+TSV agree; cue 0x7cf76b is mid-mov, real cmp at 0x7cf76c
A2   PASS        0x7cf768=8b442404 in card=True, 0x7d0f45=55 in card=True, all 122 reported rows re-verified
A3   PASS        0x87c585 absolute refs=0 over 1392706 rows (real 0x87c584 refs=5)
A4   UNSUPPORTED card A prints no output_report sha256 (only TSV/PE/symbols hashes); recomputed 4ef2ee8c2abc7fea6f8aa6cea1725a1bfb85d854dbbb73d9421fc8a95489e2e7 has nothing to compare against
A5   PASS        verdict=H2 in both, PE counts=(18, 18, 0) in both, controls=('5', '5') in both, 8/8 prose claims hold, no label mismatch
B1   PASS        0x7cfdf5=3b1d908bb700 (cmp ebx,[0xb78b90]), 0x7cfe1c=a1948bb700 (mov eax,[0xb78b94]), PE+TSV agree
B2   PASS        0x7cfdfb=7512 -> 0x7cfe0f, card reports 0x7cfe0f, 205/205 reported rows re-verified
B3   PASS        0x7cfe1d direct calls=0 over 1392706 rows
B4   FAIL        printed 09fc723050291688a3f27388f3d54fa6131d3d473c719a40f4c3786cc9d627e4 vs recomputed 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e ; SUMMARY_B states 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e which matches the shipped file
B5   FAIL        labels {'tail_branch': 'EARLY_EXIT_GUARD', 'body_0x7cfe1c': 'NEW_DESCRIPTOR_BUILD'} consistent with body; 14/15 structural claims hold; tail-reaching backward jumps=0
C1   PASS        CR=0 backtick=0 in all 4 files: ['cardA/result.txt', 'cardA/SUMMARY_A.md', 'cardB/result.txt', 'cardB/SUMMARY_B.md']
C2   PASS        no capstone import/Cs()/detail=True/md.detail and no subprocess/os.system/Popen/os.exec in either script (['cardA/evidence.py', 'cardB/evidence.py'])

totals: checks=12 PASS=9 FAIL=2 MISSING=0 UNSUPPORTED=1

== MINIMAL RECOMPUTE COMMANDS ==

  python3 _r302/audit/audit.py
  sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe _r302/cardA/result.txt \
            _r302/cardB/result.txt
  python3 -c "d=open('ra2bench/gamemd.exe','rb').read(); print(d[0x3cf76c:0x3cf771].hex(), d[0x3cf778:0x3cf77d].hex(), d[0x3cfdf5:0x3cfdfb].hex(), d[0x3cfe1c:0x3cfe21].hex(), d[0x3d0f45:0x3d0f53].hex())"
    .text has va==raw==0x1000, so raw offset = VA - 0x400000.
    expect: 3df8030000 a384c58700 3b1d908bb700 a1948bb700 558bec538b5d08565785db750eff
  python3 -c "import struct; d=open('ra2bench/gamemd.exe','rb').read(); b=d[0x3cfdfb:0x3cfdfd]; print(hex(0x7cfdfb+2+struct.unpack('<b',b[1:])[0]))"
    expect: 0x7cfe0f
  python3 -c "d=open('ra2bench/gamemd.exe','rb').read(); print(d[0x3cfe7e:0x3cfe82].hex())"
    expect: 3bc7894674 -> the [esi+0x10] store 894610 starts at 0x7cfe80, not 0x7cfe7e
  grep -c -F -e $'\t0x87c585' _r281_lead/insn.tsv    # expect 0
  grep -ci -F -e 'call	0x7cfe1d' _r281_lead/insn.tsv  # expect 0
  awk -F'\t' '$1=="7cf76c"||$1=="7cf778"||$1=="7cfdf5"||$1=="7cfdfb"||$1=="7cfe1c"{print}' _r281_lead/insn.tsv
  grep -c -F $'\r' _r302/cardA/result.txt _r302/cardB/result.txt \
        _r302/cardA/SUMMARY_A.md _r302/cardB/SUMMARY_B.md   # expect 0 0 0 0
  wc -l _r281_lead/insn.tsv     # expect 1392706

AUDIT_FINAL PARTIAL
