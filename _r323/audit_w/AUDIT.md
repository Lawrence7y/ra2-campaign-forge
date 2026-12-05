# R323W AUDIT: independent cross-check of card W_A and W_B

Role: audit. Family: hy4. Read-only cross-check. No gamemd.exe launch. No executor script executed or modified. Static TSV streaming only, with a bounded four-row provenance window and a bounded 12-row call-context ring; full .text was never opened with detail.

## Audited files and sha256

Corpus raw TSV: _r281_lead/insn.tsv
sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e

_r323/cardW_A/evidence.py
sha256 dc01833b6b782111e7755b1974e1500c1b947e91ca7558812d7a80f2704688f7
_r323/cardW_A/result.txt
sha256 732dc8c42adfa09be43b1893544667594460ad8e9df5d747b62d872f4fb8711e
_r323/cardW_A/SUMMARY_W_A.md
sha256 8bbb3ce969c5b73d7b5a6ccc87365e1e2718aa1407f1a91548aab824beafb125
_r323/cardW_B/evidence.py
sha256 46cb018aae22be711967cd6526962b4656f5d25b70034c661055571809bc984e
_r323/cardW_B/result.txt
sha256 028f2425b16855b916cf035686a9184613d34b3b5861d7756811089430e3c1c0
_r323/cardW_B/SUMMARY_W_B.md
sha256 cdfb554b0ba95c7e98fb039126828dd9f629a73b0b7aaf8b7beceac41719fea5

## Claim verdicts

A1 AGREE. W_A result.txt:10-12 reports 27347 indirect call/jmp rows split into 26531 call and 816 jmp; 26531 + 816 = 27347. Independent streaming over insn.tsv reproduced exactly 1392706 parsed rows, 0 unparsed, classes direct_hex 83249 / mem_reg 19335 / mem_abs 4212 / bare 3800, indirect total 27347 (call 26531, jmp 816). W_A result.txt:9 and SUMMARY_W_A.md:5 match the reproduced class counts.

A2 AGREE. W_A result.txt:21-22,31-32 reports zero nearest-write literal bindings to 0x665fe8 or 0x66607d and zero indirect instruction bytes containing either little-endian literal. Independent scan with the same bounded nearest-write semantics reproduced zero bindings to either peer, zero raw LE peer literals inside indirect rows, and zero LE peer literals in the full PE bytes. W_A result.txt:13 and SUMMARY_W_A.md:4 confirm the rep-prefixed call at 0x556519 is included; raw TSV row 556519 f3ff9090909090 call dword ptr [eax - 0x6f6f6f70] was reproduced as an indirect row. W_A result.txt:26-27 reports one key-token row, 0x6cc0fc; raw TSV row 6cc0fc ff2485a4c16c00 jmp dword ptr [eax*4 + 0x6cc1a4] contains only token 0x6cc and neither peer token, so it does not contradict the zero-peer finding.

A3 AGREE. W_A result.txt:35-37 reports zero indirect rows in strict parent body 0x665647..0x667a26, with zero bindings by peer literal and zero by 0x7e4dd8 provenance. Independent scan reproduced indirect rows 0, literal bindings 0, vtable bindings 0 in that exact address range. The 0x7e4dd8 stores inside the body write [esi+disp] memory and therefore do not enter the register-provenance chain of an indirect control-flow row.

A4 AGREE. W_B result.txt:5-6 reports exactly 55 stores of immediate 0x7e4dd8 in the strict body, 55 distinct displacements, base counts esi 54 / ebp 1, and forms mod=10 disp32 54 / mod=01 disp8 1. Independent streaming reproduced 55 real stores, 55 distinct displacements, esi 54 / ebp 1, form split 54 / 1, plus zero fake-immediate 0x7e4dd9 stores. W_B result.txt:20-21 records 0x665ff9 disp 0x6cc and 0x66608e disp 0x734; raw TSV rows 665ff9 c786cc060000d84d7e00 and 66608e c78634070000d84d7e00 confirm both the addresses and displacements.

A5 AGREE. W_B result.txt:67-71 reports call-to-slot byte distances sorted 11, 17 x9, 18 x3, 25 x40, 40, min 11, max 40, median 25.0, with 54 stores having a 0x477be0 call within 12 rows and 1 without. Independent scan reproduced the exact sorted list, multiplicities, min, max, median, and a 54 / 1 split. Raw TSV and the card context both show store 0x665ff9 preceded by call 0x477be0 at 0x665fe8 (2 rows back, 17 bytes) and store 0x66608e preceded by call 0x477be0 at 0x66607d (2 rows back, 17 bytes), with no intervening different 0x477be0 call. Raw TSV additionally shows store 0x66713f preceded by call 0x477db0 at 0x66713a and store 0x667162 preceded by call 0x477db0 at 0x66715d, both immediately adjacent. W_B result.txt:63-64 lists 0x66713f with ctor_back 40B / rows_back 7 and 0x667162 with ctor_back none / rows_back none, so when searching only 0x477be0 the card did miss these two alternate-constructor sites as such. This is a scope limitation of the search, not a numerical error in the reported 0x477be0 statistics; the raw rows are at TSV addresses 0x66713a, 0x66713f, 0x66715d and 0x667162.

A6 AGREE. The six output files are listed above with their sha256. Independent byte counts give CR 0 and backtick 0 for all six. W_A result.txt:52-55 reports fake-peer bindings 0 / 0, synthetic positive control PASS, and all controls PASS; W_A SUMMARY_W_A.md:14 agrees. Independent recheck reproduced fake bindings 0 / 0 and the synthetic dword ptr [0x665fe8] case classified as mem_abs, hence PASS. W_B result.txt:114-116 reports fake immediate 0x7e4dd9 count 0, positive parser PASS, and lf_only PASS with cr 0 and backtick 0; independent recheck reproduced fake store count 0, presence of a 0x665ff9 store, and zero CR and backtick bytes in all six files.

## Verdict summary

AGREE: 6. DISAGREE: 0. UNSUPPORTED: 0.

Note for the lead: A5 is AGREE on every number the card reports, but the card searched only 0x477be0; raw TSV evidence confirms two additional 0x477db0 constructor sites at 0x66713a and 0x66715d feeding stores 0x66713f and 0x667162. If the lead intends the store set to cover all constructor variants, W_B undercounts alternate-constructor associations by two.
