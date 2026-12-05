# R323V Card A - Summary (verdict H3)

## Verdict

H3: zero decoded operand references, zero direct E8 callers, zero statically resolvable indirect call/jmp sites, and zero raw LE32 literal occurrences of 0x665fe8 or 0x66607d outside the two self rows. The corpus bounds no incoming route to either peer and cannot split them.

## Exact counts

- Corpus decoded rows: 1392706 (hash match yes; unparsed rows 0)
- Operand references to either target outside self rows: 0
- Self rows: 2 (0x665fe8 and 0x66607d, both call 0x477be0)
- Direct E8 rows with target equal to either peer: 0 (confirms R323U)
- Register-indirect call/jmp rows in the whole corpus: 27347
- Register-indirect call/jmp rows in the near window [0x663fe8, 0x66807d]: 9 (all 9 emitted; sample cap 40 not reached)
- Indirect sites statically resolved to either target: 0
- Indirect sites both statically resolved and in a strict ret body with a distinguishing flag: 0
- Strict ret bodies with any distinguishing flag (write 0x6cc, write 0x734, call 0x477be0) among the 9 near sites: 0
- Raw LE32 literal 0x665fe8 (e85f6600): 0 occurrences in the PE file
- Raw LE32 literal 0x66607d (7d606600): 0 occurrences in the PE file
- Symbols.json VA fields scanned: 16100; VA-equal matches for either peer or either parent-slot store: 0

## PE anchors (64-byte)

- 0x665fe8 / RVA 0x265fe8:
  e8f31be1ff89bee0060000899edc060000c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089
- 0x66607d / RVA 0x26607d:
  e85e1be1ff89be48070000899e44070000c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c78664070000000008
- Parent-slot store 0x665ff9 / RVA 0x265ff9:
  c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089ae0007000089ae0407000089ae08070000
- Parent-slot store 0x66608e / RVA 0x26608e:
  c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c7866407000000000840b80000f03f899e6807000089866c0700

Parent-slot TSV confirmations:
- 0x665ff9: c786cc060000d84d7e00 mov dword ptr [esi + 0x6cc], 0x7e4dd8
- 0x66608e: c78634070000d84d7e00 mov dword ptr [esi + 0x734], 0x7e4dd8

## Controls

Positive:
- corpus SHA256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (yes)
- PE SHA256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (yes)
- symbols SHA256 = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (yes)
- row count 1392706 exact (yes)
- exact rows present at 0x665fe8, 0x66607d, 0x665ff9, 0x66608e (yes)
- PE anchor at 0x665fe8 matches TSV bytes (yes)
- self rows are exactly the two target addresses (yes)

Negative:
- fake address 0x665fe9 rows: 0
- fake address 0x66607e rows: 0
- direct E8 callers to either target: 0

## Hashes of emitted files

- evidence.py: sha256 56583851ffc856fb9ccbb2682e0fa51e5f25cf0ed72b25bf30ddb2c051de24da
- result.txt: sha256 9c3e59e53730d897a20619cd8962af44d887451c16831050a32ef46b6835c0c8
- both files: LF only, 0 CR, 0 backticks

## Turn count

Requested budget 80 turns. Actual turns used by this executor: 12 (including exploration, script creation, three reruns to fix controls, diagnosis, and final summary). Delivered well under budget because the once-only evidence command emitted every required fact in one pass.
