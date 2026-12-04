# R297T Card A Summary - indirect references to 12 vptr-store bodies

## Verdict

**H2**. Across the 12 body entries, decoded corpus evidence shows zero exact E8 calls, zero operand-text call rows, zero operand-text jmp rows, zero indirect call rows, and zero indirect jmp rows. All controls passed. The sole operand-text hit is one `jne` branch to `0x49db6a`, reported separately and not counted as a call.

No runtime object identity, heap state, allocation success, or dynamic dispatch target is inferred.

## Corpus and PE hashes

- TSV: `/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv`
  - sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` (expected, match)
  - bytes 41996367, LF 1392706, CR 0, decoded rows 1392706 (expected, match), malformed rows 0
- PE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
  - sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected, match)
  - bytes 4825360, LF 11054, CR 29491, ImageBase 0x400000
- Result: `/home/t628/projects/ra2-campaign-forge/_r297/indirect/result.txt`
  - appended self-hash line: sha256 `b0591bdd3677f7fbcd96acc1e8f88fd700a4fb2b92692b771cd3e755c1301c07`, LF 138, CR 0, backticks 0
  - final whole-file sha256 after append: `13f82c77bc6e90d5be79af9f5f6656472680bc2f7c2882830fdf6f6f13b3228c`, final bytes 7953, LF 139, CR 0, backticks 0

## Positive controls

- Exact E8 computed-target calls to `0x7c8e17`: 2832, expected >= 2832, pass.
- Exact E8 calls to fake `0x7c8e18`: 0, expected 0, pass.
- Operand-text hits for `0x7e5bc4`: 13, expected 13, pass.
- Operand-text hits for fake `0x7e5bc5`: 0, expected 0, pass.
- Indirect-row positive control: present. Rows with mnemonic starting call/jmp and operand beginning `dword ptr`: 23542; first ten emitted in `result.txt`.
- Known indirect target `0x7e127c`: 6 operand-only text hits (5 call, 1 jmp).
- Negative control: 12 fake plus-one entries have 0 operand-text references and 0 call/jmp references, pass.

## Body and anchor verification

All 12 body entries have exactly one TSV row at the entry: `49db6a` starts `push esi` (56); the other 11 start `nop` (90). All 13 store anchors are exact `mov` rows storing `0x7e5bc4` and map to one of the 12 bodies: `49df1d` and `49e134` to `49db6a`; `5a65ba` to `5a6502`; `5a8376` to `5a82d2`; `626423` to `6263cd`; `6267f8` to `626791`; `6269e4` to `626998`; `626b06` to `626aac`; `626caa` to `626c5e`; `626de6` to `626d97`; `62706d` to `627017`; `62719f` to `62716a`; `697355` to `697097`. Anchors total 13, ok 13.

## Per-body table

| entry | E8 exact | op call | op jmp | op branch | ind call | ind jmp | total op hits |
|---|---:|---:|---:|---:|---:|---:|---:|
| 49db6a | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| 5a6502 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 5a82d2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 6263cd | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 626791 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 626998 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 626aac | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 626c5e | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 626d97 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 627017 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 62716a | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 697097 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Sole operand-text hit: TSV line 223309, address `0x49db2a`, bytes `753e`, mnemonic `jne`, operands `0x49db6a`, category `branch`. This is a control-flow reference, not a call.

All 12 fake plus-one entries have zero across every census column.

## PE byte verification

All 12 PE entry bytes match the first instruction bytes from TSV. The plus-one byte differs only at `49db6a` (`56` -> `57`). The other 11 entries begin with repeated `0x90` NOP padding, so their plus-one byte is also `0x90` and cannot differ; this is emitted explicitly in `result.txt` rather than being hidden or treated as a failed match. Section-aware bounded PE reads were used for all byte checks.

## Turn report

Requested budget 80 turns; actual assistant tool rounds: 15. Elapsed evidence-script time 78.864 s; full wall time was not instrumented.
