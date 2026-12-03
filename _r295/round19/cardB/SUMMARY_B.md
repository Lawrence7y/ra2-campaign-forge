# S295-R19-B SUMMARY — byte-claim adjudication

## AUDIT_VERDICT: MISQUOTED_BINARY

Both edited claims are **wrong** against the actual binary. The old forms (with trailing LF `\n`) match the bytes; the current R14_COMMON.md prose has silently dropped the LF from two quoted byte-string claims. Re-pinning C16 floors to the shrunken sizes is **not** a benign escape cleanup — it pins documentation that now misquotes the binary.

## Per-claim verdict

| Claim | VA | Binary C-string | trailing 0x0a before NUL | Verdict |
|---|---|---|---|---|
| §348 `push 0x81c320 "     Releasing %s\n"` → `"     Releasing %s"` | 0x81c320 | `'     Releasing %s\n'` (19 bytes incl. LF) | **YES** (offset 0x41c331 = 0x0a, NUL at 0x41c332) | OLD form (with LF) correct; edited form WRONG |
| §350 `push 0x840bdc "Main_Game\n"` → `"Main_Game"` | 0x6be04b push operand → string 0x840bdc | `'Main_Game\n'` (10 bytes incl. LF) | **YES** (offset 0x440be5 = 0x0a, NUL at 0x440be6) | OLD form (with LF) correct; edited form WRONG |

## Raw bytes with file offsets (PE mapping via pefile, ImageBase=0x400000)

- VA `0x81c320` → RVA `0x41c320` → section `.data` (readable, writable) → file offset `0x41c320`.
  - `0x41c320`: `20 20 20 20 20 52 65 6c 65 61 73 69 6e 67 20 25` (`     Releasing %`)
  - `0x41c330`: `73 0a 00 00 2a 2a 2a 2a 2a 20 53 77 61 70 70 69` (`s\n..***** Swappi`)
  - C-string bytes: `20 20 20 20 20 52 65 6c 65 61 73 69 6e 67 20 25 73 0a` = `'     Releasing %s\n'`. Terminator `00 00 2a 2a`.
- VA `0x6be04b` → RVA `0x2be04b` → section `.text` (readable, executable) → file offset `0x2be04b`.
- push operand string VA `0x840bdc` → `.data` → file offset `0x440bdc`.
  - `0x440bdc`: `4d 61 69 6e 5f 47 61 6d 65 0a 00 00 50 6c 61 79` (`Main_Game\n..Play`)
  - C-string bytes: `4d 61 69 6e 5f 47 61 6d 65 0a` = `'Main_Game\n'`. Terminator `00 00 50 6c`.

## Disassembly window (32 bytes @ 0x6be04b, capstone disasm_lite, no detail)

```
raw32: 68 dc 0b 84 00 e8 8b 88 d4 ff 83 c4 04 8d 95 8c fe ff ff 8b 4d e4 e8 5a ec dc ff eb 10 8b 55 ec
0x6be04b: push  0x840bdc      (68 dc 0b 84 00)
0x6be050: call  0x4068e0      (e8 8b 88 d4 ff)
0x6be055: add   esp, 4
0x6be058: lea   edx, [ebp-0x174]
0x6be05e: mov   ecx, [ebp-0x1c]
0x6be061: call  0x48ccc0
0x6be066: jmp   0x6be078
0x6be068: mov   edx, [ebp-0x14]
```

Push operand = `0x840bdc` → string `'Main_Game\n'` (LF present).

## Search hits (quoted forms, with section ids)

Current `lead/next_re_20261117_r14/R14_COMMON.md` (CR=1081):

| Pattern | Hits (line / section) | Quoted form in prose |
|---|---|---|
| `Releasing %s` | 19909 / §2.348 | `"     Releasing %s"` — **LF missing** |
| `Main_Game` | 19987 / §2.350; 19995 / §2.350 | `"Main_Game"` — **LF missing** (both sites) |
| `0x81c320` | 19909 / §2.348 | same line as above |
| `0x6be04b` | 19987 / §2.350; 19995 / §2.350 | same lines as above |

Baseline `R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak`:

| Pattern | Hits (line / section) | Quoted form in prose |
|---|---|---|
| `Releasing %s` | 19909 / §2.348 | `"     Releasing %s\n"` — LF present, **correct** |
| `Main_Game` | 19987 / §2.350; 19995 / §2.350 | `"Main_Game\n"` — LF present, **correct** (both sites) |
| `0x81c320` | 19909 / §2.348 | same line |
| `0x6be04b` | 19987 / §2.350; 19995 / §2.350 | same lines |

The current body quotes both strings consistently *with each other* (all 3 edited sites dropped LF), but all 3 are inconsistent with the binary.

## Recomputed body sizes (gate-exact replication of check_disc.py:1085-1097, independent of C16_FLOORS)

| Section | Baseline | Current | Δ | C16 floor | Below floor? |
|---|---|---|---|---|---|
| 348 | 13708 | **13706** | −2 | 13708 | yes (−2) |
| 350 | 12676 | **12664** | −12 | 12676 | yes (−12) |

## Literal `\n` escape-pair deletions (line-by-line diff, baseline → current)

- §348: **1 deletion line, 1 pair removed** — baseline line **19909** (`"     Releasing %s\n"` → `"     Releasing %s"`).
- §350: **4 deletion lines, 6 pairs removed** — baseline lines **19983** (−3, `Init Game\n`), **19985** (−1), **19987** (−1, `Main_Game\n`), **19995** (−1, `Main_Game\n`).

Net Δ exactly equals −2 bytes (§348) and −12 bytes (§350), accounting for the entire shrinkage.

## Control results

- Binary SHA256 matches expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`.
- **Positive control**: VA `0x81c320` maps to readable `.data`, first 8 bytes `20 20 20 20 20 52 65 6c` (whitespace + `Rel`) — **PASS**.
- **Negative control**: VA `0xdeadbeef` → `ValueError: RVA 0xde6dbeef not in any section` — **PASS**.
- Every cited VA resolved via PE mapping to a file offset re-read from raw bytes; no executable launch; no detail-mode whole-text disassembly.

## Implication for C16 re-pin

Because the shrunken bytes came from edits that *changed quoted byte-string claims* to disagree with the binary, re-pinning floors to 13706/12664 would bless a documentation regression. Correct action is to restore the `\n` in the three quoted strings (which returns sizes to the pinned floors) rather than re-pin. This card performed no edits, no re-pin, no gate changes.

## Artifacts

- script: `_r295/round19/cardB/evidence_b.py`
- raw output: `_r295/round19/cardB/result_b.txt`
- script SHA256: `9af224c96a44759d1cf773f6c12c09282af83ea0023494cb924f48475b99b0c2`
