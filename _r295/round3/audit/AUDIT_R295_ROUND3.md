# R295 round3 — cross-family audit of cards A and B

- Auditor: R17 audit subagent (family = deepseek, provider = magpie-anthropic, model = `work/cn:deepseek-v4.1-flash`)
- Mode: read-only. No `gamemd.exe` launch, no injection, no capstone, no writes outside `_r295/round3/audit/`.
- Date: 2026-12-03
- Harness: `_r295/round3/audit/audit.py` → `_r295/round3/audit/audit.txt` (113 lines, LF-only, 0 CR, ends `DONE-AUDIT R295-ROUND3`)

## Verdict

**8 / 8 claims PASS, 0 REFUTED. 7 / 7 self-tests PASS.**

| Claim | Result | Key measured value |
|---|---|---|
| A1 | PASS | PE/corpus sha256 + 1392706 lines match; 4 scripts/stdout files exist, LF-only, 0 CR |
| A2 | PASS | 1 line @ `0x5c1530` = `c70650e37e00`; PE dword[0] @ `0x7ee350` = `0x005c5990` |
| A3 | PASS | 1 line @ `0x7ac571` = `ff16`; 80-line window: 0× `0x7ee350`, 0× E8→`0x5c1470` |
| A4 | PASS | `0x12345678`: 0 corpus lines, 0 PE dwords (aligned **and** unaligned); `0x7ee354`: 0 refs |
| B1 | PASS | 6 E8 edges → `0x5d7590`, 0 E9; all 6 decoded targets present at `0x5d7590` |
| B2 | PASS | deltas = 44, 44, 44, 44, 44 (`0x2c`) |
| B3 | PASS | 30 bytes, 8 instructions, PE ≡ corpus at file offset `0x1d7590`; `0x5d7591` has 0 edges |
| B4 | PASS | cluster count = **1**, start `0x5d7cd7` for all six; matches card B text |
| B5 | PASS | both txt end with DONE + H verdict; both SUMMARY files exist and are non-empty |

Corpus totals confirmed independently: 68,245 E8 edges and 3,293 E9 edges over 1,392,706 lines.

## Integrity inputs

```
PE        ra2bench/gamemd.exe      4,825,360 B  sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
                                                md5    4f37486e5b0dbe2ae5f45aeee0f98367
CORPUS    _r281_lead/insn.tsv     41,996,367 B  sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
                                                1,392,706 lines
ImageBase 0x400000
.text     rva 0x1000  vs 0x3df38d  raw 0x1000/0x3e0000   → VA−ImageBase == file offset for .text
.rdata    rva 0x3e1000 vs 0x30074  raw 0x3e1000/0x31000  → VA−ImageBase == file offset for .rdata
```

Both section deltas are zero, so `va2off(v) = v - 0x400000` is exact for every address used here. This was verified from the section table, not assumed.

## Per-claim evidence

### A1 — integrity and file hygiene
- PE sha256 and corpus sha256 both match the claim string byte-for-byte; corpus line count exactly 1,392,706.
- All four deliverable files exist, are non-empty and contain **zero** `\r` bytes:
  `cardA.py` 14,893 B/349 L, `cardA.txt` 7,046 B/133 L, `cardB.py` 12,140 B/277 L, `cardB.txt` 11,431 B/137 L.

**Timing caveat (recorded, does not change the verdict).** At 16:44:25 `cardA.txt` was 6,469 B and later observed at 503 B / 5 lines with no DONE line — card A was still being written while this audit started. The final snapshot used for A1/B5 was taken after card A's write completed (`cardA.txt` mtime 16:46:43, `SUMMARY_A.md` 16:46:49); the audit re-read every deliverable at the end of the run and reported `changed_during_audit=False` for all six. A reproduced run against a still-in-progress `cardA.txt` will correctly show B5 REFUTED — the verdict is a property of the file state, not of the audit.

### A2 — sole immediate store of `0x7ee350`
- Exactly one corpus line at `0x5c1530` (line 630477): `c70650e37e00  mov dword ptr [esi], 0x7ee350`.
- PE `0x7ee350` → file offset `0x3ee350`; 24 dwords read; `dword[0] = 0x005c5990`.
- First four slots: `0x005c5990, 0x005c55f0, 0x005c5770, 0x005c50d0` — a plausible vtable-shaped array, no zero slot.

### A3 — call site at `0x7ac571` has no local provenance
- Exactly one line at `0x7ac571` (line 1313947): `ff16  call dword ptr [esi]`.
- 80-line window = corpus lines 1313868..1313947: literal `7ee350` appears **0** times; direct E8 to `0x5c1470` appears **0** times. Corpus-wide there is exactly 1 such edge (`0x5d82e1`, confirmed by `objdump` too).

### A4 — fabrication controls
- `0x12345678`: 0 corpus lines. Little-endian `12 34 56 78` appears **0** times at 4-byte-aligned PE offsets and 0 times unaligned — i.e. it is not present at all, which is the intended negative control.
- `0x7ee354`: 0 corpus lines and 0 lines containing the literal anywhere, so 0 immediate-store lines.

### B1 — direct edge census to `0x5d7590`
6 E8 edges, 0 E9 edges, at lines 666034 / 666043 / 666052 / 666061 / 666070 / 666079. Every rel32 decodes exactly to `0x5d7590`, and `0x5d7590` exists as an exact VA at line 665507. Independently confirmed with `i686-w64-mingw32-objdump` (a different decoder than the corpus producer):

```
  5d7d5a: e8 31 f8 ff ff   call 0x5d7590
  5d7d86: e8 05 f8 ff ff   call 0x5d7590
  5d7db2: e8 d9 f7 ff ff   call 0x5d7590
  5d7dde: e8 ad f7 ff ff   call 0x5d7590
  5d7e0a: e8 81 f7 ff ff   call 0x5d7590
  5d7e36: e8 55 f7 ff ff   call 0x5d7590
```

### B2 — constant stride
`0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36` → all five deltas = **0x2c (44)**.

### B3 — PE bytes ≡ corpus bytes
PE file offset `0x1d7590`, 8 instructions = 30 bytes, byte-identical:

```
corpus 81ec1401000053568bf18954246c68180a83008d8c24b400000089742468
PE     81ec1401000053568bf18954246c68180a83008d8c24b400000089742468
```

Instructions: `sub esp,0x114` / `push ebx` / `push esi` / `mov esi,ecx` / `mov [esp+0x6c],edx` / `push 0x830a18` / `lea ecx,[esp+0xb4]` / `mov [esp+0x68],esi`. Fabricated `0x5d7591` (mid-instruction) has 0 corpus lines and 0 decoded E8/E9 edges touching it.

### B4 — cluster count and function start
Ret-boundary rule (nearest preceding `c3` / `5b c3` / `5f c3` / `c9 c3`) yields, for every caller, the same boundary `0x5d7cd6` (`c3`, line 665987) and therefore the same start `0x5d7cd7` (line 665988).

- **Cluster count = 1**; ends at `0x5d7e49` (`c3`, line 666085).
- Two independent robustness re-runs of the rule agree: (a) adding `ret imm16 (c2xxxx)` to the terminator set, (b) skipping `90`/`cc` padding to the first real instruction (`0x5d7ce0`). Cluster count is 1 under all three readings.
- There are **0** ret-like instructions between the boundary and the last caller, so no ambiguity in the window.
- Card B's own text reports `function start=0x5d7cd7`, `cluster_count=1`, `0x5d7cd6`, `0x5d7e49`, and `deltas=0x2c,...`; `SUMMARY_B.md` reports `cluster count = **1**` and `44, 44, 44, 44, 44`. **No divergence → B4 PASS.**

**Substantive nuance for the lead (does not refute B4, but weakens H1's wording).** `0x5d7cd7` is the first byte after the `ret`, and that byte is `90` (`nop`); in fact `0x5d7cd7..0x5d7cdf` are all `nop` padding, and the real prologue starts at `0x5d7ce0`. So "all six callers share enclosing function start `0x5d7cd7`" is literally true under card B's rule but is only true **because both sides of the padding are one contiguous region**; the six calls are inside the single body that runs `0x5d7ce0` → `0x5d7e49`. Cluster count 1 and H1 stand; the reported "function start" label is off by 9 bytes of padding. Also note the six calls are a **44-byte-stride unrolled sequence**, not six semantically distinct call sites — card B says this explicitly and its H1 phrasing accommodates it, but downstream consumers should not read "one enclosing function" as "one semantic decision point".

### B5 — deliverable completeness
`cardA.txt` ends `DONE-A H2` and contains an explicit `Verdict: H2`; `cardB.txt` ends `DONE-B VERDICT=H1` and contains an explicit `VERDICT: H1` line. `SUMMARY_A.md` (2,407 B) and `SUMMARY_B.md` (3,270 B) both exist, non-empty, LF-only.

## Self-tests

| ID | Type | Assertion | Result |
|---|---|---|---|
| P1 | positive | PE@`0x1d7590` = `81ec14010000` and corpus first 6 bytes agree | PASS |
| P2 | positive | known caller `0x5d7d5a` decodes to `0x5d7590` | PASS |
| P3 | positive | PE dword[0] at `0x7ee350` = `0x005c5990` | PASS |
| N1 | negative | `0x12345678`: 0 corpus lines, 0 aligned PE dwords | PASS |
| N2 | negative | `0x7ee354`: 0 corpus references | PASS |
| N3 | negative | 0 E9 edges to `0x5d7590`; 0 edges at `0x5d7591` | PASS |
| N4 | negative | 80-line window before `0x7ac571`: no `0x7ee350`, no E8→`0x5c1470` | PASS |

## Method and resource discipline

- One PE read (4.8 MB) and one streaming corpus pass; both crossed for the whole run. No `capstone` import at all, therefore no `md.disasm(detail=True)` risk.
- No background jobs; every run was wrapped in `timeout 300`. Post-run `pgrep -af 'python3 _r295/round3/audit'` = no match (no orphans).
- The only writes were `_r295/round3/audit/audit.py`, `audit.txt`, and this file. No card directory, ledger, lock, or status board was touched.

## Reproduce (minimum commands)

```bash
cd /home/t628/projects/ra2-campaign-forge
sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv
wc -l _r281_lead/insn.tsv
awk -F'\t' '$1=="5c1530" || $1=="7ac571" || $1=="5d7590"' _r281_lead/insn.tsv
grep -c 7ee354 _r281_lead/insn.tsv          # expected 0
i686-w64-mingw32-objdump -d --start-address=0x5d7d00 --stop-address=0x5d7e60 ra2bench/gamemd.exe | grep -c 'call   0x5d7590'   # expected 6
python3 _r295/round3/audit/audit.py | tail -12
```

## Artifacts

- `_r295/round3/audit/audit.py` — single-run, read-only verifier (sha256 `d235cb66106fd0b242519f6fbce910229fd7d0d48feb6de31aaaba82e7888771`)
- `_r295/round3/audit/audit.txt` — full stdout, 113 lines, LF-only, sha256 `754a2eb99c2e174d1d32bf15000e966a659e2940ec9f6eefab93763b6542c221`

DONE
