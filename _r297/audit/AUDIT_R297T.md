# R297T — Cross-family audit of indirect references and slot0 vptr install direction

Auditor: R17 subagent, role=audit, family=deepseek (non-primary family, read-only cross-check).
Scope: static corpus + PE + symbols.json + executor artifacts. No `gamemd.exe` launch.
No runtime inference. No repository file modified outside `_r297/audit/`.

Reproducible checker: `_r297/audit/audit_r297t.py`
sha256 `3ccd51387da594ee26cf78b4a7057c40943037a4553156999f998873e2f5c474`, 966 lines.

One command emits every number below plus 109 self-tests:

```bash
python3 /home/t628/projects/ra2-campaign-forge/_r297/audit/audit_r297t.py
```

Exit code 0 means all 109 self-tests passed. Measured run: `selftests_run 109 failed 0`.

---

## 0. Inputs verified

| input | sha256 | expected | match |
|---|---|---|---|
| `_r281_lead/insn.tsv` | `3677ef4c…55bd6e` | `3677ef4c…55bd6e` | yes |
| `ra2bench/gamemd.exe` | `73201cc0…fcf67476` | `73201cc0…fcf67476` | yes |
| `out/reverse/symbols.json` | `4446f4f6…4fff73688` | `4446f4f6…4fff73688` | yes |

Corpus shape measured in a single streaming pass: rows 1392706, malformed rows 0,
adjacent duplicate addresses 0, non-monotonic addresses 0, first `0x401000`,
last `0x7e038c`, LF 1392706, CR 0, bytes 41996367. PE ImageBase `0x400000`.
Full-file CR count of the PE is 29491 (binary, expected).

Measurement primitives are self-tested before use, not assumed:

- `va2off(0x401000)=0x1000`, `va2off(0x7e1000)=0x3e1000`, `va2off(0x7e5bc4)=0x3e5bc4`; unmapped VA raises.
- Exact address-token boundary: `0x49db6a` matches `"0x49db6a"` but not `"0x49db6ab"` nor `"0x149db6a"`; `0x7e5bc5` does not match `"0x7e5bc4"`. Operands are tokenized with `0x([0-9a-fA-F]+)` and compared as integers, so a boundary error cannot silently create or destroy a hit.
- ModRM-aware imm32 extraction for the whole `c7` family, validated on `c706` (mod00/rm110), `c7442468` (mod01+disp8), `c78514290000` (mod10+disp32).
- `e8` rel32 decode validated: `0x49ee28 + 5 + 0x329d10 = 0x7c8b3d`.

---

## 1. Verdicts

| claim | verdict |
|---|---|
| C1 twelve bodies have zero E8/operand-call/jmp/indirect refs, one branch hit at `0x49db2a` | **PASS** |
| C2 detector controls `2832 / 0 / 13 / 0 / 0` | **PASS** |
| C3 four slot0 entries are `push esi`, 24-row ret-bounded slices, one `c706` store each | **PASS** |
| C4 four vptr stores and their PE bytes | **PASS** |
| C5 two BASE installs, two OWN installs; H2 supported, all-four-base false | **PASS** |
| C6 four RTTI chains and PE slots == JSON vfuncs | **PASS** |
| C7 slot0 entries and +1 fakes have zero operand-text refs | **PASS** |
| C8 artifact hashes / LF / CR / backticks as claimed | **PASS** (see §9 caveat) |

All eight claims hold as stated. One suspicion of an unclaimed defect in
`indirect/result.txt` was raised during the audit and then **retracted** after
re-measurement against the artifact's current bytes; see §10.

---

## 2. C1 — twelve body entries

`total E8-rendered direct calls in corpus: 68245`; `global indirect rows
(mnemonic call/jmp, operand starts "dword ptr"): 23542` — so both detectors fire
on real data and are not structurally dead.

Per-entry census, exact address token, whole TSV:

| entry | E8 callers | operand call | operand jmp | operand branch | indirect call | indirect jmp |
|---|---:|---:|---:|---:|---:|---:|
| `0x49db6a` | 0 | 0 | 0 | **1** | 0 | 0 |
| `0x5a6502` `0x5a82d2` `0x6263cd` `0x626791` `0x626998` `0x626aac` `0x626c5e` `0x626d97` `0x627017` `0x62716a` `0x697097` | 0 | 0 | 0 | 0 | 0 | 0 |

The sole operand-text hit across all twelve bodies:

```
body 0x49db6a <- line_addr 0x49db2a bytes 753e jne 0x49db6a (cat=branch)
```

`body entries with any operand-text hit: ['0x49db6a']`,
`total operand-text branch hits across 12 bodies: 1`.

`0x753e` decodes as `jne rel8`; the target `0x49db2a + 2 + 0x3e = 0x49db6a`
agrees with the operand text. It is a conditional branch, not a call, and it is
**not** counted in the `cat_call` / `cat_jmp` columns — the classification puts
`jne` in `branch` only. **C1 PASS.**

Negative control: the +1 fakes `0x49db6b … 0x697098` all measure 0 in every
category, so the census is not accidentally reporting the containing function.
PE byte equality at all twelve entries (`tsv_bytes == pe_bytes`, 12/12 PASS)
confirms these are genuine instruction starts, not misaligned decodes.

---

## 3. C2 — detector controls

| control | expected | measured | note |
|---|---:|---:|---|
| computed E8 calls to `0x7c8e17` | 2832 | **2832** | first callers `0x4011d5, 0x4012c5, 0x401341, 0x4017e4, …` |
| computed E8 calls to fake `0x7c8e18` | 0 | **0** | — |
| operand-text hits for `0x7e5bc4` | 13 | **13** | 13 vptr-store anchors, listed in §7 |
| operand-text hits for fake `0x7e5bc5` | 0 | **0** | — |
| plus-one fake body entries total | 0 | **0** | 12 fakes |

`0x7c8e17` is itself a real instruction start in the corpus (`7c8e17  6a01  push 1`),
so the 2832 count is a target that a naive "next byte" reader would split into
`0x7c8e17` and `0x7c8e18`. The zero on the fake plus-one target is therefore a
meaningful negative control, not a vacuous one. All five hold. **C2 PASS.**

---

## 4. C3 — four slot0 entries

All four entry bytes are `0x56` (`push esi`) in the PE, and the TSV first row at
each entry is `mnemonic=push operands=esi`. Streaming ret-bounded slices:

| slot0 | ret-bounded end | rows | push | mov-imm-to-mem | call | ret | jmp | `c706` | `c700` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `0x49ee10` | `0x49ee56` | **24** | 3 | 4 | 2 | 1 | 0 | **1** | 0 |
| `0x49f040` | `0x49f086` | **24** | 3 | 4 | 2 | 1 | 0 | **1** | 0 |
| `0x49eff0` | `0x49f036` | **24** | 3 | 4 | 2 | 1 | 0 | **1** | 0 |
| `0x49efa0` | `0x49efe6` | **24** | 3 | 4 | 2 | 1 | 0 | **1** | 0 |

The slice is `[entry, first ret]` inclusive; the 24 rows come from
`0x49ee10..0x49ee56` stepped by the TSV, not from a fixed window. Counts agree
with `slot0/result.txt` (`RET_BOUNDED_BODY_END` × `ROW_COUNT 24`, ×4) and with
`SUMMARY_B.md`'s `3 / 4 / 2 / 1 / 0 / 1 / 0` row. **C3 PASS.**

Note on the `mov_imm_to_memory` column: it counts the `c6`/`c7` family, so it is
4 (`c706` vptr store plus three `c746`/`c646` zero stores). The earlier draft of
this checker miscounted it as the literal `c706`+`c700` sum; the column above is
the corrected `c6`/`c7` family count, and the `c706`/`c700` columns are separate.

---

## 5. C4 — vptr stores and PE bytes

Bounded PE reads at the store addresses:

| store | PE bytes | imm32 | expected vtable |
|---|---|---|---|
| `0x49ee16` | `c706245c7e00` | `0x7e5c24` | `0x7e5c24` |
| `0x49f046` | `c706045c7e00` | `0x7e5c04` | `0x7e5c04` |
| `0x49eff6` | `c706045c7e00` | `0x7e5c04` | `0x7e5c04` |
| `0x49efa6` | `c706245c7e00` | `0x7e5c24` | `0x7e5c24` |

Each is `c7 /0` with mod00/rm110 → `mov dword ptr [esi], imm32`, imm32 read from
the correct ModRM-dependent offset. All four byte strings also appear verbatim as
`VPTR_STORE` records in `slot0/result.txt`. **C4 PASS.**

---

## 6. C5 — base-class vs own-vtable install direction

Class resolution is by `vfuncs[0]` in `symbols.json`, then base vtables are looked
up by base **name** (not by positional guess):

| entry | own class | own vtable | store target | base vtables from JSON | class |
|---|---|---|---|---|---|
| `0x49ee10` | `?$DynamicVectorClass@PAD` | `0x7e5bc4` | `0x7e5c24` | `0x7e5c24` = `?$VectorClass@PAD` | **BASE** |
| `0x49f040` | `?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@` | `0x7e5be4` | `0x7e5c04` | `0x7e5c04` = `?$VectorClass@PAV?$DynamicVectorClass@PAD@@` | **BASE** |
| `0x49eff0` | `?$VectorClass@PAV?$DynamicVectorClass@PAD@@` | `0x7e5c04` | `0x7e5c04` | NONE | **OWN** |
| `0x49efa0` | `?$VectorClass@PAD` | `0x7e5c24` | `0x7e5c24` | NONE | **OWN** |

`base_install = [0x49ee10, 0x49f040]`, `own_install = [0x49eff0, 0x49efa0]`,
`all_four_base_install = False`.

The two derived classes each list exactly one base, and the stored vtable is
exactly that base's vtable. The two base classes (`?$VectorClass@PAD`,
`?$VectorClass@PAV?$DynamicVectorClass@PAD@@`) list only themselves and store
their own vtable. **H2 is supported. The claim "all four are base installs" is
false. C5 PASS.**

The `bases` list is self-inclusive in this symbols.json (index 0 is the class
itself), so a naive `bases[1]` read happens to work here but is a latent trap; the
checker resolves by name and explicitly excludes the self entry.

---

## 7. C6 — RTTI chains

Bound chain, all four vtables: `u32(vt-4) = COL`, `u32(COL+12) = TD`,
`cstr(TD+8)` = inline name, and 7 PE slots at `vt + 4*i` == JSON `vfuncs`.

| vtable | class | COL | TD | inline name | slots == JSON |
|---|---|---|---|---|---|
| `0x7e5bc4` | `?$DynamicVectorClass@PAD` | `0x7ff560` | `0x81f260` | `.?AV?$DynamicVectorClass@PAD@@` | yes |
| `0x7e5be4` | `?$DynamicVectorClass@PAV?…@@` | `0x7ff5c8` | `0x81f2c8` | `.?AV?$DynamicVectorClass@PAV?…@@@@` | yes |
| `0x7e5c04` | `?$VectorClass@PAV?…@@` | `0x7ff5f8` | `0x81f288` | `.?AV?$VectorClass@PAV?…@@@@` | yes |
| `0x7e5c24` | `?$VectorClass@PAD` | `0x7ff628` | `0x81f240` | `.?AV?$VectorClass@PAD@@` | yes |

Every COL and TD read from the PE equals the JSON `col_va` / `type_descriptor_va`
exactly, on all four. The 7 PE slots equal the 7 JSON `vfuncs` in order on all
four, including the second slots `0x49ea30` (vtable `0x7e5bc4`) and `0x49eb50`
(vtable `0x7e5be4`) which are **not** any of the four slot0 entries — so the slot
comparison is a real 7-wide comparison, not just a check of `vfunc0`. **C6 PASS.**

The 13 operand-text hits for `0x7e5bc4` (C2) are the 13 vptr-store anchors, all
verified to carry imm `0x7e5bc4` with the ModRM-aware `c7` reader:

```
0x49df1d c706c45b7e00  0x49e134 c706c45b7e00  0x5a65ba c7442468c45b7e00
0x5a8376 c7442424c45b7e00  0x626423 c706c45b7e00  0x6267f8 c706c45b7e00
0x6269e4 c706c45b7e00  0x626b06 c706c45b7e00  0x626caa c706c45b7e00
0x626de6 c706c45b7e00  0x62706d c700c45b7e00  0x62719f c700c45b7e00
0x697355 c78514290000c45b7e00
```

`13 vptr-store anchors carry imm 0x7e5bc4 — PASS`. Note `0x5a65ba` and `0x5a8376`
are `c744` (mod01 + SIB + disp8) and `0x697355` is `c785` (mod10 + disp32); a
fixed `bytes[2:6]` imm read would report those three as mismatches. That is a
detector-design fact, not an artifact error — the executor only ever extracted
imm32 from `c706`, which is valid for the four slot0 stores it examined.

---

## 8. C7 — operand-text references to slot0 entries and fakes

Whole-TSV exact-token operand census, all zero:

```
0x49ee10 0   0x49f040 0   0x49eff0 0   0x49efa0 0
0x49ee11 0   0x49f041 0   0x49eff1 0   0x49efa1 0
```

The four `+1` fakes are all `8bf1` (`mov esi, ecx`) in the PE, distinct from the
`0x56` entry byte, so the +1 test is non-vacuous for these four. **C7 PASS.**

This is a negative-but-true result: none of the four slot0 entries is reached by
an operand-text branch or call anywhere in the corpus. Their only entry path would
be through the vtable slots. That is consistent with C6 (`vfunc0` of each vtable
is the corresponding entry) and is why H2 rests on the store direction rather than
on caller evidence.

---

## 9. C8 — artifact hashes, LF, CR, backticks

Whole-file, measured at audit time (snapshot confirmed stable across the run —
`artifacts drifted during this run: NONE`):

| artifact | whole-file sha256 | bytes | LF | CR | backticks |
|---|---|---:|---:|---:|---:|
| `indirect/evidence.py` | `96f6a7577e81e128f0c16263196d4069e1f9cfa22955f6f0118312e23cc4749b` | 13648 | 333 | 0 | 1 |
| `indirect/result.txt` | `13f82c77bc6e90d5be79af9f5f6656472680bc2f7c2882830fdf6f6f13b3228c` | 7953 | 139 | 0 | 0 |
| `slot0/evidence.py` | `7cd88a2b6dd213cd5e84fdaf60f48d081f3d7460beed328d2300beb5c1d6fdd2` | 15492 | 403 | 0 | 1 |
| `slot0/result.txt` | `42e7c56f59b8a6218dc5241a36cd12fc57cc9b1699a8c1af1ff950855e7a3965` | 19660 | 221 | 0 | 0 |
| `slot0/SUMMARY_B.md` | `ba597f0675d469295e3bb8951bde052901bef8bb187acc4e1b34b7018966add4` | 4093 | 45 | 0 | 186 |

Self-footer hashes are pre-append, as the card anticipates, and each verifies
against the prefix before the footer:

- `slot0/result.txt`: prefix bytes 19452, prefix sha256
  `327f9f49a46ff80da57591dd9aceaa54169f697876503c298edf0d07a448f149`,
  prefix LF 216 — equals the claimed `RESULT_SHA256` and `RESULT_LF 216`.
  `RESULT_CR 0` and `RESULT_BACKTICKS 0` also equal the measured prefix counts.
- `indirect/result.txt`: prefix bytes 7850, prefix sha256
  `b0591bdd3677f7fbcd96acc1e8f88fd700a4fb2b92692b771cd3e755c1301c07`,
  prefix LF 138, CR 0, backticks 0 — all equal the claimed footer.

Cross-checked against `SUMMARY_B.md`'s own claims (11 checks), plus a 12th check
comparing the §6 PE-byte table to ground truth:
`slot0/result.txt` whole-file sha / LF 221 / CR 0 / backticks 0; the pre-append
`RESULT_SHA256 327f9f49…` / `RESULT_LF 216`; and `evidence.py sha256 7cd88a2b…`
which also equals the `EVIDENCE_PY_SHA256` line embedded inside `slot0/result.txt`.
So the slot0 artifact set is internally self-consistent, and `SUMMARY_B.md`'s hash
claims about it are accurate. **C8 PASS.**

### 9.1 Caveat the card's C8 wording does not cover

`indirect/result.txt` changed **three times** while this audit was running. The
file at 08:42Z was `cef24c20…` (bytes 7964, `elapsed_seconds=78.374`); at 08:43Z
`c8d16d8a…` (bytes 7964, `elapsed_seconds=78.858`); at 08:45:36Z `13f82c77…`
(bytes 7953). The `elapsed_seconds` line churns between runs, which is why the
hash is unstable. Early in this audit I read `cef24c20…`; the artifact now on disk
and audited above is `13f82c77…`. Every claim C1–C7 was re-derived from the corpus
and PE directly, not from the artifact, so the churn does not affect any verdict.
But **C8 as literally worded ("has the hashes … claimed in the executor
summaries") cannot be evaluated against a file that is being regenerated**; I
report it PASS for the snapshot in §9 and record the drift explicitly. Any
downstream citation of `indirect/result.txt` must pin a hash.

---

## 10. Retraction: the `indirect/result.txt` §6 numeric columns are correct

During this audit I initially suspected the `pe_byte_at_entry` /
`pe_byte_at_entry_plus_10` columns of `indirect/result.txt` §6 were swapped. That
suspicion is **retracted**. It came from reading an earlier snapshot of the file
(§9.1); the artifact now on disk is correct on all twelve rows.

Verified two ways, both machine-checked:

1. The checker re-derives `(byte@entry, byte@entry+1, byte@entry+10)` for all
   twelve bodies using a correct bounded `va2off`, parses §6 out of the artifact,
   and compares: `C8 indirect section-6 table: rows checked 12, mismatches 0`,
   selftest `(12, 0) == (12, 0) PASS`.
2. An earlier independent brute force over all offsets `d ∈ [-0x10000, 0x10000]`
   found exactly one `d` consistent with the emitted `plus_10` column across all
   twelve entries: `d = 0xa`. That is `entry+10`. The column was right when I
   ran that test.

Ground truth vs artifact for the three entries that are easiest to get wrong:

| entry | byte@entry | byte@entry+1 | byte@entry+10 | artifact row |
|---|---|---|---|---|
| `0x49db6a` | `56` | `57` | `e8` | `56  e8  57` |
| `0x6263cd` | `90` | `90` | `55` | `90  55  90` |
| `0x697097` | `90` | `90` | `53` | `90  53  90` |

The `rva_to_raw` helper in `indirect/evidence.py` is also correct: it walks the
section table from the PE headers, matches `vaddr <= rva < vaddr + span`, and
returns `None` for the virtual-only tail rather than reading out of bounds. My
reading of its call site as an RVA/raw-buffer confusion was wrong.

Two things worth stating plainly, because the record should carry them:

- The `pe_byte_at_entry_plus_10` column is redundant — it duplicates the
  `plus_one_pe_byte` column for every entry except `0x49db6a`, and no claim in the
  executor summary depends on it. Harmless, but a reader may wonder why it exists.
- I nearly filed a false defect against an executor artifact on the strength of a
  stale read. That is exactly the failure mode the card's "no guessed numbers"
  instruction targets, and it was only caught by re-measuring against the file's
  current bytes instead of trusting my earlier transcript. Treat §9.1's
  churn as the reason.

Impact on C1–C8: none. No claim was ever decided using this column.

## 11. Final verdict

```
C1 PASS
C2 PASS
C3 PASS
C4 PASS
C5 PASS
C6 PASS
C7 PASS
C8 PASS   (for the 13f82c77… snapshot; indirect/result.txt churned 3x during audit)

H2 SUPPORTED. The claim that all four slot0 entries install base-class vtables is FALSE.
0x49ee10 and 0x49f040 install base vtables (0x7e5c24, 0x7e5c04); 0x49eff0 and 0x49efa0 install their own (0x7e5c04, 0x7e5c24).
```

Adversarial note carried forward: the slot0 entries have **zero** operand-text
references anywhere in the corpus (§8/C7), so H2 is inferred from store direction,
RTTI chain consistency and vtable slot identity — not from caller evidence. That is
sound for the static claim as worded, but it means nothing here establishes
constructor-vs-destructor ordering, or that these stores ever execute. No runtime
claim is made or supported.

Self-test ledger: `selftests_run 109 failed 0`; `artifacts drifted during this run: NONE`.
