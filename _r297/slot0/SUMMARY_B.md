# R297T Card B - SUMMARY_B

## Verdict

H2. Four slot0 entries are true function entries by the requested static criteria: each has a `push esi` prologue, a `ret`-bounded body, and one `c706` immediate-to-memory store at `dword ptr [esi]`. Two entries store a base-class vtable distinct from their own vtable (`0x49ee10`: `0x7e5c24` vs own `0x7e5bc4`; `0x49f040`: `0x7e5c04` vs own `0x7e5be4`), which is the expected vptr-install direction for a derived ctor or dtor. The other two entries store their own vtable (`0x49eff0`: `0x7e5c04`; `0x49efa0`: `0x7e5c24`) and do not demonstrate base-vtable installation. No runtime object identity, heap state, allocation success, or dynamic dispatch target is inferred.

## Exact counts

- TSV sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`, byte_count 41996367, LF 1392706, CR 0, rows 1392706.
- PE sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, byte_count 4825360, LF 11054, CR 29491, ImageBase `0x400000`.
- symbols.json sha256 `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`, byte_count 531890, LF 27643, CR 0.
- PE `.text`: VA `0x401000`-`0x7e038d`, raw `0x1000`-`0x3e1000`; `.rdata`: VA `0x7e1000`-`0x811074`, raw `0x3e1000`-`0x412000`.
- Streaming passes over TSV: 1; duplicate captured addresses: 0.
- BASE_VTABLE_INSTALL_ENTRY_COUNT 2: `0x49ee10`, `0x49f040`.
- OWN_VTABLE_ONLY_ENTRY_COUNT 2: `0x49eff0`, `0x49efa0`.
- ALL_FOUR_BASE_INSTALL no.
- result.txt sha256 `42e7c56f59b8a6218dc5241a36cd12fc57cc9b1699a8c1af1ff950855e7a3965`, LF 221, CR 0, backticks 0.
- evidence.py sha256 `7cd88a2b6dd213cd5e84fdaf60f48d081f3d7460beed328d2300beb5c1d6fdd2`.
- Embedded post-write footer: RESULT_SHA256 `327f9f49a46ff80da57591dd9aceaa54169f697876503c298edf0d07a448f149`, RESULT_LF 216, RESULT_CR 0, RESULT_BACKTICKS 0. Final result.txt sha256 above is the authoritative whole-file hash because the footer lines were appended after those counts were computed.

## Per-body prologue and store table

| slot0 | TSV first30 rows | ret-bounded end | body rows | push / mov-imm-mem / call / ret / jmp / c706 / c700 | vptr store | classification |
|---|---:|---|---:|---|---|---|
| `0x49ee10` | 30 | `0x49ee56` | 24 | 3 / 4 / 2 / 1 / 0 / 1 / 0 | `0x49ee16` `c706245c7e00` imm `0x7e5c24` | base vtable; own `0x7e5bc4` |
| `0x49f040` | 30 | `0x49f086` | 24 | 3 / 4 / 2 / 1 / 0 / 1 / 0 | `0x49f046` `c706045c7e00` imm `0x7e5c04` | base vtable; own `0x7e5be4` |
| `0x49eff0` | 30 | `0x49f036` | 24 | 3 / 4 / 2 / 1 / 0 / 1 / 0 | `0x49eff6` `c706045c7e00` imm `0x7e5c04` | own vtable |
| `0x49efa0` | 30 | `0x49efe6` | 24 | 3 / 4 / 2 / 1 / 0 / 1 / 0 | `0x49efa6` `c706245c7e00` imm `0x7e5c24` | own vtable |

All four vptr stores use `mov dword ptr [esi], imm` with `dest_form memory`. PE bytes match TSV bytes at all four slot0 entries and all four vptr stores; plus-one bytes differ at every checked anchor. LE32 immediates extracted from `c706` are exactly the four vtable addresses shown above.

## Controls

- Positive control `0x49ee10`: one base-vtable store `0x7e5c24` at `0x49ee16`; two calls to helper `0x7c8b3d` at `0x49ee28` and `0x49ee4b`.
- Helper calls in the other bodies: `0x49f040` at `0x49f058`, `0x49f07b`; `0x49eff0` at `0x49f008`, `0x49f02b`; `0x49efa0` at `0x49efb8`, `0x49efdb`.
- Fake token `0x7e5bc5`: whole-TSV operand-text refs 0, vptr store anchors 0, PE byte `ee`, plus-one byte `49`, differ yes.
- Plus-one body entries `0x49ee11`, `0x49f041`, `0x49eff1`, `0x49efa1`: each is `mov esi, ecx`, zero vptr store anchors, PE bytes `8bf1` match TSV, plus-one bytes `8b` and `f1` differ.
- Negative control: operand-text refs in whole TSV are 0 for `0x49ee10`, `0x49f040`, `0x49eff0`, and `0x49efa0`.

## Deliverables and turns

- `_r297/slot0/evidence.py`
- `_r297/slot0/result.txt`
- `_r297/slot0/SUMMARY_B.md`
- Requested 80 turns; actual 9 assistant turns before this summary (8 tool rounds plus this write). Evidence script elapsed 31.922 s; final verification at 2026-12-04T00:39:14Z. Start-to-summary elapsed approximately 3 min 43 s from 2026-12-04T00:35:31Z.
