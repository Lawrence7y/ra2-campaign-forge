# AUDIT — R295 round-two cross-family audit

- **Auditor**: R17 subagent, role=audit, family=deepseek, provider=magpie-anthropic, model=work/cn:deepseek-v4.1-flash
- **Mode**: read-only. No `gamemd.exe` launch, no injection, no writes to R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE, no modification of `_r295/round2/a|b`.
- **Deliverables audited**: `_r295/round2/a/cardA.{py,txt}`, `_r295/round2/b/cardB.{py,txt}`
- **Evidence produced**: `_r295/round2/audit/{audit.py,audit.txt,AUDIT_R295_ROUND2.md}`
- **Method**: PE parsed with `pefile` for section map; PE bytes read directly at file offsets. Corpus consumed in one streaming pass with a strict operand grammar — **no capstone, no `md.detail=True`, no whole-`.text` disassembly**, so the OOM constraint is met by construction.

## Verdict

**10/10 claims reproduce numerically. 1 of them (B5) carries a mislabeled quantity.**

| Claim | Verdict | Measured |
|---|---|---|
| A1 | PASS | PE `73201cc0…7476`, corpus `3677ef4c…bd6e`, 1392706 lines |
| A2 | PASS | slot0 = `0x005c5990`; write `c70650e37e00` @0x5c1530 = `mov [esi], 0x7ee350`, mod=00 → **no displacement** (offset 0x0), base `esi` |
| A3 | PASS | 817 offset-0 indirect calls; **exactly 1** with base `esi`, at VA 0x7ac571 (`ff16 call [esi]`, line 1313947) |
| A4 | PASS | 10998 indirect calls + 26 indirect jmps over 0x0..0x5c; 24/24 offsets hit |
| A5 | PASS | 0x4012ef = `ff5214 call [edx + 0x14]` (line 295); 0x12345678 → 0 corpus lines, 0 aligned PE dwords |
| B1 | PASS | 1 edge → 0x5d7e50 (caller 0x006be0eb); 6 edges → 0x5d7590, callers exactly as claimed; all rel32 verified |
| B2 | PASS | 0 indirect call/jmp operands on 0xabfda0/a4/b0/b4 and on 0xabfdfc |
| B3 | PASS | 0 lines contain literal `005d5b20`; 17 lines contain `205b5d00`, **17/17 push** |
| B4 | PASS | 24/24 and 24/24 PE byte match; LFs at corpus lines 666092 and 665507 |
| B5 | PASS (numeric) / **LABEL_DEFECT** | 80 reproduces, but not as "mov-immediate writes" — see below |

## B5: the one substantive objection

The claim text reads *"exactly 80 **mov-immediate** writes to any of the four container globals"*. That is false as worded. Three distinct quantities exist:

| Quantity | Count | Lines |
|---|---|---|
| `mov` **immediate stores** to a global (`mov dword ptr [0xabfdXX], 0x…`) | **17** | 663033 … 663586 (9 → 0xabfda0, 8 → 0xabfdb4) |
| `mov` **stores**, any source (incl. 43 register stores like `a3a4fdab00 mov [0xabfda4], eax`) | **60** | — |
| `mov` lines **referencing** a global in **any operand position** (incl. 20 loads like `a1a4fdab00 mov eax, [0xabfda4]`) | **80** | — |

60 stores + 20 loads = 80. The 80 is real, but it is an any-position `mov`-reference count, not an immediate-write count. Root cause is visible in card B's source: `GLOB_MEM_RE = re.compile(r'dword ptr \[0x(…)\]')` at `_r295/round2/b/cardB.py:27` is used with `.search()` at line 95 — unanchored, so the source-and-destination distinction is lost.

**Impact**: the audit conclusion of card B does not depend on this number (its H2 refutation rests on dispatch count = 0), so the R295 round-two conclusions stand. But the figure should be relabeled before it propagates into a card, because "80 immediate writes" implies 80 distinct installation sites while the true immediate-store count is 17.

## Measurement traps encountered (reproduced here so they are not re-paid)

1. **`mod=00, rm=110` is not disp32 in 32-bit mode.** My first draft applied the 16-bit absolute rule and decoded `c7 06 50e37e00` as `[0x7ee350]`. In 32-bit ModRM, `mod=00` + `rm=110` is plain `[esi]` (no displacement = offset 0x0); disp32 absolute is `rm=101`. A2 flips from REFUTED to PASS under the correct rule.
2. **Capstone renders small displacements in decimal.** `[esp + 8]`, `[eax + 4]` are decimal; `[esp + 0xc]` is hex. A hex-only parser silently drops offsets 0x4 and 0x8 — a 13.9 % undercount on A4 (8628 vs 10998). Both renderings must be accepted.
3. **Scaled-index operands are not `[reg + disp]`.** `call dword ptr [edi + ecx*4 + 4]` (VA 0x7cc21b) ends in `+ 4` but is a base+index+disp form. A naive "ends with `+ 4`" matcher adds 3 spurious calls (offsets 0x04/0x08), yielding 11001 instead of 10998. The claim's strict reading is correct.

## Verification

- **9/9 self-tests pass**, including 5 positive controls (first-insn PE byte match; 1396/1396 sampled lines byte-identical to PE; offset 0xf0 has 27 indirect calls, proving the extractor sees offsets outside the slot set; corpus VA monotonic; corpus LF-only) and 4 negative controls (exact-target edge matcher: 0 hits at 0x5d7e51; fake VA 0x12345678 = 0 lines and 0 aligned PE dwords; fake global 0xabfdfc = 0 indirect operands and 0 mov tokens; CRLF = 0).
- **Cross-checked with an independent tool path**: `grep -cP` / `awk` recounts reproduce 817, 657, 1713, 10998, 26, 24/24, 1, 6, 17, 17, 60, 17, 80. The only disagreement encountered (11001) was traced to trap 3 above, not to the cards.

### Minimal recompute commands

Each is one-shot and was executed verbatim; the trailing comment is the expected value.

```bash
sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv; wc -l _r281_lead/insn.tsv
rg -n '^5c1530\t' _r281_lead/insn.tsv                 # 630477: c70650e37e00 mov [esi], 0x7ee350
rg -n '^7ac571\t' _r281_lead/insn.tsv                 # 1313947: ff16 call [esi]
rg -c '\tcall\tdword ptr \[(eax|ebp|ebx|ecx|edi|edx|esi|esp)\]$' _r281_lead/insn.tsv   # 817
rg -c '\tcall\t0x5d7590$' _r281_lead/insn.tsv         # 6
rg -c '\tcall\t0x5d7e50$' _r281_lead/insn.tsv         # 1
rg -c '205b5d00' _r281_lead/insn.tsv                  # 17
rg -c '005d5b20' _r281_lead/insn.tsv                  # 0 (no match)
rg -c $'\t(call|jmp)\tdword ptr \[0xabfda[04]\]|\t(call|jmp)\tdword ptr \[0xabfdb[04]\]' _r281_lead/insn.tsv   # 0
rg -c $'\tmov\tdword ptr \[0xabfda[04]\], 0x|\tmov\tdword ptr \[0xabfdb[04]\], 0x' _r281_lead/insn.tsv        # 17  (immediate stores)
rg -c $'\tmov\t.*dword ptr \[0xabfda[04]\]|\tmov\t.*dword ptr \[0xabfdb[04]\]' _r281_lead/insn.tsv              # 80  (any position)
sed -n '666092,666115p' _r281_lead/insn.tsv           # body 0x5d7e50, 24 insns
sed -n '665507,665530p' _r281_lead/insn.tsv           # body 0x5d7590, 24 insns
```

For A4 per-offset totals, run `python3 _r295/round2/audit/audit.py` and read the `OFFSET=0x..` block plus `CLAIM_A4 SUM_CALLS/SUM_JUMPS`.

## Housekeeping

No background jobs were spawned, so no orphan processes exist. The token `pkill -f` / `kill $(pgrep -f …)` was never used. Output is LF-only. All writes are confined to `_r295/round2/audit/`.

DONE
