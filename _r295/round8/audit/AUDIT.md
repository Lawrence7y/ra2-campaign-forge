# R295 round8 — cross-family audit of cards A and B

- Auditor: `deepseek-v4.1-flash` (family=deepseek, role=audit, provider=magpie-anthropic), read-only.
- Script: `_r295/round8/audit/audit.py` — single run, one pass over the corpus, `pefile` + TSV only, no `md.disasm(detail=True)`.
- Output: `_r295/round8/audit/audit.txt` (136 lines, LF-only, ASCII).
- Exit code 0, no orphan processes.
- **AUDIT_VERDICT=SUPPORTED** — both exec cards' verdicts (A=H2, B=H2) stand.

## Verdicts

| CP | Verdict | Recomputed value |
|---|---|---|
| P1 | **PASS** | PE `73201cc0…fcf67476` MATCH; corpus `3677ef4c…55bd6e` MATCH; 1392706 lines MATCH; LF-only True |
| P2 | **PASS** | `0x889f64` ∈ `.data` virtual `[0x812000,0xb79be4)` but outside raw `[0x812000,0x87e000)`; delta = `0x889f64 − 0x87e000` = **48996** decimal = card A's figure; naive offset `0x489f64` lands in `.rsrc` raw `[0x87e000,0x897000)` |
| P3 | **PASS** | Effective load-time dword = **`0x00000000`** (loader zero-fill); VA 0 is in no section virtual range and has no raw backing ⇒ not a NUL-terminated printable ASCII string pointer. Card A H2 confirmed |
| P4 | **PASS** | Forces independently reclassified from the TSV: **695** refs = **631** `push 0x889f64` + **46** `mov reg, 0x889f64` + **18** bracketed `byte ptr [0x889f64]` + 0 other. Second positional classifier agrees exactly |
| P5 | **PASS** | rel32 re-decoded for all 68245 `E8` instructions: direct callers of `0x528c00` = **67**, of `0x526d90` = **3**, 0 mismatches on both |
| P6 | **PASS** | `0x5d76a9` = `e85215f5ff` → `0x528c00`; `push esi` at `0x5d76a1`; first `ret` at/after `0x528c00` = `c21000` @ `0x528dbd`; distinct caller `0x4f1fe1` has `push esi` @ `0x4f1fde` with esi last written by `mov esi,[esp+0x24]` vs `0x5d76a9`'s `mov esi,[esp+0x6c]` — operands differ |
| P7 | **PASS** | Pushes before the E8 in address order: `eax@0x5d769a`, `ecx@0x5d769f`, `edx@0x5d76a0`, `esi@0x5d76a1`. Final push `esi` = arg1 → `[esp+0x42c]` (loaded at `0x528c28`, passed at `0x528c35`). Second-to-last `edx` = arg2 → `[esp+0x430]` (loaded at `0x528c18`, passed at `0x528c23`). Frame sim: base 0x424 before `push edi@0x528c12`, 0x428 after |
| P8 | **PASS** | A=H2 supported by P2+P3; B=H2 supported by P5 (67 ≥ 2 callers) + P6 (distinct esi provenance at `0x4f1fe1`). No checkpoint fails |

## Card imprecisions found (none affects a verdict)

1. **`SUMMARY_B.md`, `0x528c0b`**: the card says this loads `[esp+0x430]` = *the 2nd* stack argument. It does not: `push edi` at `0x528c12` has not executed yet, so the frame base is `0x424` and `[esp+0x430]` is **arg3**. The 2nd-argument load is the *same imm* at `0x528c18`, which runs after `push edi` (base `0x428`).
2. **`SUMMARY_B.md`, "the one passed to 0x7b5440"**: `0x7b5440` is called **three** times inside `0x528c00` — `0x528c13` (ecx=arg3), `0x528c23` (ecx=arg2), `0x528c35` (ecx=arg1). No single argument is "the" one, so calling the round-7 statement "a simplification" understates it; the round-7 claim that arg1 reaches `0x7b5440` is in fact **correct** (via `0x528c28`→`0x528c35`).
3. Card B's own "Important caveat" paragraph states the `[esp+0x42c]`/`[esp+0x430]` mapping correctly, so the summary is internally contradictory rather than wrong in substance.

## Minimal reproducible commands

```bash
cd /home/t628/projects/ra2-campaign-forge

# full audit (P1–P8), single run, ~13 s
timeout 600 python3 _r295/round8/audit/audit.py

# P1
sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv; wc -l _r281_lead/insn.tsv

# P2  (0x889f64 − 0x87e000 = 0xbf64 = 48996)
python3 -c "import pefile;s=[x for x in pefile.PE('ra2bench/gamemd.exe',fast_load=True).sections if x.Name.startswith(b'.data')][0];print(hex(0x400000+s.VirtualAddress),hex(0x400000+s.VirtualAddress+s.Misc_VirtualSize),hex(0x400000+s.PointerToRawData+s.SizeOfRawData),0x889f64-(0x400000+s.PointerToRawData+s.SizeOfRawData))"

# P4  independent operand-shape classification
awk -F'\t' '$4 ~ /889f64/ {if ($4=="0x889f64") p++; else if ($4 ~ /\[/) b++; else n++; t++} END {print t, p, n, b}' _r281_lead/insn.tsv

# P5  rel32 re-decode
python3 -c "
import struct
c=d=0
for l in open('_r281_lead/insn.tsv'):
    f=l.rstrip('\n').split('\t')
    if len(f)!=4: continue
    v,h,m,o=f
    if m=='call' and h[:2]=='e8':
        r=struct.unpack('<i',bytes.fromhex(h[2:]))[0]
        t=(int(v,16)+5+r)&0xffffffff
        if t==0x528c00: c+=1
        elif t==0x526d90: d+=1
print('528c00=',c,'526d90=',d)"

# P6 / P7  exact anchors
rg -N '^(5d76a1|5d76a9|528c00|528c0b|528c18|528c28|528c35|528dbd|4f1fcf|4f1fde|4f1fe1)\t' _r281_lead/insn.tsv
```

## Scope compliance

Read-only: no writes to `R14_COMMON`, `LEAD_LOCK`, `LEDGER`, `STATUS_BOARD`, `BOARD_ARCHIVE`; only `_r295/round8/audit/{audit.py,audit.txt,AUDIT.md}` were created. `gamemd.exe` was never executed and nothing was injected.
