# S296AC Card B - SUMMARY_B

## Verdict

**H1 CONFIRMED**: installation of all three vtable heads is exclusively by per-object single-slot immediate stores. There is zero evidence of bulk template copying: no head address appears in any rep movsd window, in any register-load source position, or in any non-store operand position in the entire 1,392,706-row TSV.

## Evidence (all counts from _r296ac/cardB/result.txt)

### Section 1: exact-token census of head addresses (operands column, exact hex token)

| Head | Total | c706 store to [esi] | c700 store to [eax] | c744 store to stack | other store | other read | unknown | source-operand | dest-operand |
|---|---|---|---|---|---|---|---|---|---|
| 0x7e5b88 (Blitter) | 58 | 58 | 0 | 0 | 0 | 0 | 0 | 0 | 58 |
| 0x7e5ba0 (RLEBlitter) | 52 | 52 | 0 | 0 | 0 | 0 | 0 | 0 | 52 |
| 0x7e5bc4 (DynamicVector char ptr) | 13 | 8 | 2 | 2 | 1 | 0 | 0 | 0 | 13 |

Every one of the 123 head references is an immediate-to-memory store with the head token in the destination operand. There are zero source-operand occurrences and zero other_read or unknown classifications. The single other_store is a c785 store (dword ptr [ebp + 0x2914], 0x7e5bc4 at 0x697355); it is still a store, not a read or copy source.

Fake controls: 0x7e5b89 = 0 hits, 0x7e5ba1 = 0 hits, 0x7e5bc5 = 0 hits. This proves the census is exact-token, not substring matching.

### Section 2: rep movsd scan

- rep movsd rows examined: 1482 (mnemonic census: rep movsd = 1482, plain movsd = 38, ret = 31057, retf = 25).
- Each row was checked together with the preceding 12 decoded rows in the same ret-bounded body (body end derived online from ret/retf rows in linear decode order).
- Windows flagged with a head as a load into esi or any other register: 0.
- Windows containing any exact head token at all: 0.
- So absence is measured across all 1482 rep movsd sites, not assumed.

### Section 3: helper and thunk census

- 0x7c8b3d (helper): 4498 exact-token hits.
- 0x4c9150 (thunk): 0 exact-token hits in TSV operands.
- Fake controls 0x7c8b3e = 0, 0x4c9151 = 0.

### Section 4: bounded PE byte seeks (VA to RVA by subtracting ImageBase 0x400000)

| VA | RVA | aligned 8 bytes | plus-one bytes | slot0 LE32 | plus-one differs |
|---|---|---|---|---|---|
| 0x7e5b88 | 0x3e5b88 | c09c490050914c00 | 9c490050914c0050 | 0x499cc0 | yes |
| 0x7e5ba0 | 0x3e5ba0 | a09d490050914c00 | 9d490050914c0050 | 0x499da0 | yes |
| 0x7e5bc4 | 0x3e5bc4 | 10ee490030ea4900 | ee490030ea490070 | 0x49ee10 | yes |
| 0x4c9150 | 0xc9150 | 33c0c39090909090 | c0c3909090909090 | 0x90c3c033 | yes |

slot0_all_match=True, thunk_shape_match=True (first four bytes 33c0c390), plus_one_controls_all_differ=True.

Positive controls: c706885b7e00, c706a05b7e00 and c706c45b7e00 are all present; positive_control_store_all_present=True.

### Section 5: hashes, counts, controls

- TSV sha256 actual = expected = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256 actual = expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Rows actual = expected = 1392706
- result.txt: CR=0, backtick=0, LF=1713
- result_sha256 (scope: all result lines except the final result_sha256 line, documented in the result itself) = b48b0dffac790e7c724f1540935595288f22a3f4e38e727eb63d4c8db5b45f63

## Scope discipline

This is a decoded-operand census of static bytes. It makes no claim about runtime register values, allocation success, object identity or heap state; those belong to win-main dynamic analysis. gamemd.exe was not launched; no whole-text detail disassembly was used; only one streaming TSV pass plus bounded PE seeks were performed.

## Turn budget

Requested 80 turns. Actual main-session turns used to reach the reproducible result: 8 tool-call rounds (card read and budget check, one exploration pass, directory creation, script write, two script-fix rounds, evidence run and verification, summary write). well under budget.
