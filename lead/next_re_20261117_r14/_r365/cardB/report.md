# R365 Card B report

## VERDICT

**H2**

## Reason

All 25 jmp sites are E9 near jmps with exact target 0x7b46f0, so the transfer is byte-recognizable, but none meets the strict H1 criterion: 24 are isolated two-instruction "mov ecx,<global>; jmp" stubs in >=5-NOP padding with no function prologue/tail-setup, and 1 follows an intervening ret/nop. The single push (0x7704aa) is an immediate argument to a call to a different address (0x40afd0), i.e. data-like. Byte-level context distinguishes thin thunks, post-return jmp stubs and the data-like push without any run-time identity or object-type claim; H3 is rejected because all three reference kinds reproduce exactly from bytes.

## Exact observed numbers

- gamemd.exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (size 4825360)
- capstone 5.0.7 / pefile 2024.8.26
- .text VA range: `00401000`..`007e1000`, file offset `00001000`, raw bytes 4063232
- scan: 67 windows x 65536 bytes, step 61440, 1103055 decoded lite instructions, address-deduplicated
- exact references to 0x7b46f0: **792** = call 766 + jmp 25 + push 1
- fake controls: `a5dee355` = 0 hits, `deadbeef` = 0 hits (both zero required: True)
- provenance base_map.json sha256 `63457e677d99c5b3bd69e8feef5c5d8f69fbceb724d4b8e54cb7d76e59c82dbb`; totals agree: True
- jmp classification: {'isolated_stub_after_return': 1, 'thin_thunk_argument_setup': 24}
- push classification: {'data_like_immediate_argument_to_other_call': 1}
- byte_match all windows: True; detail roundtrip all windows: True
- all self tests pass: True

## Artifact paths

- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r365/cardB/verify_jmp_tailcall.py`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r365/cardB/evidence.txt`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r365/cardB/jmp_tailcall.json`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r365/cardB/report.md`

## Turns used

Actual turns used: 8

