# S475-R475-B recomputable summary (HY4-free static forensic)
| item | value |
|---|---|
| EXE | `ra2bench/gamemd.exe` |
| length | 4825360 |
| sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| ImageBase (PE header) | `0x00400000` |
| KERNEL32 FirstThunk RVA | `0x003E10D0` |
| real KERNEL32 IAT range | `0x007E10D0..0x007E1358` (162 slots) |
| 0x7E anchor hits (total / in-IAT / call) | 10 / 10 / 10 |
| 0xBE anchor hits (total / in-IAT / call) | 0 / 0 / 0 |
| controls mis1/mis2/last01/deadbeef | 10 / 21 / 0 / 0 |
| verdict | **H1** |

## Reasoning

Real ImageBase=0x00400000 puts KERNEL32 IAT at 0x007E10D0..0x007E1358 (0x7E page). All 10 historic 0x7E anchors decode as genuine `call dword ptr [IAT]` into real KERNEL32 slots; all six 0xBE anchors occur zero times in the image. The card's 0xBE premise is an arithmetic error: 0x400000 + 0x3E10D0 = 0x7E10D0, not 0xBE10D0 (0xBE would require ImageBase 0x800000). Historic 0x7E card conclusions are aliases of the genuine IAT call sites, NOT accidental bytes.

## Key target slots (manual vs pefile)

| name | idx | IAT VA | hint | pefile VA | match |
|---|---|---|---|---|---|
| VirtualProtect | 0 | 0x007E10D0 | 0x02C3 | 0x007E10D0 | YES |
| VirtualQuery | 25 | 0x007E1134 | 0x02C6 | 0x007E1134 | YES |
| HeapDestroy | 48 | 0x007E1190 | 0x019D | 0x007E1190 | YES |
| HeapFree | 107 | 0x007E127C | 0x019F | 0x007E127C | YES |
| VirtualAlloc | 113 | 0x007E1294 | 0x02BB | 0x007E1294 | YES |
| VirtualFree | 112 | 0x007E1290 | 0x02BF | 0x007E1290 | YES |

## Historical conclusions

- `ImageBase=0x400000`: CONFIRMED.
- Historic 0x7E IAT-VA conclusions: CONFIRMED as genuine `call dword ptr [IAT]` sites for HeapDestroy/HeapFree/VirtualAlloc/VirtualQuery (anchor 0x7E1134). VirtualProtect's slot 0x7E10D0 is REAL (pefile+manual agree) but the specific ff15d0107e00 direct-call anchor has 0 hits -> that direct-call claim DOWNGRADED.
- `0xBE...` IAT VA rebase: VOIDED (arithmetic error; 0x400000+0x3E10D0=0x7E10D0; all 6 zero-hit 0xBE anchors have no accidental-byte alias either).
- Positive control: 10/10 correct 0x7E hits decode as real IAT calls; last-byte-01 and deadbeef controls = 0; 0xBE correct anchors = 0 across all six.
- Statically undecidable: runtime resolved IAT targets, execution history, semantics at accidental byte sites, any alternate loaded ImageBase.

## Forensics hygiene

- Script: `_r475/cardB_forensic.py`; evidence: `_r475/cardB_evidence.txt`.
- OOM guard: no whole-.text `detail=True` disasm; only per-hit 16-byte disasm with detail=True.
- Read-only: no modification to gamemd.exe / FACT_INDEX.tsv / R14_COMMON.md / check_disc.py / gate constants / quartet.
- Background processes: NONE. Orphans at closeout: NONE.
