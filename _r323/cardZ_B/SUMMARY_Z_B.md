# R323Z Card B Summary

## Verdict

VERDICT=H2
REASON=strict parent body contains exact base-esi 0x10/0x14 operands at 0x66567c,0x66567f

Basis: exact base-esi displacement read/write counts in the three strict bodies only. No runtime ordering, object identity, or dynamic inference.

## Strict bodies

- ctor_477db0 [0x477da8, 0x477e0a] rows=33
- ctor_477be0 [0x477bd9, 0x477c0e] rows=23
- parent_665647 [0x665647, 0x667a26] rows=1628

## Exact counts

| body | disp | reads | writes | imm0x7e writes | imm0x7e any |
|---|---|---|---|---|---|
| ctor_477db0 | 0x10 | 0 | 1 | 0 | 0 |
| ctor_477db0 | 0x14 | 0 | 1 | 0 | 0 |
| ctor_477db0 | 0x13e8 | 0 | 0 | 0 | 0 |
| ctor_477db0 | 0x13ec | 0 | 0 | 0 | 0 |
| ctor_477be0 | 0x10 | 0 | 0 | 0 | 0 |
| ctor_477be0 | 0x14 | 0 | 0 | 0 | 0 |
| ctor_477be0 | 0x13e8 | 0 | 0 | 0 | 0 |
| ctor_477be0 | 0x13ec | 0 | 0 | 0 | 0 |
| parent_665647 | 0x10 | 0 | 1 | 0 | 0 |
| parent_665647 | 0x14 | 0 | 1 | 0 | 0 |
| parent_665647 | 0x13e8 | 0 | 1 | 0 | 0 |
| parent_665647 | 0x13ec | 0 | 1 | 0 | 0 |

## All matching rows

### ctor_477db0
- addr=0x477df9 bytes=c746140a000000 mnemonic=mov operands=dword ptr [esi + 0x14], 0xa disp=0x14 class=write opidx=0 imm7e=False
- addr=0x477e00 bytes=c7461000000000 mnemonic=mov operands=dword ptr [esi + 0x10], 0 disp=0x10 class=write opidx=0 imm7e=False

### ctor_477be0
NO_MATCHING_ROWS

### parent_665647
- addr=0x66567c bytes=895e10 mnemonic=mov operands=dword ptr [esi + 0x10], ebx disp=0x10 class=write opidx=0 imm7e=False
- addr=0x66567f bytes=895e14 mnemonic=mov operands=dword ptr [esi + 0x14], ebx disp=0x14 class=write opidx=0 imm7e=False
- addr=0x66714a bytes=899ee8130000 mnemonic=mov operands=dword ptr [esi + 0x13e8], ebx disp=0x13e8 class=write opidx=0 imm7e=False
- addr=0x667157 bytes=89aeec130000 mnemonic=mov operands=dword ptr [esi + 0x13ec], ebp disp=0x13ec class=write opidx=0 imm7e=False

## PE anchors (64-byte reads)

- anchor=0x477df9 rva=0x77df9 section=.text file_offset=0x77df9 dword0=0x0a1446c7 bytes=c746140a000000c74610000000008bc65ec2080090909053558b6c240c5685ed578bf1747c8b5c2418c6460c0085db75148d04ad0000000050e8e00f350083c4
- anchor=0x477e00 rva=0x77e00 section=.text file_offset=0x77e00 dword0=0x001046c7 bytes=c74610000000008bc65ec2080090909053558b6c240c5685ed578bf1747c8b5c2418c6460c0085db75148d04ad0000000050e8e00f350083c4048bf8eb028bfb
- anchor=0x66714a rva=0x26714a section=.text file_offset=0x26714a dword0=0x13e89e89 bytes=899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e20140000
- anchor=0x667157 rva=0x267157 section=.text file_offset=0x267157 dword0=0x13ecae89 bytes=89aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e2014000089ae24140000b90000e03f899e

## Controls

- positive_rows_all_found=True
- negative_displacements_all_zero=True
- negative_addresses_all_zero=True
- corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ok=True)
- corpus_row_count=1392706 (expected 1392706, ok=True)
- pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ok=True)
- output CR bytes: 0 (all files written with LF)
- output backtick bytes: 0

## Turn budget

requested=80; actual=9 (3 Bash + 2 Write + 1 first Edit + 1 re-Write + 1 Bash rerun + 1 Read + 1 final Edit)

