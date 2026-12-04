# R301C Audit - independent static audit of R300Q claims

## Method and scope
- Static only. No gamemd.exe launch, no dynamic sampling, no meta-audit topics.
- Binary: `ra2bench/gamemd.exe`, size 4825360, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`.
- `pefile` mapping: ImageBase 0x400000; .text VA 0x401000 raw 0x1000 size 0x3e0000; .data VA 0x812000 raw 0x412000 size 0x6c000.
- Wide C7 raw-pattern scan over all mapped sections; `capstone` detail=True only at hit addresses. Literal operand extraction used only from decoded `mov dword ptr [abs32], imm32` (opcode `c7 05`).

## Claim 1: 0xb78bc4 is a mutable object-address table pointer overwritten twice by allocator returns
- Decoded references to absolute disp32 0xb78bc4 in executable .text: 19 total = 2 writes + 17 reads.
- Writes are exactly `a3 c4 8b b7 00` = `mov dword ptr [0xb78bc4], eax` at 0x7cb365 and 0x7cb37e; no `89 15...` write exists.
- Both writes immediately follow calls to 0x7d3374: call at 0x7cb35f, store at 0x7cb365; call at 7cb378, store at 7cb37e. Both stores use EAX returned by the call.
- The loop at 0x7cb390 reads the pointer once at 0x7cb397 (`8b 15 c4 8b b7 00`). External consumers read the same global at 17 addresses including 0x7d2dc3, 0x7d2e42, 0x7d3419, 0x7d57d8.
- Contrary checks: no direct `call` instruction has 0xb78bc4 as an operand; 0xb78bc4 is in virtual-only .data tail (no initial file bytes), so it is BSS-like storage, not a constant. Writes are stores to memory, not immediate constants.
- Positive control: raw pattern scan finds all 19 decoded references including both a3 stores. Negative control: 0 `89 15 c4 8b b7 00` alternate-encoding writes and 0 additional writes elsewhere in .text.
- Interpretation caveat: static bytes prove two allocator-return stores and later reads; they do not prove runtime allocation success. The retry structure (`test eax,eax; jne 0x7cb390`) supports the retry reading.
- VERDICT: PASS (static claim).

## Claim 2: loop at 0x7cb390 publishes 20 stride-0x20 object addresses 0x87bf50..0x87c1b0
- Exact decoded loop bytes at 0x7cb390: `33 c9 b8 50 bf 87 00 8b 15 c4 8b b7 00 89 04 11 83 c0 20 83 c1 04 3d d0 c1 87 00 7c ea`.
- Semantics: ECX=0, EAX=0x87bf50, EDX=[0xb78bc4], write `[ECX+EDX]=EAX`, EAX+=0x20, ECX+=4, until EAX==0x87c1d0.
- Arithmetic: (0x87c1d0-0x87bf50)/0x20 = 20 iterations; ECX stride 4 yields 20 dword slots = 80 bytes; final EAX value written is 0x87c1b0 (last before the 0x87c1d0 sentinel).
- Negative controls: no C7 literal writer targets 0x87bf50..0x87c1d0 (see claim 3); the file image at 0x87bf50 contains unrelated values (first dword 0xb78be0 at file offset 0x478f50) which are overwritten by the allocator table during execution.
- Positive controls: direct range-reference scan finds 15 code references to addresses in 0x87bf50..0x87c1d0, including 0x7cb392 (`mov eax,0x87bf50`), 0x7cb406 (`cmp eax,0x87c1b0`), 0x7cb3fd and 0x7cb44f (`mov ecx,0x87bf50`), 0x7cb458 (`cmp eax,0x87c1b0`).
- Contrary/alternative check: the loop writes through EDX loaded from 0xb78bc4, so it does not write directly to the static 0x87bf50 region; the claim wording “publishes addresses 0x87bf50..0x87c1b0” is correct as values written, not as destinations.
- VERDICT: PASS (as publication of the 20 address values into the allocated pointer table).

## Claim 3: among 192 C7 vptr-literal writers in 0x800000..0x8fffff none has destination or immediate in 0x87bf50..0x87c1d0
- Section-valid decoded absolute-destination `c7 05` writers with destination in 0x800000..0x900000: 502 in executable .text (+1 non-executable .rsrc byte-pattern at 0xb7f508 that is not decoded as code). A wider raw pattern universe is 503. The audit uses the 502 decoded executable writers as the primary universe.
- Among these 502, destination-or-immediate hits in 0x87bf50..0x87c1d0: 0. Hits in 0x87bf50..0x87c1b0: 0. In the wider 503 raw-pattern universe: also 0.
- Positive control: 15 decoded C7 writers with destination in 0x87e000..0x88ffff and immediate in 0x400000..0x800000 (e.g. 0x409393: dst 0x87e848 imm 0x4093c0; 0x40b563: dst 0x87f5d8 imm 0x7e17cc). This proves the scan detects real vptr-like writers.
- Negative control: 6 decoded C7 writers with destination in nearby 0x87b000..0x87d000 but outside the target interval (0x7c8f63 dst 0x87c4d4, 0x7c8f72 dst 0x87c4d8, 0x7c8f7c dst 0x87c4dc, 0x7c8f86 dst 0x87c4e0, 0x7d611f dst 0x87c1e0, 0x7d67e4 dst 0x87c7a4). No C7 writer falls inside the interval.
- Reconciliation with the claimed universe of 192: the audit independently finds 502 section-valid decoded `c7 05` writers with absolute destination in 0x800000..0x900000 (503 including one .rsrc byte-pattern), 310/311 more than the claimed 192. Narrower candidate universes still do not equal 192: immediate in 0x400000..0x8fffff = 134; immediate in 0x7e1000..0x8fffff = 126; immediate in 0x400000..0x7fffff = 112; destination in 0x87e000..0x87ffff = 57. The negative result (0 interval hits) holds for every tested subset, but the stated total of 192 is not independently reproduced under any tested definition.
- Contrary/interpretation check: scanning C7 instructions by instruction address in 0x800000..0x8fffff instead of destination yields only 1 decoded absolute-destination write in the non-executable .data image, with dst 0x076e001b and imm 0x0915001b; neither falls in the target interval. This alternative reading does not falsify the no-writer result.
- VERDICT: PASS for the core negative claim (no C7 writer with destination or immediate in 0x87bf50..0x87c1d0); the exact count 192 is NOT independently reproduced (observed 503 for the decoded `c705` destination universe).

## Per-claim results
| Claim | Result | Key numeric result |
| --- | --- | --- |
| 1 | PASS | 19 refs to 0xb78bc4, 2 writes, 17 reads; 2 allocator-return stores at 0x7cb365/0x7cb37e |
| 2 | PASS | 20 iterations, stride 0x20, values 0x87bf50..0x87c1b0 |
| 3 | PASS (core negative), count discrepancy | 502 section-valid decoded C7 writers in 0x800000..0x8fffff destination universe (503 raw); 0 hits in 0x87bf50..0x87c1d0; claimed 192 not reproduced |

AUDIT_FINAL: claims 1 and 2 PASS; claim 3 core negative PASS with count discrepancy (502 section-valid decoded writers / 503 raw patterns observed vs 192 claimed).
