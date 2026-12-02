# R293F Evidence - static gamemd.exe forensics

Round: R293 (task family R293F). Date: 2026-12-02. Static-only on t628. No gamemd.exe execution.

EXE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Instruction TSV: _r281_lead/insn.tsv, 1392706 rows, ascending addresses.
Text section: VA 0x401000, file offset from PE, image base 0x400000.
RTTI source: out/reverse/symbols.json classes map.

## Question 1: the [esi+0x38] field of 0x5f1960

Discriminator stated before evidence: the six RTTI-mapped VectorClass-family vtable installs at [esi+0x38] are independent evidence. If the same function that installs one of those vtables also initializes the adjacent +0x3c/+0x40/+0x44 fields as a vector container, and that function is 0x5f1960 or one of its direct callers, then +0x38 is a container pointer. If not, the RTTI sites are unrelated hosts and the pointee stays undecided.

Raw bytes verified at all six sites (7 bytes each) and RTTI vtable_va verified:

| site | raw bytes | RTTI class | vtable_va |
|---|---|---|---|
| 0x4f7818 | c74638c4a57e00 | ?$VectorClass@PAVTagClass@@ | 007EA5C4 |
| 0x6af37e | c746382c327f00 | ?$DynamicVectorClass@PAUSlaveControl@SlaveManagerClass@@ | 007F322C |
| 0x6af45c | c746382c327f00 | ?$DynamicVectorClass@PAUSlaveControl@SlaveManagerClass@@ | 007F322C |
| 0x6b6fbc | c74638b4367f00 | ?$DynamicVectorClass@PAUSpawnControl@SpawnManagerClass@@ | 007F36B4 |
| 0x7b1ae1 | c746383c7a7f00 | ?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@ | 007F7A3C |
| 0x7b27b1 | c746383c7a7f00 | ?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@ | 007F7A3C |

Host functions containing those installs (backscan to previous ret): 0x4f7139, 0x6af359, 0x6af433, 0x6b6f92, 0x7b1aa9, 0x7b2779.

E8 direct callers of 0x5f1960 verified by whole-text opcode scan: 0x5f0227 (e834170000), 0x5f1673 (e8e8020000), 0x5f16b0 (e8ab020000), 0x5f1bab (e8b0fdffff), 0x5f3673 (e8e8e2ffff), 0x5f36b0 (e8abe2ffff). None of these equals any of the six vtable host functions.

Instruction window of 0x5f1960: push esi; mov esi,ecx; push edi; xor edi,edi; mov ecx,[esi+0x38]; cmp ecx,edi; je +9; mov eax,[ecx]; push 1; call dword ptr [eax]; mov [esi+0x38],edi; then the same null-then-call pattern for [esi+0x50] and [esi+0x4]/[esi+0xc]. Hence [esi+0x38] is an owning pointer whose virtual slot 0 is called with argument 1 before the slot is nulled, but the RTTI-typed vtable hosts are different functions. The pointee concrete class and ownership remain statically undecided, as R295 concluded; this round adds the independent RTTI-host exclusion.

## Question 2: constructor 0x555da0 versus destructor 0x556520

Constructor 0x555da0: ret at 0x556081, 206 instructions. Base constructor call at 0x555dbe (e87d89f3ff -> 0x48e740). Vptr install at 0x555e23 (c706a4d07e00 -> 0x7ed0a4 LightConvertClass). Nonzero stores occupy displacements 0x188 through 0x1b0.

Destructor 0x556520: ret at 0x556541, 12 instructions. Vptr install at 0x556523 (c706a4d07e00 -> 0x7ed0a4), shell call at 0x556529 (e8d29ef3ff -> 0x490400), then delete call at 0x556536 (e802262700 -> 0x7c8b3d). Only displacement written in [esi] is 0.

Common displacement set is exactly {0}; constructor-only set is 0x188, 0x18c, 0x190, 0x194, 0x198, 0x19c, 0x1a0, 0x1a4, 0x1a8, 0x1ac, 0x1b0. Constructor and destructor are NOT byte-level mirrors; they only share the vptr slot at [esi] with identical bytes.

Correction to prior summary: the three true E8 call sites targeting 0x555da0 are 0x544f74 (e8270e0100), 0x54508f (e80c0d0100), 0x68c4e2 (e8b998ecff). The addresses 0x543264, 0x543487, 0x68dca2 quoted in an earlier card prompt are not E8 call sites; their raw bytes are aa0083ec08, e9dd000000, 454433f685 respectively.

## Verification

- Card A: task 1209, hy4flash-free/exec, requested 80 turns. Delivered _r293/r293f/cardA/cardA.py, cardA.txt, summary.json: 81 PASS / 6 FAIL. All six FAILs are the card's own malformed expected-byte predicate (it expected 7 bytes c74638 + six zero hex digits); the actual detail bytes are exactly the correct raw bytes independently verified here. Verdict: +0x38 class and ownership statically undecided.
- Card B: task 1210, hy4flash-free/exec, requested 80 turns. Delivered cardB.py, cardB.txt, summary.json: all_pass True. It also self-corrected the true constructor call sites.
- Lead recalc: _r293/r293f/lead_recalc.py, 38 PASS / 0 FAIL, includes raw bytes, TSV cross-check, RTTI maps, caller scans, positive and negative controls, and EXE sha256.
- Audit: task 1211, deepseek/audit, requested 50 turns. The audit directory was created but no audit.py, audit.txt or summary.json was produced before closeout; two wait_subagents probes timed out. No audit conclusion is adopted; the lead recalc above is authoritative. This will be recorded as an incomplete audit in the four-piece append and compact summary.

Secondary gate baseline: check_disc.py currently reports 1 FAIL, the known C16b unpinned sections 4 > 2 [391, 392, 393, 394]. No new FAIL introduced; C16b not re-pinned this round.
