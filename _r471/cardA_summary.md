# S471-R471-A  summary (reproducible)

## Measured identity
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- length: 4825360 ; SHA-256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase: 0x400000 ; slot 0x7E12A4 -> KERNEL32!HeapReAlloc (hint 418), descriptor 1, thunk index 117
- IAT_VA = ImageBase + FirstThunk + 4*idx = 0x7E12A4 (see evidence for INT raw bytes)

## Anchors / controls
- bare anchor `ff15a4127e00`: exact hits = 2 ; VAs = 0x7CFE44, 0x7D104D
- positive control `ff157c127e00` (HeapFree slot): hits = 4 ; VAs = 0x7C9428, 0x7CFAAC, 0x7CFEA9, 0x7D034F
- negative controls: wrong disp +1/+2, last-byte 01, deadbeef -> all counts in evidence

## Per-site facts
- site #1 call VA 0x7CFE44 ; entry=NOT FOUND ; pushes=push esi; push edi; push eax; push dword ptr [0xb78b98]; push edi; push dword ptr [0xb78b9c] ; checks=cmp ecx, dword ptr [0xb78b88]; jne 0x7cfe0f; cmp eax, ecx; jne 0x7cfe5f ; EAX store=(8191573, 'mov', 'dword ptr [0xb78b98], eax') ; ret=None
- site #2 call VA 0x7D104D ; entry=0x7D0F45 ; pushes=push 9; push 1; push esi; push ebx; push 0; push dword ptr [0xb78b9c] ; checks=test esi, esi; jne 0x7d103d ; EAX store=(8196179, 'mov', 'edi, eax') ; ret=(8196220, 'ret', '')

## Xrefs (E8 rel32, disasm_lite chunked)
- 0x7CFE44 : 0
- 0x7D104D : 0
- 0x7D0F45 : 0

## Verdict
- same prologue entry: False ; identical EAX store: False
- site #1: leaf-style 0x7CFE1C block (no 55/8bec within 0x300), EAX -> global [0xB78B98].
- site #2: standard frame at 0x7D0F45, EAX -> EDI (returned to caller), distinct domain.
- shared input: heap handle global [0xB78B9C] only; no shared output/structure evidence.
- verdict: H2 (distinct enclosing functions, disjoint write-back domains)
- statically UNDETERMINABLE: runtime argument values, realloc returned pointer, heap handle value.

## Round accounting
- card self-report: 80 rounds requested; actual host rounds recorded by re-tool.
- background processes started by this card: NONE (foreground `timeout` only).
- orphan processes at close: NONE observed (ps check in host transcript).
