# R317 Card B AUDIT

Target: ra2bench/gamemd.exe (x86 PE), SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (measured, matches expected). Image base 0x400000. .text VA 0x401000, raw 0x1000, size 0x3e0000; .data VA 0x812000.

## Hypothesis supported

H2: the two callers are invokers of the existing callback slot, not installers of an alternate hook. Both directly call 0x7d06e8, neither calls the 0x7d06be critical-section setter, neither reads nor writes global 0xb782c8. They do share the 0xb782c4 gate test. The write that installs the slot value is unique in .text and sits inside the setter at 0x7d06d2, outside both caller functions.

## Function boundaries

Caller A: 0x7d0f45 to 0x7d107c, prologue bytes 55 8b ec 53 8b 5d 08 56 57, first instruction push ebp. Ret at 0x7d107c, bytes c3. 125 decoded instructions. The call site 0x7d1063 is not a function start.

Caller B: 0x7d3374 to 0x7d33fc, prologue bytes 53 56 8b 74 24 0c 57 0f af 74 24 14, first instruction push ebx. Ret at 0x7d33fc, bytes c3. 54 decoded instructions. The call site 0x7d33df is not a function start.

The final row of A before ret is pop ebp at 0x7d107b (5d); B is pop ebx at 0x7d33fb (5b) with an alternate xor eax,eax path at 0x7d33fd reached by je from the call result.

## Call edges and argument materialization

A at 0x7d1063: bytes e8 80 f6 ff ff, direct relative call to 0x7d06e8 (rel32 = 0xfffff680). Setup: 0x7d1059 833dc482b70000 cmp dword ptr [0xb782c4], 0; 0x7d1060 7414 je 0x7d1076; 0x7d1062 56 push esi. After: 0x7d1068 85c0 test eax,eax; 0x7d106a 59 pop ecx; 0x7d106b 0f8504ffffff jne 0x7d0f75. One stack argument: esi, the requested size rounded up to 16 earlier in the function.

B at 0x7d33df: bytes e8 04 d3 ff ff, direct relative call to 0x7d06e8 (rel32 = 0xffffd304). Setup: 0x7d33d5 833dc482b70000 cmp dword ptr [0xb782c4], 0; 0x7d33dc 7419 je 0x7d33f7; 0x7d33de 56 push esi. After: 0x7d33e4 85c0 test eax,eax; 0x7d33e6 59 pop ecx; 0x7d33e7 7414 je 0x7d33fd. Same single stack argument esi, the aligned size.

Neither call is through a register. Both use the identical gate instruction bytes 833dc482b70000 and the identical push esi (56). Other indirect calls in the functions target import thunks such as dword ptr [0x7e1278] and dword ptr [0x7e12a4]; none is 0x7d06e8 or 0x7d06be.

## Token census and global writes

Byte-anchored census over .text with disasm_lite (detail=False) decoding:

- 0x7d06e8: 3 direct call xrefs, at 0x7c9461 (e8 82 72 00 00), 0x7d1063, 0x7d33df.
- 0x7d06be: 0 direct call xrefs, 0 byte occurrences.
- 0xb782c8: 4 references, all at 0x7d06cb (8b 35 c8 82 b7 00), 0x7d06d2 (a3 c8 82 b7 00), 0x7d06e2 (a1 c8 82 b7 00), 0x7d06e8 (a1 c8 82 b7 00). None lies in either caller.
- Writes to 0xb782c8 across .text: exactly 1, at 0x7d06d2, bytes a3 c8 82 b7 00, instruction mov dword ptr [0xb782c8], eax. It belongs to the setter 0x7d06be and is preceded by mov esi, dword ptr [0xb782c8] at 0x7d06ca; the setter saves the old value, stores the new one from [esp+0xc], calls 0x7cda56, restores, and returns with the old value in eax.
- 0x87c2a8: 4 references, at 0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c. Its on-disk dword is 0x00000000 followed by 0xb78238 and 0xb78268, so it is a data table, not the hook slot.
- Fake negatives 0x7d06e9, 0x7d06bf, 0xb782c9: 0 raw occurrences and 0 decoded instructions each.

The slot 0xb782c8 and gate 0xb782c4 both fall in .data virtual space beyond its raw size, so they are zero-initialized BSS: no on-disk dword is available for them (bounded PE reads return null). 0x87c2a8 does have a file offset 0x47c2a8 and a readable dword.

## Controls

Positive: exact SHA256 PASS; caller A call bytes PASS; caller B call bytes PASS; both call sites decoded as direct calls to 0x7d06e8 PASS; setter write at 0x7d06d2 PASS; raw E8 anchor count equals decoded count for 0x7d06e8 PASS; PE byte anchors at both call sites PASS; slot and gate in .data PASS; ret bytes c3 found PASS.

Negative: three fake tokens all zero PASS; 0x87c2a8 is not a call target and its dword differs from 0xb782c8 PASS; call sites are not function starts PASS; no setter call in A or B PASS; no slot reference in A or B PASS; no slot write in A or B PASS. All controls pass.

## Limits

Static analysis only. No runtime execution, injection, or dynamic hook observation. The byte-anchored census scans literal operands and direct E8 calls in .text; it does not prove that no register-derived alias of 0xb782c8 exists, nor does it identify who invokes the setter. The 0x87c2a8 references are decoded but not fully traced into the allocator logic.
