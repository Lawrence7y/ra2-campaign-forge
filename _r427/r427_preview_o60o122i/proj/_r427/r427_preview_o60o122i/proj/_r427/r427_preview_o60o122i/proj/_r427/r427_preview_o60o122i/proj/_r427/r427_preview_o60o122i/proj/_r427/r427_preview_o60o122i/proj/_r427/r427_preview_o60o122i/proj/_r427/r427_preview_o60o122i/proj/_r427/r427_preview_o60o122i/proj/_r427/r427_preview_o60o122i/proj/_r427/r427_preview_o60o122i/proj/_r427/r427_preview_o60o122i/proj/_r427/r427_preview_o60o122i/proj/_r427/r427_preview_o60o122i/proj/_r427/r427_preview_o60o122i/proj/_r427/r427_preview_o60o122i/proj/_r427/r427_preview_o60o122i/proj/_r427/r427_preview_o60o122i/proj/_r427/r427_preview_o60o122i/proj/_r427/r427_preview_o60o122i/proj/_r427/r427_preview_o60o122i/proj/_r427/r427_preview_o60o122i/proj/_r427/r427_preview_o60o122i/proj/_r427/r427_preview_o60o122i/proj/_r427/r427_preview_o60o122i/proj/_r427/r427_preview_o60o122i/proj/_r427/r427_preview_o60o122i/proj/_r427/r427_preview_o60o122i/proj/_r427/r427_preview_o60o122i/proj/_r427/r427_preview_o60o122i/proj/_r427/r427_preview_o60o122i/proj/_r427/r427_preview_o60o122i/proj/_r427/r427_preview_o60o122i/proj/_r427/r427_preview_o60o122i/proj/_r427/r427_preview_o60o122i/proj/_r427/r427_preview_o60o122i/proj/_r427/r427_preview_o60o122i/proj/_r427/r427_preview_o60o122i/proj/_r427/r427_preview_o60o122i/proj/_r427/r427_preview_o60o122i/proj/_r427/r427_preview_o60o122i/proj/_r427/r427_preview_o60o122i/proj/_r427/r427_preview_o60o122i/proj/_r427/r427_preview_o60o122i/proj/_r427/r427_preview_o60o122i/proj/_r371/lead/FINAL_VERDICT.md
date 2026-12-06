# R371 lead final verdict (independent recompute, all numbers measured)

## Game-code question
Does helper chain 0x7c970c / 0x7c978a consume its first stack argument as a byte pointer (string/resource data) or as an integer value, and are the pushed immediates 0x77b8c0/0x77c9c0/0x77ced0 resource RVAs or code addresses?

## Verdict
H2 (integer-only) on the argument ABI, and VA-not-RVA on the operands. Combined: the chain registers three code addresses in a growable dword array; it is neither a string converter, nor a vtable/object-model site, nor a resource-data consumer.

## Evidence A - 0x7c970c is a vector-push_back-style registry (no dereference)
- Body 0x7c970c..0x7c9789, 37 instructions / 126 bytes, all direct calls.
- Exactly one read of the caller argument: 8b442408 at 0x7c9772 = mov eax,[esp+8].
- Store 8901 at 0x7c9776 = mov [ecx],eax, where ecx derives from global [0xb78bbc] (array end).
- Bump 8305bc8bb70004 at 0x7c9778 = add dword [0xb78bbc],4.
- Return: mov eax,esi at 0x7c9786, where esi holds the same integer.
- Zero memory reads based on a register derived from [esp+8]; zero indirect calls.
- Helper 0x7c978a: ff742404 (push [esp+4]) then e879ffffff (call 0x7c970c).
- Fake control [esp+0xc]: zero reads. Fake start 0x7c970d: different first instruction.

## Evidence B - pushed immediates are absolute VAs into .text, not .rsrc RVAs (correction of R369/R370)
- Push sites: RVA 0x37b8a8 push 0x77b8c0 / call 0x7c978a; RVA 0x37c9a2 push 0x77c9c0 / call 0x7c978a; RVA 0x37ceb2 push 0x77ced0 / call 0x7c978a.
- Under VA interpretation value-ImageBase: all three land in .text (RVA 0x37b8c0/0x37c9c0/0x37ced0).
- 0x77b8c0 = ff25d0157e00 = jmp dword [0x7e15d0], and 0x7e15d0 is the ole32.OleUninitialize IAT slot.
- 0x77c9c0 = a1b079b700 = mov eax,[0xb779b0] then array loop; 0x77ced0 = a17069b700 = mov eax,[0xb76970] then array loop.
- Under RVA interpretation value+ImageBase all three land in .rsrc leaves (16/1 0x77b5f0+0x408, 3/4 0x77c370+0x8a8, 14/161 0x77cec0+0x14), but that containment is coincidental: the operands are already absolute VAs, so the corresponding RVAs are value-ImageBase, not value.
- Card B and the auditor applied the RVA interpretation from R369/R370 and reached a false H3/binary-blob verdict; Card A correctly identified VA thunk/array code. Lead recompute 12/12 PASS on the VA controls.

## Card accounting
Task 2216 (HY4-free executor, 80 requested / 48 actual turns) delivered argument ABI and VA correction.
Task 2217 (HY4-free executor, 80 requested / 14 actual turns) delivered resource-window bytes but on a false RVA premise.
Task 2218 (deepseek cross-family auditor, 65 limit / 12 actual turns) confirmed argument ABI but repeated the RVA premise; rule D recompute rejects its checks 4 and 5.

## Controls
No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate/FACT_INDEX edits, no orphan workers. All lead scripts bounded (<=512-byte windows, capstone detail only on final windows).
