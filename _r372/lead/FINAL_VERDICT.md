# R372 lead final verdict (independent recompute, all numbers measured)

## Game-code question
Who consumes the growable dword array ending at 0xb78bbc / based at 0xb78bc0, and are the three values registered by 0x7c970c executable code addresses?

## Verdict
The array is a registry of callable entries. Consumer code walks dword slots and indirect-calls non-null entries. The three R371 values are absolute code VAs, each referenced by one exact push-immediate plus call to helper 0x7c978a. No vtable or object-model claim is made.

## Evidence A - consumer loop
- Append anchor recomputed: 0x7c9724 mov ecx,[0xb78bbc]; 0x7c9776 mov [ecx],eax; 0x7c9778 add dword [0xb78bbc],4.
- Backward consumer: 0x7cbe56 a1c08bb700 mov eax,[0xb78bc0]; 0x7cbe5f 8b0dbc8bb700 mov ecx,[0xb78bbc]; 0x7cbe66 8d71fc lea esi,[ecx-4]; 0x7cbe69 3bf0 cmp esi,eax; 0x7cbe6d 8b06 mov eax,[esi]; 0x7cbe6f 85c0 test eax,eax; 0x7cbe73 ffd0 call eax; 0x7cbe78 3b35c08bb700 cmp esi,[0xb78bc0]; 0x7cbe7e 73ed jae 0x7cbe6d.
- Second iterative helper: 0x7cbede 8b06 mov eax,[esi]; 0x7cbee0 85c0 test eax,eax; 0x7cbee4 ffd0 call eax; 0x7cbee6 83c604 add esi,4; 0x7cbee9 ebed jmp 0x7cbed8.
- Three array-entry-derived indirect calls are reported in card A result.json with register derivation chains.

## Evidence B - registered code VAs
- 0x77b8a8: 68 c0 b8 77 00 e8 d8 de 04 00 = push 0x77b8c0; call 0x7c978a. Entry 0x77b8c0: ff 25 d0 15 7e 00 = jmp dword [0x7e15d0], exact import ole32.dll:OleUninitialize.
- 0x77c9a2: 68 c0 c9 77 00 = push 0x77c9c0; helper call at 0x77c9b6. Entry 0x77c9c0: a1 b0 79 b7 00 mov eax,[0xb779b0], then scale-4 loop and backward branch.
- 0x77ceb2: 68 d0 ce 7700 = push 0x77ced0; helper call at 0x77cec6. Entry 0x77ced0: a1 70 69 b7 00 mov eax,[0xb76970], then scale-4 loop and backward branch.
- Helper positive control: 0x7c978a ff 74 24 04 e8 79 ff ff ff = push [esp+4]; call 0x7c970c.

## Card accounting
Task 2220: HY4-free executor, 80 requested / 34 actual harness turns, OVERTIME 13.7 min vs 8 min budget; delivered consumer-loop H1 with 19 exact code xrefs and 16/16 invariants PASS.
Task 2221: HY4-free executor, 80 requested / 21 actual harness turns, OVERTIME 20.52 min vs 8 min budget; delivered registered-code-entry H1 with 306 helper calls, 198 classified near pushes, 14/14 invariants PASS, after development reruns.

## Lead recompute
A single independent script checked 75/75 items: input SHA, 22 exact instruction byte/decode pairs, three push sites, IAT import name, whole-file raw dword counts and negative controls, and zero scalar counts for seven target strings in symbols.json. Result: 75 PASS, 0 FAIL.

## Controls
No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate/FACT_INDEX edits, no orphan workers.
