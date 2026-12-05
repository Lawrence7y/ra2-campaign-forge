# R372 Card B Summary

Verdict: **H1**

The three corrected absolute VA values are executable code targets, not incidental scalar constants. Each is pushed by exactly one `push imm32` in an exact helper thunk whose `call 0x7c978a` follows within 20 bytes (`0x77b8a8` → `0x77b8ad`, `0x77c9a2` → `0x77c9b6`, `0x77ceb2` → `0x77cec6`). Each entry decodes as a real code boundary: `0x77b8c0` is an IAT tail jump, while `0x77c9c0` and `0x77ced0` load globals and enter indexed dword loops with scale-4 addressing and backward branches. This is static evidence only; no run-time call order is claimed.

## Strongest exact byte evidence

- `0x77b8a8`: `68 c0 b8 77 00 e8 d8 de 04 00` = `push 0x77b8c0; call 0x7c978a`. Entry `0x77b8c0`: `ff 25 d0 15 7e 00` = `jmp dword ptr [0x7e15d0]`, whose exact import slot is `ole32.dll:OleUninitialize`.
- `0x77c9a2`: `68 c0 c9 77 00` = `push 0x77c9c0`; helper call at `0x77c9b6`: `e8 cf cd 04 00`. Entry `0x77c9c0`: `a1 b0 79 b7 00` (`mov eax,[0xb779b0]`), followed by `a1 b8 79 b7 00`, `8d 0c b0` (`lea ecx,[eax+esi*4]`), `call 0x7b46f0`, and `7c e9` backward branch.
- `0x77ceb2`: `68 d0 ce 77 00` = `push 0x77ced0`; helper call at `0x77cec6`: `e8 bf c8 04 00`. Entry `0x77ced0`: `a1 70 69 b7 00` (`mov eax,[0xb76970]`), followed by `a1 78 69 b7 00`, `8d 0c b0`, `call 0x7b46f0`, and `7c e9` backward branch.
- Helper body positive control: `0x7c978a` bytes `ff 74 24 04 e8 79 ff ff ff` decode as `push dword ptr [esp+4]; call 0x7c970c`.
- All three constants have exactly one exact disasm_lite operand occurrence and exactly one little-endian dword raw occurrence. Negative controls (`+1` immediates, `0xdeadbeef`, fake symbol, off-by-one mapped VA) produced zero hits; all 14 sum invariants passed.
- Crosscheck totals: 306 exact `call 0x7c978a` references, 198 classified pushes in helper-call windows (185 immediate, 13 register), 1 IAT slot, 0 vfunc memberships for all four checked VAs (absence alone is not vtable evidence).

## Missing evidence

Not applicable to H1. Dynamic call order, argument lifetimes, and the semantic meaning of the registered callback queues were not inferred.

## Execution record

- Deliverables: `verify_registered_code_vas.py` (named script), `evidence.py` (same implementation), `evidence.txt`, `result.json`.
- The final successful self-contained pass printed and wrote all evidence in one bounded run; repeated development reruns were needed to correct string formatting and VA-mapping checks.
- Actual harness turn count: 21.
