# S297W Card A Summary

## Verdict

H1. In the supplied decoded TSV corpus, the global operand 0xb782c8 has exactly four operand references: one decoded explicit writer and three decoded readers. No second writer and no hit on the fake operand were observed. The result is scoped to decoded operand-position accesses in the corpus; it does not infer runtime writes through registers, external modules, slot values, callback targets, heap state, object identity, or allocation success.

## Exact counts

- TSV reference count for 0xb782c8: 4
- Direct writer count: 1
- Reader count: 3
- Other classification count: 0
- Fake operand 0xb782c9 hit count: 0
- TSV row count: 1392706
- TSV CR count: 0
- Decimal substring counts: 12026567 = 0, 12026568 = 0, 12026569 = 0
- Loose hex-token prefix b782c count: 15

## Decoded references

- READ at 0x7d06ca, bytes 8b35c882b700, mov esi, dword ptr [0xb782c8]
- WRITE at 0x7d06d2, bytes a3c882b700, mov dword ptr [0xb782c8], eax
- READ at 0x7d06e2, bytes a1c882b700, mov eax, dword ptr [0xb782c8]
- READ at 0x7d06e8, bytes a1c882b700, mov eax, dword ptr [0xb782c8] (dispatcher)

## Store body

- Store row: TSV line 1369348, address 0x7d06d2, bytes a3c882b700.
- Nearest preceding ret in the TSV row stream: 0x7d0680. Nearest following ret after the store: 0x7d06e1.
- The emitted ret-bounded body contains 19 rows ending at 0x7d06e1. Its target accesses are one read at 0x7d06ca and one write at 0x7d06d2.
- Other absolute global references in the body: 0.
- The store source is loaded at 0x7d06c6 by mov eax, dword ptr [esp + 0xc]. On the control-flow path from 0x7d06bb to the source there are two pushes and one pop, so the static delta is -4 and the source is the second caller argument at function-entry esp+8. The call at 0x7cd9f5 is treated as net esp-zero after return. No runtime value is inferred.

## PE anchors

- ImageBase: 0x400000.
- 0x7d06d2 section .text, RVA 0x3d06d2, raw offset 0x3d06d2, bytes a3c882b700; plus-one bytes c882b700e8, different.
- 0x7d06e8 section .text, RVA 0x3d06e8, raw offset 0x3d06e8, bytes a1c882b700; plus-one bytes c882b70085, different.
- Raw offset equals RVA at both anchors: true.
- Dispatcher positive control starts with a1c882b700: true.

## Controls

- TSV positive dispatcher row present at 0x7d06e8 with bytes a1c882b700: true.
- TSV positive store row present at 0x7d06d2 with bytes a3c882b700: true.
- Fake operand 0xb782c9 zero rows: true.
- Plus-one PE byte strings differ at both anchors: true.

## Hashes and files

- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches expected.
- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches expected.
- result.txt SHA256: 23e988699ed7d132f829ae97dc9d3e2d2c28227c591eff906cb68fb6a9d04d33.
- result.txt size: 13259 bytes, 276 lines, 0 CR, 0 backticks.

## Turn accounting

- Requested budget: 80 turns.
- Actual executor turns used through this summary: 17.
- Unused requested turns: 63.
