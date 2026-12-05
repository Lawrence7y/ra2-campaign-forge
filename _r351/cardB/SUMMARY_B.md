# S351 R351 Card B - SUMMARY

## Verdict

H1 (sole initializer) is supported by the emitted static evidence.

The only explicit store to an 0x87c2a8 based dword in the corpus is 0x7cda38, bytes 893e, mnemonic mov, operands dword ptr [esi], edi. Its effective target is resolved through the lea at 0x7cda04 (lea esi, [eax*4 + 0x87c2a8]) to [eax*4 + 0x87c2a8]. No second store site with an indexed or direct addressing expression into 0x87c2a8 was found. The literal-substring scan found 4 rows, all reads or address computations; the store-family opcode scan with capstone access-flag filtering found zero direct-disp writes; the a3 moffs scan found zero stores to 0x87c2a8.

Scope limits: this is a statement about explicit corpus store rows and one resolved indirect store. It makes no runtime claim, no claim about whether a branch is taken, no claim about table capacity or element type, and no inference about code outside the corpus.

## Complete reference table

All corpus rows whose operands contain the literal string 0x87c2a8:

| addr | bytes | mnemonic | operands | classification |
| --- | --- | --- | --- | --- |
| 7cd991 | bea8c28700 | mov | esi, 0x87c2a8 | address-only (immediate to register) |
| 7cd9fc | 833c85a8c2870000 | cmp | dword ptr [eax*4 + 0x87c2a8], 0 | read |
| 7cda04 | 8d3485a8c28700 | lea | esi, [eax*4 + 0x87c2a8] | address-only (lea) |
| 7cda5c | ff3485a8c28700 | push | dword ptr [eax*4 + 0x87c2a8] | read |

literal_row_count = 4.

Store-family rows with the literal (from opcode-family filter): 7cd991, 7cd9fc, 7cda5c. Capstone detail with the CS_AC_WRITE access flag rejects all three as writes: 7cd991 writes a register immediate (imm=0x87c2a8), 7cd9fc writes flags only (cmp reads the memory operand), 7cda5c reads the memory operand (push). Direct-disp write candidates = 0. a3 moffs stores with displacement 0x87c2a8 = 0.

## Store classification

| addr | bytes | decoded | written operand | effective target |
| --- | --- | --- | --- | --- |
| 7cda38 | 893e | mov dword ptr [esi], edi | memory, base=esi, disp=0x0 | [eax*4 + 0x87c2a8], resolved from lea at 0x7cda04 |

Capstone sanity decode of 0x7cda38 bytes 893e: mov dword ptr [esi], edi. Memory operand count = 1, base = esi, disp = 0x0, so the write is to the register-indirect address, not to a global constant encoded in the instruction.

Address-only row 0x7cd991 (mov esi, 0x87c2a8) is in a different ret-bounded body, 0x7cd989 through 0x7cd9f4. That body contains no store to [esi]: its table-related instructions are reads, mov eax, dword ptr [esi] at 0x7cd996 and push dword ptr [esi] at 0x7cd9bf. It therefore does not form a second writer.

## Containing-body analysis

The store at 0x7cda38 is contained in the ret-bounded body entering at 0x7cd9f5 and ending with the ret at 0x7cda55. Body row count = 37.

Branch rows in that body, with static targets only (no claim that any branch is taken):

| branch addr | bytes | mnemonic | target | target inside body |
| --- | --- | --- | --- | --- |
| 7cda0b | 753e | jne | 0x7cda4b | True |
| 7cda1a | 7508 | jne | 0x7cda24 | True |
| 7cda30 | 750a | jne | 0x7cda3c | True |
| 7cda3a | eb06 | jmp | 0x7cda42 | True |

Dataflow note: esi is set at 0x7cda04 by lea esi, [eax*4 + 0x87c2a8]. No intervening instruction in the listed body redefines esi before 0x7cda38. The store writes edi to that resolved address.

## Controls

Positive control: known store 0x7cda38 is counted as a write candidate. Pass = True.

Negative controls: fake targets 0x87c2a7 and 0x87c2a9 each have 0 rows under the same literal-substring filter. Pass = True for both.

Hash and row controls: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e matches expected; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 matches expected; TSV physical lines 1392706 matches expected; parse failures = 0.

PE and TSV byte agreement at every listed candidate row: 0x7cda38 file offset 0x3cda38, TSV bytes 893e, PE bytes 893e, match = True.

Decoder sanity control: capstone detail of 893e yields a memory write to [esi], disp 0x0, not a write to a global constant. Pass = True.

A3 direct-store scan control: zero a3 moffs stores with displacement 0x87c2a8. Pass = True.

ALL CONTROLS PASS = True.

## Hashes and PE metadata

| item | value |
| --- | --- |
| TSV sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| PE sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| PE image base | 0x400000 |
| TSV physical lines | 1392706 |
| TSV parse failures | 0 |

PE sections: .text VA 0x1000 VSize 0x3df38d RawOff 0x1000 RawSize 0x3e0000; .rdata VA 0x3e1000 VSize 0x30074 RawOff 0x3e1000 RawSize 0x31000; .data VA 0x412000 VSize 0x367be4 RawOff 0x412000 RawSize 0x6c000; .rsrc VA 0x77a000 VSize 0x18128 RawOff 0x47e000 RawSize 0x19000; .detour VA 0x793000 VSize 0x2718 RawOff 0x497000 RawSize 0x3000.

## Method and turn count

Method as specified: one bounded streaming TSV pass, one bounded PE parse, capstone detail only on the small candidate set. No gamemd.exe launch, no whole-text detail disassembly.

Requested turns: 80. Actual turns: 20.
