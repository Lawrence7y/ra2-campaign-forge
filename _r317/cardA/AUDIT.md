# R317 Card A AUDIT — 0x7cfb13 pool allocator body

## Verdict

Supported hypothesis: **self-contained pool allocator that delegates cold-path growth to separate helpers, never to global allocator 0x7c946e**. The body at 0x7cfb13 manages its own bitmap/free-list arena and has exactly two outbound direct calls, both to neighbouring cold helpers (0x7cfe1c and 0x7cfecd). It contains zero references to 0x7c946e, 0x7cd9f5, 0x7cda56 or the relocated HeapAlloc IAT operand. The global allocator 0x7c946e is the caller: at 0x7c9484 it calls 0x7cfb13 after acquiring helper lock 0x7cd9f5 at 0x7c947e, and falls back to HeapAlloc at 0x7c94b3 only when the pool path returns null.

## Exact body extent and bytes

- Function start 0x7cfb13.
- Prologue first 32 bytes: 558bec83ec14a1948bb7008b15988bb70053568d0480578d3c828b4508897dfc
- Bounding ret: address 0x7cfe1b, byte c3. Aligned epilogue: 5f 5e 5b c9 c3 at 0x7cfe17..0x7cfe1b.
- Body: 275 decoded instructions, 777 bytes including the ret; exactly one ret.
- Disasm_lite rows are in evidence.json under function.instructions.

## Outbound call edges

Every call instruction in the body:

| address | bytes | target |
|---|---|---|
| 0x7cfbdf | e838020000 | 0x7cfe1c |
| 0x7cfbee | e8da020000 | 0x7cfecd |

Call targets: 0x7cfe1c, 0x7cfecd. No call to IAT entries, 0x7c946e, 0x7cd9f5 or 0x7cda56 exists in the body.

- 0x7cfe1c is a cold grow helper: it compares [0xb78b94] with [0xb78b84] and, on growth, uses heap handle [0xb78b9c] with HeapReAlloc operand ff15a4127e00 at 0x7cfe44. Its own HeapAlloc operand at 0x7cfe78 is in the allocation-failure path reached via 0x7cfe6a..0x7cfe78.
- 0x7cfecd is a cold arena-init helper. Its decoded prefix 0x7cfecd..0x7cfeee initializes a new arena record (stride 0x204, offset 0x144). The R316 claim of three HeapAlloc calls inside 0x7cfb13 is an artifact of attributing these out-of-body cold-helper operands to the parent function.
- Whole .text census of relocated HeapAlloc operand ff1578127e00 gives 5 call sites: 0x7c94b3, 0x7cf78c, 0x7cfe78, 0x7d0ffa, 0x7d33c9. Only 0x7cfe78 is associated with the 0x7cfb13 call graph, and it is outside the body's bounding ret.

## Role of setup pair against global 0x87c584

- 0x7cf762: a184c58700 — mov eax, dword ptr [0x87c584]; read of the small-block threshold.
- 0x7cf778: a384c58700 — mov dword ptr [0x87c584], eax; write of the same threshold after validating the new value with push 1 / pop eax at 0x7cf776/0x7cf77d.
- Both are separate functions ending in c3 at 0x7cf767 and 0x7cf77e; they are toggled by a caller at 0x7c9473 comparing esi with [0x87c584]. Neither belongs to the 0x7cfb13 body. Token census sees 0x87c584 four times in context (0x7cf763, 0x7cf779, 0x7d0f9c, 0x7d339d), all outside the body.

## R316 claim resolution

Three HeapAlloc calls claimed in R316 are not in 0x7cfb13. The exact token 0x7e1278 has zero in-body hits; the relocated IAT call operand ff1578127e00 also has zero in-body sites. The nearest true sites are 0x7cf78c in the threshold setter's sibling routine, 0x7cfe78 in a cold helper below the body ret, and 0x7d0ffa/0x7d33c9 in other allocation routines. The artifact most likely comes from decoding past the 0x7cfe1b ret into adjacent helpers or from ignoring the bounding ret.

## Direct call xrefs to 0x7cfb13

Count: 3. Addresses: 0x7c9484, 0x7d0fb6, 0x7d33ab. Their E8 bytes and operands are in evidence.json under direct_call_xrefs_to_fn. Fake targets 0x7cfb12 and 0x7cfb14 both have zero direct call xrefs.

## Controls from evidence.py

Positive controls all pass: executable sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, unique bounding ret c3 at 0x7cfe1b, threshold read/write bytes at 0x7cf762/0x7cf778, 5 HeapAlloc IAT refs in .text, 3 call xrefs to 0x7cfb13, 4 sightings of 0x87c584 in context.

Negative controls all pass: fake tokens 0x87c585, 0xb78b9d, 0x7e1279 each zero; fake call targets 0x7cfb12 and 0x7cfb14 each zero; 0x7c946e not called by the body; 0x7e1278, 0x7cd9f5 and 0x7cda56 each have zero in-body hits. Summary: all_controls_pass True.

## PE anchors

Image base 0x400000; import directory RVA 0x7955c0 size 0x154. Sections: .text VA 0x1000 RawPtr 0x1000 VSize 0x3df38d RawSize 0x3e0000; .rdata VA 0x3e1000 RawPtr 0x3e1000 VSize 0x30074 RawSize 0x31000; .data VA 0x412000 RawPtr 0x412000 VSize 0x367be4 RawSize 0x6c000; .rsrc VA 0x77a000 RawPtr 0x47e000 VSize 0x18128 RawSize 0x19000; .detour VA 0x793000 RawPtr 0x497000 VSize 0x2718 RawSize 0x3000. There is no .idata section; import descriptors and IAT entries are in .rdata per the PE data directory.

## Reproduction

Command: python3 evidence.py

The single invocation writes evidence.json and prints every hash, anchor, token count, call edge, xref and control, then exits 0 only when all controls pass.
