# R307B Card B Summary - 0x87c2a8 indexed array

## Verdict: H1

The dword array at 0x87c2a8 is plausibly a companion table sharing the 20-way index domain of the objects at 0x87bf50 published through 0xb78bc4. The four indexed references are only the generic accessor sites; the shared index domain is established by the accessor's callers.

## Hash checks (all pass)

- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Symbols: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Four exact rows (0x87c2a8 token)

- 7cd991 bea8c28700 mov esi, 0x87c2a8
- 7cd9fc 833c85a8c2870000 cmp dword ptr [eax*4 + 0x87c2a8], 0
- 7cda04 8d3485a8c28700 lea esi, [eax*4 + 0x87c2a8]
- 7cda5c ff3485a8c28700 push dword ptr [eax*4 + 0x87c2a8]

## Strict-body evidence (four sites)

- 0x7cd991 body (34 instructions, 7cd989..7cd9f4): loads esi with the table base, walks esi by +4 from 0x87c2a8 up to 0x87c368 (48 dword slots), tests each entry, skips four excluded slots 0x87c2ac/0x87c2cc/0x87c2dc/0x87c2ec, and passes non-null entries to indirect calls at 0x7e11e4 and 0x7c93e8. Index source here is the running pointer esi, not eax.
- 0x7cd9fc and 0x7cda04 body (37 instructions, 7cd9f5..7cda55): at 7cd9f8 loads eax from the stack parameter [ebp+8], at 7cd9fc compares the indexed dword with zero, at 7cda04 computes esi as the indexed element address. When the entry is null it lazily allocates a 0x18-byte object via call 0x7c9430 and stores the pointer into the indexed slot; the indexed dword is then passed to an indirect call at 0x7e11e8. No b78bc4, no 87bf50, no cmp 0x14 inside this generic accessor body.
- 0x7cda5c body (7 instructions, 7cda56..7cda6a): eax again from [ebp+8]; the indexed dword is pushed to the indirect call at 0x7e11ec.
- Co-occurrence inside the four strict bodies: b78bc4 = 0, 87bf50 = 0, cmp 0x14 = 0. The bodies alone are index-agnostic accessors for an array of 48 pointers to 0x18-byte objects.

## Caller evidence (the index domain)

- 55 call sites of the getter 0x7cd9f5 were reconstructed. 11 caller bodies contain cmp eax, 0x14 bounding the index to 20 values.
- At 0x7cb416 the caller loads [esp+4], verifies it lies in 0x87bf50..0x87c1b0 (the 20 stride-0x20 objects), computes (addr - 0x87bf50) >> 5, adds 0x1c, and calls the getter. This is the object-table-base co-occurrence and the remap into the 0x87c2a8 table.
- At 0x7cb435 the caller loads an index from [esp+4], tests cmp eax, 0x14, adds 0x1c, and calls the getter. Two caller bodies contain the +0x1c remap.
- Table interpretation: 0x87c2a8..0x87c364 step 4 holds 48 entries. Object index 0..19 plus 0x1c maps to table index 28..47, which fits exactly in the 48 slots. The 20 object slots occupy the tail of the companion table.
- Publish site 0x7cb365 body shows the object domain: allocates the 0xb78bc4 table, publishes it, then fills 20 dword slots with 0x87bf50 + 0x20*i from 0x87bf50 up to 0x87c1d0.

## PE anchors

- 32-byte anchors at all four code sites were read and match the TSV bytes exactly: 7cd991 bea8c287008b0685c0742b81feecc28700742381fedcc28700741b81feccc287; 7cd9fc 833c85a8c28700008d3485a8c28700753e576a18e81bbaffff8bf85985ff7508; 7cda04 8d3485a8c28700753e576a18e81bbaffff8bf85985ff75086a11e8f4feffff59; 7cda5c ff3485a8c28700ff15ec117e005dc3ff7424046a00ff154c137e0068ff000000.
- 0x87c2a8 is in section .data at file offset 0x47c2a8, raw bytes 000000003882b700000000000000000000000000000000000000000000000000. It is raw-backed, not a BSS-like unbacked region.
- 0x87bf50 is in section .data at file offset 0x47bf50, raw bytes e08bb70000000000e08bb7000101000000000000000000000010000000000000. It is raw-backed, not a BSS-like unbacked region.

## Counts and controls

- TSV rows: 1392706. Token counts: 87c2a8 = 4, b78bc4 = 19, 87bf50 = 3, 7cd9f5 = 55, 7cda56 = 71.
- b78bc4 rows within the four strict bodies: 0. Globally 19 rows carry b78bc4.
- Positive control: all four known 87c2a8 rows found (4 of 4, pass).
- Negative control: fake token 87c2a9 yields 0 rows (pass).
- result.txt CR count 0, backtick count 0, LF only. evidence.py has CR 0 and backtick 0, LF only.

## Artifacts

- evidence.py: 330 lines, sha256 56a4ba6118a40eeb9d25228ee44b6ea3df1668c93d8ce622013c247c4797b9bd
- result.txt: 5239 lines, sha256 5c9168bb44a9b0d34381dbb3686799ec6af751559a00ec083d6dc30548002ad7
- Actual turn count: 35 (includes delivery turn).
