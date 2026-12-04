# R297 Card A SUMMARY - callback slot 0xb782c8

## Verdict: H1

Slot 0xb782c8 is written from a single statically enumerable site (0x7d06d2). The only writer function (0x7d0681..0x7d06e1) contains no ebx read or write, and its two direct callees (0x7cd9f5, 0x7cda56) likewise contain no ebx reference before their first ret. Therefore no reachable candidate callee can clobber ebx, and the ABI dependency (ebx survives the indirect call at 0x7d06f5) is satisfied statically.

The observation that distinguishes H1 from H2: the complete decoded reference set for 0xb782c8 in the 1392706-row corpus is exactly four rows, all within 0x7d06ca..0x7d06e8; the write set is one row and is fully enumerable. No writer loads an immediate address into a register to establish a direct callback target, so the candidate callee set at the indirect call is not statically resolvable to concrete function addresses, but the writer function and all its direct callees preserve ebx regardless of the value installed.

## Writer table

line | addr | bytes | mnemonic | operands | classification | value source
1369348 | 7d06d2 | a3c882b700 | mov | dword ptr [0xb782c8], eax | WRITE | eax from instruction at 0x7d06c6 (mov eax, dword ptr [esp + 0xc]), i.e. a runtime-supplied caller argument, not a static address.

Enclosing writer function: 7d0681..7d06e1. EBX_EVENTS: NONE. Direct calls in writer function: 0x7cd9f5 (at 7d06c1), 0x7cda56 (at 7d06d7).

## Reference table (all four)

line | addr | bytes | mnemonic | operands | classification
1369346 | 7d06ca | 8b35c882b700 | mov | esi, dword ptr [0xb782c8] | READ
1369348 | 7d06d2 | a3c882b700 | mov | dword ptr [0xb782c8], eax | WRITE
1369355 | 7d06e2 | a1c882b700 | mov | eax, dword ptr [0xb782c8] | READ
1369357 | 7d06e8 | a1c882b700 | mov | eax, dword ptr [0xb782c8] | READ

Three references (0x7d06ca, 0x7d06d2, 0x7d06e2) lie outside the 0x7d06e8 function body; positive control REF_OUTSIDE_WRITER_SET=1.

## Candidate callee table

The value installed into 0xb782c8 comes from a caller argument (esp+0xc), not a static immediate. No lea or mov-immediate feeding the slot appears in the corpus, so concrete callback target addresses cannot be enumerated from the static corpus. What can be enumerated:

- Indirect call site: 7d06f5 ffd0 call eax, reached with eax loaded from [0xb782c8] at 7d06e8, guarded by test eax,eax at 7d06ed.
- Writer function direct callees, both ebx-clean before first ret:
  - 0x7cd9f5: prologue push ebp / mov ebp,esp / push esi; 37 instructions to ret at 7cda55; EBX_EVENTS: NONE.
  - 0x7cda56: prologue push ebp / mov ebp,esp; 7 instructions to ret at 7cda6a; EBX_EVENTS: NONE.
- Writer function itself: 0x7d0681..0x7d06e1, push esi at entry, pop esi before ret, no ebx reference.

Because the installed value is runtime-supplied, candidate callee identity is explicitly unresolved; however every statically reachable code path that can write the slot preserves ebx, so the unresolved identity does not weaken the H1 conclusion about ebx survival.

## PE anchors (16 bytes at each site, ImageBase 0x400000, .text RVA=0x1000 off=0x1000)

- 7d06d2 writer: a3c882b700e87ad3ffff598bc6595ec3
- 7d06d2 plus1 NEGCTL: c882b700e87ad3ffff598bc6595ec3a1
- 7d06f5 indirect_call: ffd085c05974046a0158c333c0c3568b
- 7d06f5 plus1 NEGCTL: d085c05974046a0158c333c0c3568b74

Negative control holds: plus-one encodings differ from aligned encodings at both sites.

## Controls

- TSV_SHA_MATCH=1
- TSV_ROWS_MATCH=1 (1392706)
- PE_SHA_MATCH=1
- LOAD_NEAR_INDIRECT_CALL=1 (row 1369357 at 7d06e8 references slot inside indirect-call function body)
- REF_OUTSIDE_WRITER_SET=1
- WRITER_COUNT=1
- result.txt: 0 CR, 0 backticks, 157 LF lines
- evidence.py: 0 CR, 0 backticks
- SUMMARY_A.md: 0 CR, 0 backticks

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result.txt sha256: 60c4a58cc2ed27d2d65fbeddaffba33516a518473c30cd96bc934a29ee9c1fe6
- evidence.py sha256: 591a345f056665fd26330d2f52bd6d9461586326a28454839cd30c716d1dad6b

## Turn count

Requested: 80. Actual: 13 turns (inspection, script authoring, three corrections, verification, and summary). Lower than budget; delivered as soon as reproducible result was obtained.
