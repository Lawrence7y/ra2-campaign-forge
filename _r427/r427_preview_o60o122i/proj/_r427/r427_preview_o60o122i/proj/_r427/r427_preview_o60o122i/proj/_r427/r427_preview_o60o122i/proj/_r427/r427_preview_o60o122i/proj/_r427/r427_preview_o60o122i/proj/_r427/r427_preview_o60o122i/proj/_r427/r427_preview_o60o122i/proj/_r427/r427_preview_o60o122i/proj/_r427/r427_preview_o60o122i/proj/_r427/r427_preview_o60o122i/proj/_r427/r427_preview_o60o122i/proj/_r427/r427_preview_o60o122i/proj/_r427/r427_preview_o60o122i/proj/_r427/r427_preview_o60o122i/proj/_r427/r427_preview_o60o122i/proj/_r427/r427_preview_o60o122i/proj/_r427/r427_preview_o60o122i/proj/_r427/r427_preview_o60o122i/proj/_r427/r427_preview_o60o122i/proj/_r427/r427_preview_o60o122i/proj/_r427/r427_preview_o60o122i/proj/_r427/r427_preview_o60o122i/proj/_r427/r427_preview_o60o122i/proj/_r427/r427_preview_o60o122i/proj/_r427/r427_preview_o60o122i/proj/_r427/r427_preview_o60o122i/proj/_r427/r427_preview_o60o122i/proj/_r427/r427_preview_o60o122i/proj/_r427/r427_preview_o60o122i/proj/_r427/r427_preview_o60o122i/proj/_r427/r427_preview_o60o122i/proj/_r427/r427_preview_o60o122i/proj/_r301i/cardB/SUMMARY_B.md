# R301I Card B summary

## Verdict

H2. 0x7c9442 is a bounded allocation retry helper and 0x7c946e is a genuine allocator returning a pointer in eax, but H1 as stated is contradicted by the edge census: 0x7c946e has only one exact E8 in-edge, from 0x7c944d inside 0x7c9442, not multiple independent callers. The claimed use of the returned pointer as an array element or object is also not established: neither strict body contains array indexing or object construction.

## Hashes and inputs

TSV=/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows=1392706
PE=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
image base=0x400000

## Strict body of 0x7c9442

range=0x7c9442..0x7c946d strict_rows=16 summed_byte_length=44
raw=837c2404e07722ff742404e81c00000085c0597516394424087410ff742404e88272000085c05975de33c0c3

Key rows:
- 0x7c9442 cmp dword ptr [esp + 4], -0x20
- 0x7c9447 ja 0x7c946b
- 0x7c9449 push dword ptr [esp + 4]
- 0x7c944d call 0x7c946e
- 0x7c9452 test eax, eax
- 0x7c9455 jne 0x7c946d
- 0x7c9457 cmp dword ptr [esp + 8], eax
- 0x7c945b je 0x7c946d
- 0x7c945d push dword ptr [esp + 4]
- 0x7c9461 call 0x7d06e8
- 0x7c9469 jne 0x7c9449
- 0x7c946b xor eax, eax
- 0x7c946d ret

The -0x20 bound is compared directly against the caller-provided dword at [esp+4]. That same dword is pushed as the allocation argument at 0x7c9449. On success the eax pointer from 0x7c946e is retained and returned at 0x7c946d. On a retry condition the helper calls 0x7d06e8 with [esp+4] and loops to 0x7c9449. On the bound-fail path it returns NULL via xor eax,eax.

## Strict body of 0x7c946e

range=0x7c946e..0x7c94bb strict_rows=30 summed_byte_length=78
raw=568b7424083b3584c587005777216a09e87245000056e88a6600006a098bf8e8c445000083c40c85ff74048bc7eb1c85f675036a015e83c60f83e6f0566a00ff359c8bb700ff1578127e005f5ec3

Key rows:
- 0x7c946f mov esi, dword ptr [esp + 8]
- 0x7c9473 cmp esi, dword ptr [0x87c584]
- 0x7c9484 call 0x7cfb13
- 0x7c9499 mov eax, edi
- 0x7c94a4 add esi, 0xf
- 0x7c94a7 and esi, 0xfffffff0
- 0x7c94b3 call dword ptr [0x7e1278]
- 0x7c94bb ret

This body has a small-allocation path through 0x7cfb13 and a rounded 16-byte allocation path through the indirect pool call at [0x7e1278]. Both paths yield a pointer returned in eax. No array indexing or object construction appears in the strict body.

## E8 in-edge census

- 0x7c9442: 2 exact E8 in-edges, sources 0x7c8e1d and 0x7c943a.
- 0x7c946e: 1 exact E8 in-edge, source 0x7c944d.
- Fake 0x7c9443: 0.
- Fake 0x7c946f: 0.
- Positive control 0x7c9430: 54 exact E8 in-edges including 0x7c97a1.

The single caller of 0x7c946e is the retry helper itself. That is an independent-caller count of one, contradicting the H1 allocator-entry clause.

## Operand census

- 0xb782c4: 3 corpus hits; zero inside either strict body. The wrapper push at 0x7c9430 and comparisons at 0x7d1059 and 0x7d33d5.
- 0xb782c8: 4 corpus hits; zero inside either strict body. All four are in the 0x7d06ca..0x7d06e8 free/retry path.
- Fake 0xb782c5: 0 exact hits.
- Fake 0xb782c9: 0 exact hits.

## Controls

Positive:
- 0x7c9430 push dword ptr [0xb782c4] present: PASS.
- 0x7c97a1 call 0x7c9430 present: PASS.
- Raw PE windows at both entries decode to the TSV bodies: PASS.
- Strict body 0x7c9442 has 16 rows and 44 bytes: PASS.
- Strict body 0x7c946e has 30 rows and 78 bytes: PASS.

Negative:
- Fake entries 0x7c9443 and 0x7c946f have zero exact E8 in-edges: PASS.
- Fake tokens 0xb782c5 and 0xb782c9 have zero exact operand hits: PASS.
- 0xb782c4 and 0xb782c8 have zero exact operand hits inside the two strict bodies: PASS.
- result.txt and this summary contain zero CR bytes and zero backticks: PASS.

## Execution note

Requested turn count=80. Actual tool calls before this summary=8. The final evidence script performs one streaming TSV pass plus bounded PE reads and emits result.txt. No gamemd launch, no whole-text detail disassembly, no edits to shared lead files, and no orphan forensic process.

## Artifacts

- /home/t628/projects/ra2-campaign-forge/_r301i/cardB/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r301i/cardB/result.txt
- /home/t628/projects/ra2-campaign-forge/_r301i/cardB/SUMMARY_B.md
