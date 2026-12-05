# S370 R370 Card A Summary - resource-entry identity and helper 0x3c978a ABI

## Verdict

H1 is supported with a qualification: the pushed values are RVAs into .rsrc resource leaf bytes, and helper 0x7c978a treats its stack argument as a character/string-oriented value (it reads and forwards the argument into character-conversion code). H2 (opaque ID/handle, no dereference) and H3 (undecidable) are rejected. No object-model/vtable claim is supported.

## Input hashes (all asserted, all PASS)

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (start 73201cc0, end f67476)
- symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (start 4446f4f6, end f73688)
- r369 sha256: 931c19d7944298f7f2895e4675dd748e400a8ece9dcff7894225b532e8231601 (start 931c19d7, end 231601)
- ImageBase: 0x400000 (decimal 4194304); PE assert PASS.

## Three pushed values: exact resource entries (RVA interpretation)

Each literal push immediate, when read as an RVA, lands inside exactly one .rsrc leaf. When read as a literal VA (base added), it lands in .text instruction bytes instead.

- 0x77b8c0 (decimal 7846080): type 16, name 1, lang 1033; entry RVA 0x77b5f0 (7843568), size 0x408 (1032), offset 0x2d0 (720). Section .rsrc. First bytes: 65006e0061006d0065000000530075006e002e00650078006500000020000000 (UTF-16LE "ename\0Sun.exe\0..." then data). Literal-as-VA would be RVA 0x37b8c0 (3651776) in .text.
- 0x77c9c0 (decimal 7850432): type 3, name 4, lang 1033; entry RVA 0x77c370 (7848304), size 0x8a8 (2216), offset 0x650 (1616). Section .rsrc. First bytes at push: 6a255e909e9e33ca976626921b182f923eec000000000000000000003c7d1661. Literal-as-VA would be RVA 0x37c9c0 (3656128) in .text.
- 0x77ced0 (decimal 7851728): type 14, name 161, lang 1033; entry RVA 0x77cec0 (7849664), size 0x14 (20), offset 0x10 (16). Section .rsrc. First bytes at push: 00000600000000002800000010000000200000000100040000000000c0000000. Literal-as-VA would be RVA 0x37ced0 (3657424) in .text.

Fake control: RVA 0x779999 (7842521) matches 0 resource leaves; section .rsrc but no entry contains it. PASS.

## Push sites and call sites (positive controls)

- Push site RVA 0x37b8a8 (3651752), bytes 68 c0 b8 77 00; encoded immediate 0x77b8c0 occurs exactly 1 time in .text.
- Push site RVA 0x37c9a2 (3656098), bytes 68 c0 c9 77 00; encoded immediate 0x77c9c0 occurs exactly 1 time in .text.
- Push site RVA 0x37ceb2 (3657394), bytes 68 d0 ce 77 00; encoded immediate 0x77ced0 occurs exactly 1 time in .text.
- Call 1 at RVA 0x37b8ad (3651757), bytes e8 d8 de 04 00, rel32 0x0004ded8 (319192), target RVA 0x3c978a (3970954), VA 0x7c978a (8165258).
- Call 2 at RVA 0x37c9b6 (3656118), bytes e8 cf cd 04 00, rel32 0x0004cdcf (314831), target RVA 0x3c978a (3970954), VA 0x7c978a (8165258).
- Call 3 at RVA 0x37cec6 (3657414), bytes e8 bf c8 04 00, rel32 0x0004c8bf (313535), target RVA 0x3c978a (3970954), VA 0x7c978a (8165258).
- All 3 push sites and all 3 E8 calls to helper: PASS. Each call lies within 20 bytes after its push; sites 2 and 3 include intervening mov [mem],eax stores.

## Helper body 0x7c978a (RVA 0x3c978a), first 256 bytes, 91 instructions

First instruction: 007c978a ff742404 push dword ptr [esp + 4] - a direct read of the first stack argument. It is forwarded via call 0x7c970c (007c978e e879ffffff). Other reads of the same argument in the bounded window: 007c9850 mov eax,[ebp+8] and 007c986d mov ebx,[ebp+8]. Total argument reads: 3.

Fake control: reads of [ebp+0xc] (fake second argument) in the first window: 0. PASS.

Downstream windows:
- 0x7c970c (RVA 0x3c970c), 64 bytes, 18 instructions: length/boundary checks using global buffers at 0xb78bc0/0xb78bbc and calls to 0x7d107d/0x7d0f45. No dereference of the pushed value as a resource pointer here.
- 0x7c98a0 (RVA 0x3c98a0), 160 bytes, 53 instructions: character conversion. Contains 0x61..0x7a lowercase range checks (at 0x7c9853/0x7c985c), 0x100 threshold (at 0x7c9870), MBCS table test byte ptr [edx+ecx*2+1] at 0x7c98ae, Unicode/table read mov ax,word ptr [ecx+eax*2] at 0x7c9932, and and eax,0x103 at 0x7c9936. This is character/string semantics, not an opaque resource ID.

## Symbols crosscheck

- symbols.json image_base string "00400000" (4194304). classes count 988.
- Nearest symbol to helper VA 0x7c978a: 0x7c8ab7 type_info vfunc, distance 0xcd3 (3283). Not an exact match.
- Nearest symbols to resource VA 0xb7b8c0: 0x87da10 _com_error type_descriptor_va, distance 0x2fdeb0 (3140784). Not an exact match.
- Nearest to 0xb7c9c0: 0x87da10 _com_error, distance 0x2fefb0 (3145136). Not exact.
- Nearest to 0xb7ced0: 0x87da10 _com_error, distance 0x2ff4c0 (3146432). Not exact.
- Nearest to literal VAs 0x77b8c0 etc.: PlayerProfile/CreateGameDialogControl vfuncs at distances 0x330..0x1ea0. Not exact.
- Fake symbol name ZZZ_no_such_symbol_R370_CardA_9f3a1 is absent from classes. PASS.

## Vtable / object model

No slot table with plausible code pointers was shown at any pushed value. Read as VAs the values fall into .text instruction bytes, not aligned dword code-pointer tables. Helper 0x7c978a has a plain cdecl stack-argument prologue and ret, with no vtable-indirect call sourced from the argument. Vtable claim: NOT SUPPORTED.

## Invariants (exact ends)

- n_targets 3, n_push_sites 3, n_call_sites 3, n_matched_targets 3, n_calls_to_helper 3, n_fake_matches 0, n_resource_leaves 113, n_arg0_reads 3, helper_insn_count 91, downstream_insn_counts [18, 53]. All PASS.
- evidence.txt 398 lines, 32095 bytes. result.json 398 lines, 8323 bytes. evidence.py 389 lines, 17457 bytes. SUMMARY_A.md 69 lines, 6047 bytes. CR count 0, backtick count 0, NUL count 0, LF-terminated for all four files.
- actual_harness_turns: null (not provided by harness).

## Files

- /home/t628/projects/ra2-campaign-forge/_r370/cardA/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r370/cardA/evidence.txt
- /home/t628/projects/ra2-campaign-forge/_r370/cardA/result.json
- /home/t628/projects/ra2-campaign-forge/_r370/cardA/SUMMARY_A.md
