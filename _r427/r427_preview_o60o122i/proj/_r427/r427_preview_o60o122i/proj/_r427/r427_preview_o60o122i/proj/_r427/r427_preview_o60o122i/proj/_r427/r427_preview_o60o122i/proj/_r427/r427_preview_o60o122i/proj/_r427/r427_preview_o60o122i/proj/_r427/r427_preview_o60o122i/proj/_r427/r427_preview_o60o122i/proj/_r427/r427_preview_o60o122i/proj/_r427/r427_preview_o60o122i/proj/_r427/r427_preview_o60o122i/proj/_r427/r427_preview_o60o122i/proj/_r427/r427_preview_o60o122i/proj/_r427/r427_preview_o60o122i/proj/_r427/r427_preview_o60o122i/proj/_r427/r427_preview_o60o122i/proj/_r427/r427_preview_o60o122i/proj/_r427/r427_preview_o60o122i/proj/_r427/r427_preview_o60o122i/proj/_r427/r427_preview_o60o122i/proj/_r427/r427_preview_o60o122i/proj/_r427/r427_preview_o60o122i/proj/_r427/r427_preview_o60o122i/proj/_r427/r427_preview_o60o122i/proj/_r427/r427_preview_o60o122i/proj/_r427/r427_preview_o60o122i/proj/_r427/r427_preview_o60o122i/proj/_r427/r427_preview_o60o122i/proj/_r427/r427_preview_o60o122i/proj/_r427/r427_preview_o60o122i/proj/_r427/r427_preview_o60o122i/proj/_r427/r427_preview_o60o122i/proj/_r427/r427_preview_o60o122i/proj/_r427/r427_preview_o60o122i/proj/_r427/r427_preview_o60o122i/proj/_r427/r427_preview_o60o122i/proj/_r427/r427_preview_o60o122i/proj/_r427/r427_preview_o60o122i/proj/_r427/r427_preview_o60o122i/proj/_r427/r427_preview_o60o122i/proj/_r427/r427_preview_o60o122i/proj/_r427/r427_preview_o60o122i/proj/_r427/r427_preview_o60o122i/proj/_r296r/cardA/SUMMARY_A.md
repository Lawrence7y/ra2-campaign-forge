# S296R-R25 Card A Summary

## Verdict

H1 is supported. The distinguishing observation is that both installer entry addresses have zero TSV rows containing them in any operand field, so they have zero direct call and zero direct jmp references. Their immediate preceding TSV rows numerically fall through into the entries, but both predecessors are ret 4 at 0x499cbd and 0x499d9d; neither is a non-returning predecessor inside its own contiguous function.

## Provenance and hashes

- TSV path: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Expected TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV sha256 match: yes
- TSV row count: 1392706
- Expected TSV row count: 1392706
- TSV row count match: yes
- PE path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Expected PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PE sha256 match: yes
- PE image base: 0x400000, matching the expected 0x400000
- result.txt full-file sha256: d1514d7d45ad74ded00f5bd20c511149c778729781a48d06c1770fe828c970ff
- result.txt body sha256: 8a4ab447f4a8b15b1cd1c67bca486147267ab225786a76feb170c3b8568d47df
- result.txt bytes: 28146
- result.txt lines: 494

## Exact entry reference counts

- 0x499cc0 substring rows: 0
- 0x499cc0 token-exact rows: 0
- 0x499cc0 direct call or jmp rows: 0
- 0x499da0 substring rows: 0
- 0x499da0 token-exact rows: 0
- 0x499da0 direct call or jmp rows: 0
- Total direct call or jmp references to both entries: 0
- Total fall-through predecessors inside either contiguous function: 0

## Contiguous function bodies

Entry 0x499cc0 body: 13 rows from 0x499cbd through 0x499cdd.

   00499cbd c20400 ret 4 len=3
   00499cc0 8a442404 mov al, byte ptr [esp + 4] len=4
   00499cc4 56 push esi len=1
   00499cc5 8bf1 mov esi, ecx len=2
   00499cc7 a801 test al, 1 len=2
   00499cc9 c706885b7e00 mov dword ptr [esi], 0x7e5b88 len=6
   00499ccf 7409 je 0x499cda len=2
   00499cd1 56 push esi len=1
   00499cd2 e866ee3200 call 0x7c8b3d len=5
   00499cd7 83c404 add esp, 4 len=3
   00499cda 8bc6 mov eax, esi len=2
   00499cdc 5e pop esi len=1
   00499cdd c20400 ret 4 len=3

Entry 0x499da0 body: 13 rows from 0x499d9d through 0x499dbd.

   00499d9d c20400 ret 4 len=3
   00499da0 8a442404 mov al, byte ptr [esp + 4] len=4
   00499da4 56 push esi len=1
   00499da5 8bf1 mov esi, ecx len=2
   00499da7 a801 test al, 1 len=2
   00499da9 c706a05b7e00 mov dword ptr [esi], 0x7e5ba0 len=6
   00499daf 7409 je 0x499dba len=2
   00499db1 56 push esi len=1
   00499db2 e886ed3200 call 0x7c8b3d len=5
   00499db7 83c404 add esp, 4 len=3
   00499dba 8bc6 mov eax, esi len=2
   00499dbc 5e pop esi len=1
   00499dbd c20400 ret 4 len=3

Both bodies end in c20400 ret 4. The ret 4 row at the start of each displayed range is the preceding function terminator, not an instruction inside the installer.

## Fall-through checks

- 0x499cc0 preceding TSV row: 0x499cbd, bytes c20400, mnemonic ret, operand 4, length 3, next address 0x499cc0. Numeric fall-through yes. Inside own body yes, but preceding row is ret yes, so fall-through inside own function no.
- 0x499da0 preceding TSV row: 0x499d9d, bytes c20400, mnemonic ret, operand 4, length 3, next address 0x499da0. Numeric fall-through yes. Inside own body yes, but preceding row is ret yes, so fall-through inside own function no.

## Vtable operand references

- 0x7e5b88 substring rows: 58
- 0x7e5b88 token-exact rows: 58
- 0x7e5b88 mnemonic groups: mov only, count 58
- 0x7e5b88 writer candidates: 58
- 0x7e5ba0 substring rows: 52
- 0x7e5ba0 token-exact rows: 52
- 0x7e5ba0 mnemonic groups: mov only, count 52
- 0x7e5ba0 writer candidates: 52
- Writer rows with exact bytes c706885b7e00 or c706a05b7e00 all have mnemonic mov and operand dword ptr [esi], vtable address. The exact row list is in result.txt section 4.

## PE anchors and controls

- VA 0x499cc0, file offset 0x99cc0, section .text, first 12 bytes: 8a442404568bf1a801c70688
- VA 0x499da0, file offset 0x99da0, section .text, first 12 bytes: 8a442404568bf1a801c706a0
- VA 0x499cc1 plus-one control, first 12 bytes: 442404568bf1a801c706885b; differs from aligned bytes yes
- VA 0x499da1 plus-one control, first 12 bytes: 442404568bf1a801c706a05b; differs from aligned bytes yes
- Vtable 0x7e5b88, file offset 0x3e5b88, section .rdata, first 16 bytes: c09c490050914c0050914c0050914c00
- Vtable 0x7e5b88 first four dwords: 0x00499cc0, 0x004c9150, 0x004c9150, 0x004c9150
- Vtable 0x7e5ba0, file offset 0x3e5ba0, section .rdata, first 16 bytes: a09d490050914c0050914c0000000000
- Vtable 0x7e5ba0 first four dwords: 0x00499da0, 0x004c9150, 0x004c9150, 0x00000000
- Vtable first slots differ: yes, 0x00499cc0 versus 0x00499da0
- Expected writer byte patterns c706885b7e00 and c706a05b7e00 are present in the vtable-writer mov rows inside the function bodies, but no TSV row with operand 0x499cc0 or 0x499da0 exists, so the positive entry-address operand control is zero.
- Both contiguous bodies end in ret 4: yes

## Turn count

Requested: 80 turns.
Actual: 10 assistant turns to final files, counting the initial inspection, script write, four script edits, five generation or verification batches, and this summary write. No dynamic execution and no whole .text detail disassembly were used.

## Scope

No runtime call landing point, object identity, or allocation result is inferred. Such claims belong to win-main dynamic work.
