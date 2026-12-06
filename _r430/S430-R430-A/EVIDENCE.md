=== S430-R430-A EVIDENCE (single-shot, v4) ===
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
capstone version: 5.0.7
[0] SHA256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
[0] expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
[0] sha_match = True   filesize = 4825360 (0x49a110)

[1] ImageBase = 0x400000  Machine = 0x14c  NumSections = 5
[1] Section table:
    .text    VA=0x00401000 VSize=0x003df38d RawOff=0x00001000 RawSize=0x003e0000
    .rdata   VA=0x007e1000 VSize=0x00030074 RawOff=0x003e1000 RawSize=0x00031000
    .data    VA=0x00812000 VSize=0x00367be4 RawOff=0x00412000 RawSize=0x0006c000
    .rsrc    VA=0x00b7a000 VSize=0x00018128 RawOff=0x0047e000 RawSize=0x00019000
    .detour  VA=0x00b93000 VSize=0x00002718 RawOff=0x00497000 RawSize=0x00003000
[1] ADDR_BASE = 0x400000 ; .text VA=[0x401000,0x7e038d) raw=[0x1000,0x3e038d) len=0x3df38d
[1] .rdata VA=[0x7e1000,0x811074) len=0x30074

[4-pre] total ret instructions in .text (lite linear scan) = 3503
[4-pre] CAVEAT: coarse ret boundary may misalign on embedded 0xc3 data / non-standard prologues. No symbol inference.

=== [2] FOUR WRITE SITES : raw 12 bytes + detail (card VA vs real anchor) ===

[2] CARD 0x431a87 -> REAL 0x431a8a (delta=+3)  raw12=c7 06 2c 3a 7e 00 ff 15 30 3a 7e 00
     VA=0x431a8a size=6 bytes=c7 06 2c 3a 7e 00 mnemonic=mov op_str=dword ptr [esi], 0x7e3a2c
     operands=MEM:[esi +0] | IMM:0x7e3a2c prefix=[0, 0, 0, 0] regs_write=[] regs_read=[]
     writes_0x7e3a2c = True
     destination_register = esi
     coarse_function entry=0x431a25 exit=0x431af0 (prev_ret=0x431a24 next_ret=0x431aed)

[2] CARD 0x431b78 -> REAL 0x431b78 (delta=+0)  raw12=c7 00 2c 3a 7e 00 c3 90 53 56 8b f1
     VA=0x431b78 size=6 bytes=c7 00 2c 3a 7e 00 mnemonic=mov op_str=dword ptr [eax], 0x7e3a2c
     operands=MEM:[eax +0] | IMM:0x7e3a2c prefix=[0, 0, 0, 0] regs_write=[] regs_read=[]
     writes_0x7e3a2c = True
     destination_register = eax
     coarse_function entry=0x431b14 exit=0x431b7f (prev_ret=0x431b11 next_ret=0x431b7e)

[2] CARD 0x431b89 -> REAL 0x431b89 (delta=+0)  raw12=c7 06 2c 3a 7e 00 3b c3 74 14 38 5e
     VA=0x431b89 size=6 bytes=c7 06 2c 3a 7e 00 mnemonic=mov op_str=dword ptr [esi], 0x7e3a2c
     operands=MEM:[esi +0] | IMM:0x7e3a2c prefix=[0, 0, 0, 0] regs_write=[] regs_read=[]
     writes_0x7e3a2c = True
     destination_register = esi
     coarse_function entry=0x431b7f exit=0x431bc0 (prev_ret=0x431b7e next_ret=0x431bbf)

[2] CARD 0x432614 -> REAL 0x432619 (delta=+5)  raw12=c7 06 2c 3a 7e 00 3b c3 74 14 38 5e
     VA=0x432619 size=6 bytes=c7 06 2c 3a 7e 00 mnemonic=mov op_str=dword ptr [esi], 0x7e3a2c
     operands=MEM:[esi +0] | IMM:0x7e3a2c prefix=[0, 0, 0, 0] regs_write=[] regs_read=[]
     writes_0x7e3a2c = True
     destination_register = esi
     coarse_function entry=0x43260e exit=0x432664 (prev_ret=0x43260d next_ret=0x432661)

=== [3] BACKWARD 0x100 , TRUNCATED at coarse function entry ===
    deterministic classes: DEF_STACK(lea [esp+X]) / DEF_FIXED(mov reg,imm) / DEF_GLOBAL(mov reg,[globalVA])
    NON-deterministic classes: DEF_POP(pop reg) / DEF_CALLRET(call return) / DEF_MEM(mov reg,[reg+disp]) / CALL_PRESERVED?

[3] SITE 0x431a8a (card 0x431a87) dst=esi
     full 0x100 window = [0x43198a,0x431a8a) ; truncated to [0x431a25,0x431a8a) by entry
     linear-scan alignment k=0
     (NO write to esi between entry and site)
     EARLIEST_DETERMINISTIC = NONE  -> H3 candidate (source not fixed in current function)
     first-unknown VA = 0x431a25 (no register write at all in truncated window)
     EXCLUDED (before entry, different function), count=7:
       0x431a23 DEF_POP          pop reg (source = caller stack) ; pop esi
       0x431a1f DEF_POP          pop reg (source = caller stack) ; pop esi
       0x431a11 DEF_MEM          mov_mem [ecx+12] ; mov esi, dword ptr [ecx + 0xc]
       0x431a07 DEF_POP          pop reg (source = caller stack) ; pop esi
       0x4319d9 CALL_PRESERVED?  call return (esi) ; call 0x7c6064
       0x4319c7 DEF_POP          pop reg (source = caller stack) ; pop esi

[3] SITE 0x431b78 (card 0x431b78) dst=eax
     full 0x100 window = [0x431a78,0x431b78) ; truncated to [0x431b14,0x431b78) by entry
     linear-scan alignment k=0
     (NO write to eax between entry and site)
     EARLIEST_DETERMINISTIC = NONE  -> H3 candidate (source not fixed in current function)
     first-unknown VA = 0x431b14 (no register write at all in truncated window)
     EXCLUDED (before entry, different function), count=9:
       0x431b0a DEF_CALLRET      call return (eax) ; call dword ptr [edx + 4]
       0x431b01 DEF_CALLRET      call return (eax) ; call 0x65cac0
       0x431af2 DEF_CALLRET      call return (eax) ; call 0x431dd0
       0x431ae6 DEF_CALLRET      call return (eax) ; call dword ptr [eax + 4]
       0x431ae2 DEF_MEM          mov_mem [esi+0] ; mov eax, dword ptr [esi]
       0x431ad3 DEF_FIXED        xor self -> 0 ; xor eax, eax

[3] SITE 0x431b89 (card 0x431b89) dst=esi
     full 0x100 window = [0x431a89,0x431b89) ; truncated to [0x431b7f,0x431b89) by entry
     linear-scan alignment k=0
     (NO write to esi between entry and site)
     EARLIEST_DETERMINISTIC = NONE  -> H3 candidate (source not fixed in current function)
     first-unknown VA = 0x431b7f (no register write at all in truncated window)
     EXCLUDED (before entry, different function), count=8:
       0x431b0f DEF_POP          pop reg (source = caller stack) ; pop esi
       0x431b0a CALL_PRESERVED?  call return (esi) ; call dword ptr [edx + 4]
       0x431b01 CALL_PRESERVED?  call return (esi) ; call 0x65cac0
       0x431af2 CALL_PRESERVED?  call return (esi) ; call 0x431dd0
       0x431aeb DEF_POP          pop reg (source = caller stack) ; pop esi
       0x431ae6 CALL_PRESERVED?  call return (esi) ; call dword ptr [eax + 4]

[3] SITE 0x432619 (card 0x432614) dst=esi
     full 0x100 window = [0x432519,0x432619) ; truncated to [0x43260e,0x432619) by entry
     linear-scan alignment k=0
     (NO write to esi between entry and site)
     EARLIEST_DETERMINISTIC = NONE  -> H3 candidate (source not fixed in current function)
     first-unknown VA = 0x43260e (no register write at all in truncated window)
     EXCLUDED (before entry, different function), count=14:
       0x43260c DEF_POP          pop reg (source = caller stack) ; pop esi
       0x432607 CALL_PRESERVED?  call return (esi) ; call 0x65cca0
       0x432605 DEF_POP          pop reg (source = caller stack) ; pop esi
       0x4325f8 CALL_PRESERVED?  call return (esi) ; call 0x65cca0
       0x4325f4 DEF_POP          pop reg (source = caller stack) ; pop esi
       0x4325e5 CALL_PRESERVED?  call return (esi) ; call dword ptr [eax + 0x34]

=== [4] DIRECT CALL SITES (strict E8 rel32 byte scan) ===
[4] raw E8 occurrences in .text = 81715

[4] site 0x431a8a coarse_entry=0x431a25 direct_callers_to_coarse_entry=0
     NOTE: no E8 targets the coarse entry exactly; nearby-targets(entry-8..entry+8) = []
     -> coarse ret boundary may not equal true function entry; caller set UNDETERMINED by this method.

[4] site 0x431b78 coarse_entry=0x431b14 direct_callers_to_coarse_entry=0
     NOTE: no E8 targets the coarse entry exactly; nearby-targets(entry-8..entry+8) = []
     -> coarse ret boundary may not equal true function entry; caller set UNDETERMINED by this method.

[4] site 0x431b89 coarse_entry=0x431b7f direct_callers_to_coarse_entry=0
     NOTE: no E8 targets the coarse entry exactly; nearby-targets(entry-8..entry+8) = [(4397952, 251)]
     -> coarse ret boundary may not equal true function entry; caller set UNDETERMINED by this method.

[4] site 0x432619 coarse_entry=0x43260e direct_callers_to_coarse_entry=0
     NOTE: no E8 targets the coarse entry exactly; nearby-targets(entry-8..entry+8) = []
     -> coarse ret boundary may not equal true function entry; caller set UNDETERMINED by this method.

=== [5] CONTROLS ===
[5] POSITIVE 0x431b78 bytes=c7 00 2c 3a 7e 00 c3 90 53 56 8b f1
[5] POSITIVE decode 0x431b78 mov dword ptr [eax], 0x7e3a2c
[5] POSITIVE writes 0x7e3a2c via [eax] = True
[5] NEGATIVE wrong-anchor 0x431b79 bytes=00 2c 3a 7e 00 c3 90 53 56 8b f1 33
[5]   decoded 0x431b79 add byte ptr [edx + edi], ch
[5]   decoded 0x431b7c jle 0x431b7e
[5]   decoded 0x431b7e ret 
[5]   decoded 0x431b7f nop 
[5] NEGATIVE decodes as write-old-table-immediate = False (expected False)
[5] .rdata literal 2c3a7e00:
[5] .rdata literal hits = 0
[5] .rdata total write-mov-to-0x7e3a2c = 0 (expected 0)

=== [6] CONCLUSION ===
| card VA | real VA | dst | deterministic def in [entry,site) | class | direct callers to coarse entry |
|---------|---------|-----|----------------------------------|-------|-------------------------------|
| 0x431a87 | 0x431a8a | esi | NONE | H3 | 0 |
| 0x431b78 | 0x431b78 | eax | NONE | H3 | 0 |
| 0x431b89 | 0x431b89 | esi | NONE | H3 | 0 |
| 0x432614 | 0x432619 | esi | NONE | H3 | 0 |

Aggregate: DEF_STACK=0  DEF_FIXED=0  DEF_GLOBAL=0  NONE(H3)=4
H1=stack-object vptr init family; H2=global/parameter external object; H3=source undeterminable within current function.
Still missing: (a) true function entries (ret-boundary coarse); (b) caller parameter/ecx setup where callers=0;
               (c) semantics of values loaded by pop/call-return (no symbol/runtime inference).
NO symbol/function-name inference. NO data-equivalence promoted to function-pointer semantics. NO calling-convention claim as fact.

--- placeholder fields for lead to fill ---
actual_rounds: __PENDING__
elapsed_seconds: 3.230 (script wall time only)
OVERTIME: __PENDING__
