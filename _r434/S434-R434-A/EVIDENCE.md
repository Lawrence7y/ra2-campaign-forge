S434-R434-A EVIDENCE - 0x47AAC0/0x47ADC0 direct callers and this-origin
== META ==
TASK: S434-R434-A | ROLE: executor | FAMILY: hy4 | PROVIDER: magpie-anthropic | MODEL: work/cn:hy4flash-free
ROUNDS_USED: 7 (task 2436, requested 80) | OVERTIME: none
SCOPE: .text E8/E9 direct refs to the two targets only; <=0x40 before-window per site; <=0x100 site window; no detail=True on whole .text; no scan of 0x7e1668/0x7e3a2c/0x89e410 neighborhoods.
== EXE CHECK ==
PATH: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256_MEASURED: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_EXPECTED: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_MATCH: True
== .text SECTION ==
ImageBase=0x00400000 .text VA=0x00401000 RVA=0x00001000 raw=0x00001000 raw_size=0x003E0000
== DIRECT E8/E9 CALL SITES (rel32 verified: cva+5+rel==target) ==
TARGET 0x47AAC0: E8_count=1 E9_count=0 total=1
  0x004A837F op=E8 rel32=-186564 -> 0x0047AAC0 (verify=OK)
TARGET 0x47ADC0: E8_count=1 E9_count=0 total=1
  0x006BEA61 op=E8 rel32=-2374822 -> 0x0047ADC0 (verify=OK)
== CONTROLS ==
POSITIVE E8->0x431B80 count=251 (expect >0) PASS
  0x004014CC rel32=+198319
  0x00401567 rel32=+198164
  0x00401959 rel32=+197154
  0x004019C0 rel32=+197051
  0x00406C87 rel32=+175860
  0x00428D87 rel32=+36340
  0x00428DCD rel32=+36270
  0x0045F120 rel32=-185765
NEGATIVE E8->0x47AAC1 count=0 (expect 0) PASS
== INDIRECT REFERENCES ==
u32 const 0x47AAC0 occurrences in file: 0 ; u32 const 0x47ADC0 occurrences: 0
FF15/FF25[abs] whose slot value == either target: 0
FF15/FF25 opcodes in .text (total, not filtered): 4245
FF55/FF75 (ebp-relative, cannot resolve statically) in .text: 1897
-- SITE A0 @ 0x004A837F --
BEFORE_0x40_FULL_DISASM:
  004A833F  clc      
  004A8340  je       0x4a8359
  004A8342  cmp      edi, -1
  004A8345  je       0x4a8359
  004A8347  cmp      edi, -2
  004A834A  je       0x4a8359
  004A834C  mov      ecx, dword ptr [0xa8e950]
  004A8352  inc      ebx
  004A8353  cmp      ebx, ecx
  004A8355  jl       0x4a830a
  004A8357  jmp      0x4a835d
  004A8359  mov      dword ptr [esp + 0x10], esi
  004A835D  mov      ecx, dword ptr [esp + 0x10]
  004A8361  test     ecx, ecx
  004A8363  jg       0x4a837a
  004A8365  mov      ecx, dword ptr [esp + 0x14]
  004A8369  push     edi
  004A836A  mov      eax, dword ptr [ecx]
  004A836C  call     dword ptr [eax + 4]
  004A836F  test     al, al
  004A8371  je       0x4a83ad
  004A8373  mov      ebp, 0x12c
  004A8378  jmp      0x4a82fe
  004A837A  call     0x47ada0
  004A837F  call     0x47aac0
PARAM_SOURCE_CLASS: NONE
PARAM_DETAILS:
  ECX_MOV_MEM[abs+11069776] 004A834C  mov      ecx, dword ptr [0xa8e950]
  CALL/JMP_TARGET 004A835D
  ECX_MOV_MEM[esp+16] 004A835D  mov      ecx, dword ptr [esp + 0x10]
  ECX_MOV_MEM[esp+20] 004A8365  mov      ecx, dword ptr [esp + 0x14]
  PUSH 004A8369  push     edi
  CALL/JMP_TARGET 004A82FE
  CALL/JMP_TARGET 0047ADA0
AFTER_0x20_FULL_DISASM:
  004A8384  mov      ebx, dword ptr [esp + 0x14]
  004A8388  cmp      edi, -1
  004A838B  jle      0x4a83b9
  004A838D  cmp      dword ptr [0x81ffb0], edi
  004A8393  je       0x4a83b9
  004A8395  mov      dword ptr [0x81ffb0], edi
  004A839B  mov      edx, dword ptr [ebx]
  004A839D  push     edi
  004A839E  mov      ecx, ebx
  004A83A0  call     dword ptr [edx + 8]
  004A83A3  pop      edi
POST_REUSE_HITS: 2
  STACK[esp+20] 004A8384  mov      ebx, dword ptr [esp + 0x14]
  ECX 004A839E  mov      ecx, ebx
-- SITE B0 @ 0x006BEA61 --
BEFORE_0x40_FULL_DISASM:
  006BEA23  add      dword ptr [eax], eax
  006BEA25  call     0x626ff0
  006BEA2A  call     0x5bc300
  006BEA2F  call     0x5f77f0
  006BEA34  call     0x60d440
  006BEA39  call     0x6370a0
  006BEA3E  call     0x72ac40
  006BEA43  call     0x730970
  006BEA48  call     0x552aa0
  006BEA4D  call     0x5be940
  006BEA52  call     0x5db6f0
  006BEA57  call     0x7513f0
  006BEA5C  call     0x7531a0
  006BEA61  call     0x47adc0
PARAM_SOURCE_CLASS: NONE
PARAM_DETAILS:
  CALL/JMP_TARGET 00626FF0
  CALL/JMP_TARGET 005BC300
  CALL/JMP_TARGET 005F77F0
  CALL/JMP_TARGET 0060D440
  CALL/JMP_TARGET 006370A0
  CALL/JMP_TARGET 0072AC40
  CALL/JMP_TARGET 00730970
  CALL/JMP_TARGET 00552AA0
  CALL/JMP_TARGET 005BE940
  CALL/JMP_TARGET 005DB6F0
  CALL/JMP_TARGET 007513F0
  CALL/JMP_TARGET 007531A0
AFTER_0x20_FULL_DISASM:
  006BEA66  mov      eax, dword ptr [0x87f770]
  006BEA6B  cmp      eax, ebx
  006BEA6D  je       0x6bea7e
  006BEA6F  push     eax
  006BEA70  call     0x7c8b3d
  006BEA75  add      esp, 4
  006BEA78  mov      dword ptr [0x87f770], ebx
  006BEA7E  call     0x5da720
POST_REUSE_HITS: 0
== CONCLUSION ==
H1: both have direct E8 AND this/param from 0x431B80 ctor family AND no post reuse.
H2: each has callers but param sources differ / not ctor family -> independent algorithm reuse.
H3: indirect or cross-module only, bytes insufficient.
Direct E8 to A: True (count 1) ; to B: True (count 1)
Indirect abs-call hits to either target: 0 ; u32 const occurrences A=0 B=0
Any CALL_431B80 in 0x40-before windows: False
LEA_STACK/MOV_REG ecx + CALL_431B80 co-occurrence (H1 signature): False
Total POST_REUSE_HITS across both sites: 2
VERDICT: H2
REASON: both targets have exactly one direct E8 caller, but neither 0x40-before window contains a 0x431B80 constructor-family this/param (no CALL_431B80, no LEA_STACK ecx; PARAM_SOURCE_CLASS=NONE at both sites). Consistent with the R433 finding that these clearers read the head from global slot [0x89E410] themselves and take no object parameter from the caller. No absolute indirect reference resolves to either target. Therefore the callers do NOT supply a 0x431B80-family this that is later reclaimed; H1 (same-family reclamation) is not supported. These are the same clear-table algorithm invoked from two distinct contexts (A0 inside a 0x4A8xxx loop; B0 in a 0x6BEAxx batch-destructor chain).
STILL_MISSING:
  1. 0x40-before window may not cover a full ctor sequence; a wider caller-body trace would be needed to fully exclude a 0x431B80 object elsewhere in the caller (out of scope per card).
  2. A0 before-window has an immediate CALL 0x47ADA0 (adjacent, not a target of this card); its relation to 0x47AAC0 is not resolved (needs out-of-scope window).
  3. FF55/FF75 ebp-relative indirect calls (1897) cannot be resolved to a target statically.
  4. Cross-module callers outside this EXE are out of scope (static boundary).
