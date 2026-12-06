# S447-R447-A EVIDENCE

```text
S447-R447-A EVIDENCE — 0x7CF7BD leaf return source and 0x7CF7E8 second-argument provenance
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256 observed: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 match: True
VA->raw rule used: VA - 0x400000
实际轮次: __TO_BE_FILLED__
OVERTIME: __TO_BE_FILLED__
Mode: static bytes + Capstone x86-32 only; gamemd.exe not launched; no runtime identity/func-ptr inference.

== PE section mapping sanity ==
0x007cf7bd section=.text section_raw=0x3cf7bd subtract_raw=0x3cf7bd match=True executable=True
0x007cf7f1 section=.text section_raw=0x3cf7f1 subtract_raw=0x3cf7f1 match=True executable=True
0x007cfb03 section=.text section_raw=0x3cfb03 subtract_raw=0x3cfb03 match=True executable=True
0x007c93f0 section=.text section_raw=0x3c93f0 subtract_raw=0x3c93f0 match=True executable=True
0x007d0f80 section=.text section_raw=0x3d0f80 subtract_raw=0x3d0f80 match=True executable=True
0x007d0fd8 section=.text section_raw=0x3d0fd8 subtract_raw=0x3d0fd8 match=True executable=True
0x007d101c section=.text section_raw=0x3d101c subtract_raw=0x3d101c match=True executable=True

== 0x7CF7BD leaf function, detail=True, VA..first ret ==
0x007cf7bd  a1948bb700           mov      eax, dword ptr [0xb78b94]            EAX_DEF=eax op0=eax:W | op1=[0xb78b94]:R
0x007cf7c2  8d0c80               lea      ecx, [eax + eax*4]                   op0=ecx:W | op1=[eax+eax*4]:R
0x007cf7c5  a1988bb700           mov      eax, dword ptr [0xb78b98]            EAX_DEF=eax op0=eax:W | op1=[0xb78b98]:R
0x007cf7ca  8d0c88               lea      ecx, [eax + ecx*4]                   op0=ecx:W | op1=[eax+ecx*4]:R
0x007cf7cd  3bc1                 cmp      eax, ecx                             EAX_READ=eax op0=eax:R | op1=ecx:R implicitW=eflags
0x007cf7cf  7314                 jae      0x7cf7e5                             op0=0x7cf7e5:- implicitR=eflags
0x007cf7d1  8b542404             mov      edx, dword ptr [esp + 4]             op0=edx:W | op1=[esp+0x4]:R
0x007cf7d5  2b500c               sub      edx, dword ptr [eax + 0xc]           op0=edx:RW | op1=[eax+0xc]:R implicitW=eflags
0x007cf7d8  81fa00001000         cmp      edx, 0x100000                        op0=edx:R | op1=0x100000:- implicitW=eflags
0x007cf7de  7207                 jb       0x7cf7e7                             op0=0x7cf7e7:- implicitR=eflags
0x007cf7e0  83c014               add      eax, 0x14                            EAX_DEF=eax EAX_READ=eax op0=eax:RW | op1=0x14:- implicitW=eflags
0x007cf7e3  ebe8                 jmp      0x7cf7cd                             op0=0x7cf7cd:-
0x007cf7e5  33c0                 xor      eax, eax                             EAX_DEF=eax EAX_READ=eax,eax op0=eax:RW | op1=eax:R implicitW=eflags
0x007cf7e7  c3                   ret                                            implicitW=esp implicitR=esp
leaf extent: 0x7cf7bd .. 0x7cf7e8 (43 bytes), first ret at 0x7cf7e7

== 0x7CF7BD boundary alignment check (+/-0x20 raw hex) ==
before[-0x20]: 25908bb700008325948bb700006a01a38c8bb700c705848bb7001000000058c3
at_entry[0x00]: a1948bb7008d0c80a1988bb7008d0c883bc173148b5424042b500c81fa000010
after_ret:      558bec83ec148b550c8b4d0853568b41108bf22b710c8b5afc83c2fc57c1ee0f
0x007cf79d  25908bb700           and      eax, 0xb78b90                        CONTEXT
0x007cf7a2  008325948bb7         add      byte ptr [ebx - 0x48746bdb], al      CONTEXT
0x007cf7a8  0000                 add      byte ptr [eax], al                   CONTEXT
0x007cf7aa  6a01                 push     1                                    CONTEXT
0x007cf7ac  a38c8bb700           mov      dword ptr [0xb78b8c], eax            CONTEXT
0x007cf7b1  c705848bb70010000000 mov      dword ptr [0xb78b84], 0x10           CONTEXT
0x007cf7bb  58                   pop      eax                                  CONTEXT
0x007cf7bc  c3                   ret                                           CONTEXT
0x007cf7bd  a1948bb700           mov      eax, dword ptr [0xb78b94]            IN_LEAF
0x007cf7c2  8d0c80               lea      ecx, [eax + eax*4]                   IN_LEAF
0x007cf7c5  a1988bb700           mov      eax, dword ptr [0xb78b98]            IN_LEAF
0x007cf7ca  8d0c88               lea      ecx, [eax + ecx*4]                   IN_LEAF
0x007cf7cd  3bc1                 cmp      eax, ecx                             IN_LEAF
0x007cf7cf  7314                 jae      0x7cf7e5                             IN_LEAF
0x007cf7d1  8b542404             mov      edx, dword ptr [esp + 4]             IN_LEAF
0x007cf7d5  2b500c               sub      edx, dword ptr [eax + 0xc]           IN_LEAF
0x007cf7d8  81fa00001000         cmp      edx, 0x100000                        IN_LEAF
0x007cf7de  7207                 jb       0x7cf7e7                             IN_LEAF
0x007cf7e0  83c014               add      eax, 0x14                            IN_LEAF
0x007cf7e3  ebe8                 jmp      0x7cf7cd                             IN_LEAF
0x007cf7e5  33c0                 xor      eax, eax                             IN_LEAF
0x007cf7e7  c3                   ret                                           IN_LEAF
0x007cf7e8  55                   push     ebp                                  CONTEXT
0x007cf7e9  8bec                 mov      ebp, esp                             CONTEXT
0x007cf7eb  83ec14               sub      esp, 0x14                            CONTEXT
0x007cf7ee  8b550c               mov      edx, dword ptr [ebp + 0xc]           CONTEXT
0x007cf7f1  8b4d08               mov      ecx, dword ptr [ebp + 8]             CONTEXT
0x007cf7f4  53                   push     ebx                                  CONTEXT
0x007cf7f5  56                   push     esi                                  CONTEXT
0x007cf7f6  8b4110               mov      eax, dword ptr [ecx + 0x10]          CONTEXT
0x007cf7f9  8bf2                 mov      esi, edx                             CONTEXT
0x007cf7fb  2b710c               sub      esi, dword ptr [ecx + 0xc]           CONTEXT
0x007cf7fe  8b5afc               mov      ebx, dword ptr [edx - 4]             CONTEXT
0x007cf801  83c2fc               add      edx, -4                              CONTEXT
0x007cf804  57                   push     edi                                  CONTEXT
0x007cf805  c1ee0f               shr      esi, 0xf                             CONTEXT
Boundary note: CONTEXT decoding from entry-0x20 may be misaligned; authoritative function body is the detail=True block above.

== literal byte counts, whole file ==
0xB78B90         pattern4=908bb700 count4=21 pattern5=908bb70000 count5=3
0xB78B88         pattern4=888bb700 count4=8 pattern5=888bb70000 count5=0
0xB78B8C         pattern4=8c8bb700 count4=4 pattern5=8c8bb70000 count5=0
0xB78B94         pattern4=948bb700 count4=16 pattern5=948bb70000 count5=1
0xB78B8E(fake)   pattern4=8e8bb700 count4=0 pattern5=8e8bb70000 count5=0

== whole-file E8 rel32 scan ==
total_E8_opcode_bytes=82661
xref target 0x7cf7bd: all-file count=3 executable-section count=3
  caller=0x007c93f9 rel32=0x63bf raw=0x3c93f9 section=.text exec=True
  caller=0x007d0f88 rel32=-0x17d0 raw=0x3d0f88 section=.text exec=True
  caller=0x007d108a rel32=-0x18d2 raw=0x3d108a section=.text exec=True
xref target 0x7cf7e8: all-file count=3 executable-section count=3
  caller=0x007c9406 rel32=0x63dd raw=0x3c9406 section=.text exec=True
  caller=0x007d0fd8 rel32=-0x17f5 raw=0x3d0fd8 section=.text exec=True
  caller=0x007d101c rel32=-0x1839 raw=0x3d101c section=.text exec=True

== call windows detail=True ==
--- W1: 0x7c93f0..0x7c9408 ---
0x007c93f0  3d6a09e8fd           cmp      eax, 0xfde8096a                      op0=eax:R | op1=0xfde8096a:- implicitW=eflags
0x007c93f5  45                   inc      ebp                                  op0=ebp:RW implicitW=eflags
0x007c93f6  0000                 add      byte ptr [eax], al                   op0=[eax]:RW | op1=al:R implicitW=eflags
0x007c93f8  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
0x007c93f9  e8bf630000           call     0x7cf7bd                             op0=0x7cf7bd:- implicitW=esp implicitR=esp,eip
0x007c93fe  59                   pop      ecx                                  op0=ecx:W implicitW=esp implicitR=esp
0x007c93ff  85c0                 test     eax, eax                             op0=eax:R | op1=eax:R implicitW=eflags
0x007c9401  59                   pop      ecx                                  op0=ecx:W implicitW=esp implicitR=esp
0x007c9402  7413                 je       0x7c9417                             op0=0x7c9417:- implicitR=eflags
0x007c9404  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
0x007c9405  50                   push     eax                                  op0=eax:R implicitW=esp implicitR=esp
NO_DIRECT_CALL_TO_0x7CF7E8_IN_WINDOW

--- W2: 0x7d0f80..0x7d0fd9 ---
0x007d0f80  6a09                 push     9                                    op0=0x9:- implicitW=esp implicitR=esp
0x007d0f82  e86ecaffff           call     0x7cd9f5                             op0=0x7cd9f5:- implicitW=esp implicitR=esp,eip
0x007d0f87  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d0f88  e830e8ffff           call     0x7cf7bd                             op0=0x7cf7bd:- implicitW=esp implicitR=esp,eip
0x007d0f8d  59                   pop      ecx                                  op0=ecx:W implicitW=esp implicitR=esp
0x007d0f8e  89450c               mov      dword ptr [ebp + 0xc], eax           op0=[ebp+0xc]:W | op1=eax:R
0x007d0f91  85c0                 test     eax, eax                             op0=eax:R | op1=eax:R implicitW=eflags
0x007d0f93  59                   pop      ecx                                  op0=ecx:W implicitW=esp implicitR=esp
0x007d0f94  0f8494000000         je       0x7d102e                             op0=0x7d102e:- implicitR=eflags
0x007d0f9a  3b3584c58700         cmp      esi, dword ptr [0x87c584]            op0=esi:R | op1=[0x87c584]:R implicitW=eflags
0x007d0fa0  7742                 ja       0x7d0fe4                             op0=0x7d0fe4:- implicitR=eflags
0x007d0fa2  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
0x007d0fa3  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d0fa4  50                   push     eax                                  op0=eax:R implicitW=esp implicitR=esp
0x007d0fa5  e81ef0ffff           call     0x7cffc8                             op0=0x7cffc8:- implicitW=esp implicitR=esp,eip
0x007d0faa  83c40c               add      esp, 0xc                             op0=esp:RW | op1=0xc:- implicitW=eflags
0x007d0fad  85c0                 test     eax, eax                             op0=eax:R | op1=eax:R implicitW=eflags
0x007d0faf  7404                 je       0x7d0fb5                             op0=0x7d0fb5:- implicitR=eflags
0x007d0fb1  8bfb                 mov      edi, ebx                             op0=edi:W | op1=ebx:R
0x007d0fb3  eb2b                 jmp      0x7d0fe0                             op0=0x7d0fe0:-
0x007d0fb5  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
0x007d0fb6  e858ebffff           call     0x7cfb13                             op0=0x7cfb13:- implicitW=esp implicitR=esp,eip
0x007d0fbb  8bf8                 mov      edi, eax                             op0=edi:W | op1=eax:R
0x007d0fbd  59                   pop      ecx                                  op0=ecx:W implicitW=esp implicitR=esp
0x007d0fbe  85ff                 test     edi, edi                             op0=edi:R | op1=edi:R implicitW=eflags
0x007d0fc0  7422                 je       0x7d0fe4                             op0=0x7d0fe4:- implicitR=eflags
0x007d0fc2  8b43fc               mov      eax, dword ptr [ebx - 4]             op0=eax:W | op1=[ebx+-0x4]:R
0x007d0fc5  48                   dec      eax                                  op0=eax:RW implicitW=eflags
0x007d0fc6  3bc6                 cmp      eax, esi                             op0=eax:R | op1=esi:R implicitW=eflags
0x007d0fc8  7202                 jb       0x7d0fcc                             op0=0x7d0fcc:- implicitR=eflags
0x007d0fca  8bc6                 mov      eax, esi                             op0=eax:W | op1=esi:R
0x007d0fcc  50                   push     eax                                  op0=eax:R implicitW=esp implicitR=esp
0x007d0fcd  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d0fce  57                   push     edi                                  op0=edi:R implicitW=esp implicitR=esp
0x007d0fcf  e84cfaffff           call     0x7d0a20                             op0=0x7d0a20:- implicitW=esp implicitR=esp,eip
0x007d0fd4  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d0fd5  ff750c               push     dword ptr [ebp + 0xc]                op0=[ebp+0xc]:R implicitW=esp implicitR=esp
NO_DIRECT_CALL_TO_0x7CF7E8_IN_WINDOW

--- W3: 0x7d0fd8..0x7d101d ---
0x007d0fd8  e80be8ffff           call     0x7cf7e8                             op0=0x7cf7e8:- implicitW=esp implicitR=esp,eip
0x007d0fdd  83c414               add      esp, 0x14                            op0=esp:RW | op1=0x14:- implicitW=eflags
0x007d0fe0  85ff                 test     edi, edi                             op0=edi:R | op1=edi:R implicitW=eflags
0x007d0fe2  7540                 jne      0x7d1024                             op0=0x7d1024:- implicitR=eflags
0x007d0fe4  85f6                 test     esi, esi                             op0=esi:R | op1=esi:R implicitW=eflags
0x007d0fe6  7503                 jne      0x7d0feb                             op0=0x7d0feb:- implicitR=eflags
0x007d0fe8  6a01                 push     1                                    op0=0x1:- implicitW=esp implicitR=esp
0x007d0fea  5e                   pop      esi                                  op0=esi:W implicitW=esp implicitR=esp
0x007d0feb  83c60f               add      esi, 0xf                             op0=esi:RW | op1=0xf:- implicitW=eflags
0x007d0fee  83e6f0               and      esi, 0xfffffff0                      op0=esi:RW | op1=0xfffffff0:- implicitW=eflags
0x007d0ff1  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
0x007d0ff2  6a00                 push     0                                    op0=0x0:- implicitW=esp implicitR=esp
0x007d0ff4  ff359c8bb700         push     dword ptr [0xb78b9c]                 op0=[0xb78b9c]:R implicitW=esp implicitR=esp
0x007d0ffa  ff1578127e00         call     dword ptr [0x7e1278]                 op0=[0x7e1278]:R implicitW=esp implicitR=esp
0x007d1000  8bf8                 mov      edi, eax                             op0=edi:W | op1=eax:R
0x007d1002  85ff                 test     edi, edi                             op0=edi:R | op1=edi:R implicitW=eflags
0x007d1004  741e                 je       0x7d1024                             op0=0x7d1024:- implicitR=eflags
0x007d1006  8b43fc               mov      eax, dword ptr [ebx - 4]             op0=eax:W | op1=[ebx+-0x4]:R
0x007d1009  48                   dec      eax                                  op0=eax:RW implicitW=eflags
0x007d100a  3bc6                 cmp      eax, esi                             op0=eax:R | op1=esi:R implicitW=eflags
0x007d100c  7202                 jb       0x7d1010                             op0=0x7d1010:- implicitR=eflags
0x007d100e  8bc6                 mov      eax, esi                             op0=eax:W | op1=esi:R
0x007d1010  50                   push     eax                                  op0=eax:R implicitW=esp implicitR=esp
0x007d1011  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d1012  57                   push     edi                                  op0=edi:R implicitW=esp implicitR=esp
0x007d1013  e808faffff           call     0x7d0a20                             op0=0x7d0a20:- implicitW=esp implicitR=esp,eip
0x007d1018  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
0x007d1019  ff750c               push     dword ptr [ebp + 0xc]                op0=[ebp+0xc]:R implicitW=esp implicitR=esp
direct call at 0x7d0fd8; push count before call=0

== per-call-site argument provenance (raw operand backtracking) ==
--- 0x7C9406 first arg: push@0x7c9405, call@0x7c9406, scan from 0x7c93e8 ---
push insn: 0x007c9405  50                   push     eax                                  op0=eax:R implicitW=esp implicitR=esp
 operand category: REGISTER:eax
 body-local definition: NOT FOUND (value predates scan window or set by caller)

--- 0x7C9406 second arg: push@0x7c9404, call@0x7c9406, scan from 0x7c93e8 ---
push insn: 0x007c9404  56                   push     esi                                  op0=esi:R implicitW=esp implicitR=esp
 operand category: REGISTER:esi
 body-local definition: 0x007c93e9  8b742408             mov      esi, dword ptr [esp + 8]             BACKTRACK_DEFop0=esi:W | op1=[esp+0x8]:R
 source expression 'dword ptr [esp + 8]' has no body-local definition in scan window

--- 0x7D0FD8 first arg: push@0x7d0fd5, call@0x7d0fd8, scan from 0x7d0f45 ---
push insn: 0x007d0fd5  ff750c               push     dword ptr [ebp + 0xc]                op0=[ebp+0xc]:R implicitW=esp implicitR=esp
 operand category: STACK[dwordptr[ebp+0xc]]
 body-local definition: NOT FOUND (value predates scan window or set by caller)

--- 0x7D0FD8 second arg: push@0x7d0fd4, call@0x7d0fd8, scan from 0x7d0f45 ---
push insn: 0x007d0fd4  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
 operand category: REGISTER:ebx
 body-local definition: 0x007d0f49  8b5d08               mov      ebx, dword ptr [ebp + 8]             BACKTRACK_DEFop0=ebx:W | op1=[ebp+0x8]:R
 source expression 'dword ptr [ebp + 8]' has no body-local definition in scan window

--- 0x7D101C first arg: push@0x7d1019, call@0x7d101c, scan from 0x7d0f45 ---
push insn: 0x007d1019  ff750c               push     dword ptr [ebp + 0xc]                op0=[ebp+0xc]:R implicitW=esp implicitR=esp
 operand category: STACK[dwordptr[ebp+0xc]]
 body-local definition: NOT FOUND (value predates scan window or set by caller)

--- 0x7D101C second arg: push@0x7d1018, call@0x7d101c, scan from 0x7d0f45 ---
push insn: 0x007d1018  53                   push     ebx                                  op0=ebx:R implicitW=esp implicitR=esp
 operand category: REGISTER:ebx
 body-local definition: 0x007d0f49  8b5d08               mov      ebx, dword ptr [ebp + 8]             BACKTRACK_DEFop0=ebx:W | op1=[ebp+0x8]:R
 source expression 'dword ptr [ebp + 8]' has no body-local definition in scan window

== positive / negative controls ==
P1 bytes@0x7CF7BD: observed=a1948bb700 expected=a1948bb700 pass=True
P2 bytes@0x7CF7F1: observed=8b4d08 expected=8b4d08 pass=True
P3 bytes@0x7CFB03: observed=a3908bb700 expected=a3908bb700 pass=True
P4 xref(0x7CF7E8) executable count: observed=3 expected=3 pass=True
N1 fake entry 0x7CF7BC bytes=c3a1948bb7008d0c first_insn=c3 ret 
    true entry 0x7CF7BD bytes=a1948bb7008d0c80 first_insn=a1948bb700 mov eax, dword ptr [0xb78b94]
N1 fake entry differs from true entry: observed=True expected=True pass=True
N2 fake slot 0xB78B8E pattern5 count: observed=0 expected=0 pass=True

```
