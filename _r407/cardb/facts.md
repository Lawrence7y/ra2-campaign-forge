## PE / environment
[pe] path=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
[pe] sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
[pe] size=4825360
[pe] ImageBase=0x400000
[section] .text    VA=    0x1000 VSize=  0x3df38d RawSize=  0x3e0000 RawPtr=    0x1000 Char=0x60000020
[section] .rdata   VA=  0x3e1000 VSize=   0x30074 RawSize=   0x31000 RawPtr=  0x3e1000 Char=0x40000040
[section] .data    VA=  0x412000 VSize=  0x367be4 RawSize=   0x6c000 RawPtr=  0x412000 Char=0xc0000040
[section] .rsrc    VA=  0x77a000 VSize=   0x18128 RawSize=   0x19000 RawPtr=  0x47e000 Char=0x40000040
[section] .detour  VA=  0x793000 VSize=    0x2718 RawSize=    0x3000 RawPtr=  0x497000 Char=0xc0000040
[text] linear-sweep VA=0x401000..0x7e038d size=0x3df38d chunk=0xf000
[capstone] detail=True for function/key/caller windows; detail=False (lite) for .text sweep

## A. detail disassembly 0x408610..0x4087d0 (142 instructions)
  0x00408610  83ec18                sub esp, 0x18
  0x00408613  8b44241c              mov eax, dword ptr [esp + 0x1c]   ; mem:esp0x1c:R
  0x00408617  53                    push ebx
  0x00408618  55                    push ebp
  0x00408619  56                    push esi
  0x0040861a  57                    push edi
  0x0040861b  33f6                  xor esi, esi
  0x0040861d  33ff                  xor edi, edi
  0x0040861f  8bda                  mov ebx, edx
  0x00408621  85c0                  test eax, eax
  0x00408623  8be9                  mov ebp, ecx
  0x00408625  897c2410              mov dword ptr [esp + 0x10], edi   ; mem:esp0x10:W
  0x00408629  7402                  je 0x40862d
  0x0040862b  8938                  mov dword ptr [eax], edi   ; mem:eax0x0:W
  0x0040862d  85ed                  test ebp, ebp
  0x0040862f  0f84aa010000          je 0x4087df
  0x00408635  8b4500                mov eax, dword ptr [ebp]   ; mem:ebp0x0:R
  0x00408638  6a00                  push 0
  0x0040863a  6a00                  push 0
  0x0040863c  8bcd                  mov ecx, ebp
  0x0040863e  ff5028                call dword ptr [eax + 0x28]   ; mem:eax0x28:R
  0x00408641  8b5500                mov edx, dword ptr [ebp]   ; mem:ebp0x0:R
  0x00408644  8d44241c              lea eax, [esp + 0x1c]   ; mem:esp0x1c:R
  0x00408648  6a0c                  push 0xc
  0x0040864a  50                    push eax
  0x0040864b  8bcd                  mov ecx, ebp
  0x0040864d  ff5224                call dword ptr [edx + 0x24]   ; mem:edx0x24:R
  0x00408650  83f80c                cmp eax, 0xc
  0x00408653  0f8586010000          jne 0x4087df
  0x00408659  817c241c52494646      cmp dword ptr [esp + 0x1c], 0x46464952   ; mem:esp0x1c:R
  0x00408661  0f8578010000          jne 0x4087df
  0x00408667  817c242457415645      cmp dword ptr [esp + 0x24], 0x45564157   ; mem:esp0x24:R
  0x0040866f  0f856a010000          jne 0x4087df
  0x00408675  8b5500                mov edx, dword ptr [ebp]   ; mem:ebp0x0:R
  0x00408678  8bcd                  mov ecx, ebp
  0x0040867a  ff5218                call dword ptr [edx + 0x18]   ; mem:edx0x18:R
  0x0040867d  84c0                  test al, al
  0x0040867f  0f845a010000          je 0x4087df
  0x00408685  8b4500                mov eax, dword ptr [ebp]   ; mem:ebp0x0:R
  0x00408688  8d4c2414              lea ecx, [esp + 0x14]   ; mem:esp0x14:R
  0x0040868c  6a08                  push 8
  0x0040868e  51                    push ecx
  0x0040868f  8bcd                  mov ecx, ebp
  0x00408691  ff5024                call dword ptr [eax + 0x24]   ; mem:eax0x24:R
  0x00408694  83f808                cmp eax, 8
  0x00408697  0f8535010000          jne 0x4087d2
  0x0040869d  8b442414              mov eax, dword ptr [esp + 0x14]   ; mem:esp0x14:R
  0x004086a1  3d666d7420            cmp eax, 0x20746d66
  0x004086a6  741c                  je 0x4086c4
  0x004086a8  3d64617461            cmp eax, 0x61746164
  0x004086ad  0f848c000000          je 0x40873f
  0x004086b3  8b442418              mov eax, dword ptr [esp + 0x18]   ; mem:esp0x18:R
  0x004086b7  8b5500                mov edx, dword ptr [ebp]   ; mem:ebp0x0:R
  0x004086ba  6a01                  push 1
  0x004086bc  50                    push eax
  0x004086bd  8bcd                  mov ecx, ebp
  0x004086bf  ff5228                call dword ptr [edx + 0x28]   ; mem:edx0x28:R
  0x004086c2  eb66                  jmp 0x40872a
  0x004086c4  8b442418              mov eax, dword ptr [esp + 0x18]   ; mem:esp0x18:R
  0x004086c8  83f812                cmp eax, 0x12
  0x004086cb  7321                  jae 0x4086ee
  0x004086cd  6a12                  push 0x12
  0x004086cf  e85c0d3c00            call 0x7c9430
  0x004086d4  8bf0                  mov esi, eax
  0x004086d6  83c404                add esp, 4
  0x004086d9  8bd6                  mov edx, esi
  0x004086db  33c9                  xor ecx, ecx
  0x004086dd  890a                  mov dword ptr [edx], ecx   ; mem:edx0x0:W
  0x004086df  894a04                mov dword ptr [edx + 4], ecx   ; mem:edx0x4:W
  0x004086e2  894a08                mov dword ptr [edx + 8], ecx   ; mem:edx0x8:W
  0x004086e5  894a0c                mov dword ptr [edx + 0xc], ecx   ; mem:edx0xc:W
  0x004086e8  66894a10              mov word ptr [edx + 0x10], cx   ; mem:edx0x10:W
  0x004086ec  eb25                  jmp 0x408713
  0x004086ee  50                    push eax
  0x004086ef  e83c0d3c00            call 0x7c9430
  0x004086f4  8b4c241c              mov ecx, dword ptr [esp + 0x1c]   ; mem:esp0x1c:R
  0x004086f8  8bf0                  mov esi, eax
  0x004086fa  8bd1                  mov edx, ecx
  0x004086fc  33c0                  xor eax, eax
  0x004086fe  8bfe                  mov edi, esi
  0x00408700  83c404                add esp, 4
  0x00408703  c1e902                shr ecx, 2
  0x00408706  f3ab                  rep stosd dword ptr es:[edi], eax   ; mem:edi0x0:W
  0x00408708  8bca                  mov ecx, edx
  0x0040870a  83e103                and ecx, 3
  0x0040870d  f3aa                  rep stosb byte ptr es:[edi], al   ; mem:edi0x0:W
  0x0040870f  8b7c2410              mov edi, dword ptr [esp + 0x10]   ; mem:esp0x10:R
  0x00408713  8b4c2418              mov ecx, dword ptr [esp + 0x18]   ; mem:esp0x18:R
  0x00408717  8b4500                mov eax, dword ptr [ebp]   ; mem:ebp0x0:R
  0x0040871a  51                    push ecx
  0x0040871b  56                    push esi
  0x0040871c  8bcd                  mov ecx, ebp
  0x0040871e  ff5024                call dword ptr [eax + 0x24]   ; mem:eax0x24:R
  0x00408721  668b542418            mov dx, word ptr [esp + 0x18]   ; mem:esp0x18:R
  0x00408726  66895610              mov word ptr [esi + 0x10], dx   ; mem:esi0x10:W
  0x0040872a  8b4500                mov eax, dword ptr [ebp]   ; mem:ebp0x0:R
  0x0040872d  8bcd                  mov ecx, ebp
  0x0040872f  ff5018                call dword ptr [eax + 0x18]   ; mem:eax0x18:R
  0x00408732  84c0                  test al, al
  0x00408734  0f854bffffff          jne 0x408685
  0x0040873a  e993000000            jmp 0x4087d2
  0x0040873f  8b54242c              mov edx, dword ptr [esp + 0x2c]   ; mem:esp0x2c:R
  0x00408743  8b4c2418              mov ecx, dword ptr [esp + 0x18]   ; mem:esp0x18:R
  0x00408747  85f6                  test esi, esi
  0x00408749  890a                  mov dword ptr [edx], ecx   ; mem:edx0x0:W
  0x0040874b  0f848e000000          je 0x4087df
  0x00408751  668b06                mov ax, word ptr [esi]   ; mem:esi0x0:R
  0x00408754  663d1100              cmp ax, 0x11
  0x00408758  7519                  jne 0x408773
  0x0040875a  33c0                  xor eax, eax
  0x0040875c  668b460c              mov ax, word ptr [esi + 0xc]   ; mem:esi0xc:R
  0x00408760  c7430401000000        mov dword ptr [ebx + 4], 1   ; mem:ebx0x4:W
  0x00408767  894318                mov dword ptr [ebx + 0x18], eax   ; mem:ebx0x18:W
  0x0040876a  c7431002000000        mov dword ptr [ebx + 0x10], 2   ; mem:ebx0x10:W
  0x00408771  eb19                  jmp 0x40878c
  0x00408773  663d0100              cmp ax, 1
  0x00408777  7559                  jne 0x4087d2
  0x00408779  33c9                  xor ecx, ecx
  0x0040877b  c7430400000000        mov dword ptr [ebx + 4], 0   ; mem:ebx0x4:W
  0x00408782  668b4e0e              mov cx, word ptr [esi + 0xe]   ; mem:esi0xe:R
  0x00408786  c1e903                shr ecx, 3
  0x00408789  894b10                mov dword ptr [ebx + 0x10], ecx   ; mem:ebx0x10:W
  0x0040878c  33d2                  xor edx, edx
  0x0040878e  668b5602              mov dx, word ptr [esi + 2]   ; mem:esi0x2:R
  0x00408792  89530c                mov dword ptr [ebx + 0xc], edx   ; mem:ebx0xc:W
  0x00408795  8b4608                mov eax, dword ptr [esi + 8]   ; mem:esi0x8:R
  0x00408798  894314                mov dword ptr [ebx + 0x14], eax   ; mem:ebx0x14:W
  0x0040879b  8b4310                mov eax, dword ptr [ebx + 0x10]   ; mem:ebx0x10:R
  0x0040879e  0fafc2                imul eax, edx
  0x004087a1  8b4e04                mov ecx, dword ptr [esi + 4]   ; mem:esi0x4:R
  0x004087a4  c70304000000          mov dword ptr [ebx], 4   ; mem:ebx0x0:W
  0x004087aa  0fafc1                imul eax, ecx
  0x004087ad  894b08                mov dword ptr [ebx + 8], ecx   ; mem:ebx0x8:W
  0x004087b0  8b4b04                mov ecx, dword ptr [ebx + 4]   ; mem:ebx0x4:R
  0x004087b3  83f901                cmp ecx, 1
  0x004087b6  894314                mov dword ptr [ebx + 0x14], eax   ; mem:ebx0x14:W
  0x004087b9  7405                  je 0x4087c0
  0x004087bb  83f902                cmp ecx, 2
  0x004087be  7506                  jne 0x4087c6
  0x004087c0  c1f802                sar eax, 2
  0x004087c3  894314                mov dword ptr [ebx + 0x14], eax   ; mem:ebx0x14:W
  0x004087c6  c744241001000000      mov dword ptr [esp + 0x10], 1   ; mem:esp0x10:W

## B. [ebx+0x10] / [ebx+0x14] accesses in function
[ebx+0x10] WRITE: count=2
  0x40876a  c7431002000000        mov dword ptr [ebx + 0x10], 2  access=W
  0x408789  894b10                mov dword ptr [ebx + 0x10], ecx  access=W
[ebx+0x10] READ: count=1
  0x40879b  8b4310                mov eax, dword ptr [ebx + 0x10]  access=R
[ebx+0x14] WRITE: count=3
  0x408798  894314                mov dword ptr [ebx + 0x14], eax  access=W
  0x4087b6  894314                mov dword ptr [ebx + 0x14], eax  access=W
  0x4087c3  894314                mov dword ptr [ebx + 0x14], eax  access=W
[ebx+0x14] READ: count=0
[pre-read] writes to [ebx+0x10] in 0x408610..0x40879b: count=2
  pre-write 0x40876a  c7431002000000  mov dword ptr [ebx + 0x10], 2
  pre-write 0x408789  894b10  mov dword ptr [ebx + 0x10], ecx
[window] writes to [ebx+0x10] in 0x40875a..0x40879b: count=2
  win-write 0x40876a  c7431002000000  mov dword ptr [ebx + 0x10], 2
  win-write 0x408789  894b10  mov dword ptr [ebx + 0x10], ecx
[ebx] writes to EBX register in function: count=1
  ebx-write 0x40861f  8bda  mov ebx, edx

## C. ecx/edx/eax dataflow 0x40878e..0x4087c6
  0x0040878e  668b5602              mov dx, word ptr [esi + 2]          R=-  W=-
  0x00408792  89530c                mov dword ptr [ebx + 0xc], edx      R=-  W=-
  0x00408795  8b4608                mov eax, dword ptr [esi + 8]        R=-  W=-
  0x00408798  894314                mov dword ptr [ebx + 0x14], eax     R=-  W=-
  0x0040879b  8b4310                mov eax, dword ptr [ebx + 0x10]     R=-  W=-
  0x0040879e  0fafc2                imul eax, edx                       R=-  W=eflags
  0x004087a1  8b4e04                mov ecx, dword ptr [esi + 4]        R=-  W=-
  0x004087a4  c70304000000          mov dword ptr [ebx], 4              R=-  W=-
  0x004087aa  0fafc1                imul eax, ecx                       R=-  W=eflags
  0x004087ad  894b08                mov dword ptr [ebx + 8], ecx        R=-  W=-
  0x004087b0  8b4b04                mov ecx, dword ptr [ebx + 4]        R=-  W=-
  0x004087b3  83f901                cmp ecx, 1                          R=-  W=eflags
  0x004087b6  894314                mov dword ptr [ebx + 0x14], eax     R=-  W=-
  0x004087b9  7405                  je 0x4087c0                         R=eflags  W=-
  0x004087bb  83f902                cmp ecx, 2                          R=-  W=eflags
  0x004087be  7506                  jne 0x4087c6                        R=eflags  W=-
  0x004087c0  c1f802                sar eax, 2                          R=-  W=eflags
  0x004087c3  894314                mov dword ptr [ebx + 0x14], eax     R=-  W=-
  0x004087c6  c744241001000000      mov dword ptr [esp + 0x10], 1       R=-  W=-

## D. exact bytes / decode at required addresses (8-byte window each)
  0x0040875a [window-start] window=33c0668b460cc743 insn_bytes=33c0 asm=xor eax, eax mem=[]
  0x0040876a [window-mid; in-function write 2 to [ebx+0x10]] window=c7431002000000eb insn_bytes=c7431002000000 asm=mov dword ptr [ebx + 0x10], 2 mem=[{'base': 'ebx', 'index': '', 'disp': 16, 'access': 'W', 'operand_index': 0}]
  0x00408789 [in-function write ecx to [ebx+0x10]] window=894b1033d2668b56 insn_bytes=894b10 asm=mov dword ptr [ebx + 0x10], ecx mem=[{'base': 'ebx', 'index': '', 'disp': 16, 'access': 'W', 'operand_index': 0}]
  0x0040878e [dataflow-start] window=668b560289530c8b insn_bytes=668b5602 asm=mov dx, word ptr [esi + 2] mem=[{'base': 'esi', 'index': '', 'disp': 2, 'access': 'R', 'operand_index': 1}]
  0x0040879b [claimed mov eax,[ebx+0x10]] window=8b43100fafc28b4e insn_bytes=8b4310 asm=mov eax, dword ptr [ebx + 0x10] mem=[{'base': 'ebx', 'index': '', 'disp': 16, 'access': 'R', 'operand_index': 1}]
  0x0040879e [claimed imul eax,edx] window=0fafc28b4e04c703 insn_bytes=0fafc2 asm=imul eax, edx mem=[]
  0x004087a1 [claimed mov ecx,[esi+4]] window=8b4e04c703040000 insn_bytes=8b4e04 asm=mov ecx, dword ptr [esi + 4] mem=[{'base': 'esi', 'index': '', 'disp': 4, 'access': 'R', 'operand_index': 1}]
  0x004087aa [claimed imul eax,ecx] window=0fafc1894b088b4b insn_bytes=0fafc1 asm=imul eax, ecx mem=[]
  0x004087b0 [ecx overwritten from [ebx+4]] window=8b4b0483f9018943 insn_bytes=8b4b04 asm=mov ecx, dword ptr [ebx + 4] mem=[{'base': 'ebx', 'index': '', 'disp': 4, 'access': 'R', 'operand_index': 1}]
  0x004087b3 [claimed cmp ecx,1] window=83f9018943147405 insn_bytes=83f901 asm=cmp ecx, 1 mem=[]
  0x004087b6 [claimed mov [ebx+0x14],eax] window=894314740583f902 insn_bytes=894314 asm=mov dword ptr [ebx + 0x14], eax mem=[{'base': 'ebx', 'index': '', 'disp': 20, 'access': 'W', 'operand_index': 0}]
  0x004087bb [claimed cmp ecx,2] window=83f9027506c1f802 insn_bytes=83f902 asm=cmp ecx, 2 mem=[]
  0x004087c0 [claimed sar eax,2] window=c1f802894314c744 insn_bytes=c1f802 asm=sar eax, 2 mem=[]
  0x004087c3 [claimed write-back] window=894314c744241001 insn_bytes=894314 asm=mov dword ptr [ebx + 0x14], eax mem=[{'base': 'ebx', 'index': '', 'disp': 20, 'access': 'W', 'operand_index': 0}]
  0x00407b61 [caller-init candidate] window=55568bf1578bfa33 insn_bytes=55 asm=push ebp mem=[]

## E. positive / negative controls
  positive 0x40879b: bytes=8b4310 asm=mov eax, dword ptr [ebx + 0x10] ok=True
  positive 0x4087a1: bytes=8b4e04 asm=mov ecx, dword ptr [esi + 4] ok=True
  positive 0x4087b3: bytes=83f901 asm=cmp ecx, 1 ok=True
  positive 0x4087c0: bytes=c1f802 asm=sar eax, 2 ok=True
  positive 0x4087c3: bytes=894314 asm=mov dword ptr [ebx + 0x14], eax ok=True
  positive 0x4087b6: bytes=894314 asm=mov dword ptr [ebx + 0x14], eax ok=True
  positive 0x40879e: bytes=0fafc2 asm=imul eax, edx ok=True
  positive 0x4087aa: bytes=0fafc1 asm=imul eax, ecx ok=True
  positive 0x4087bb: bytes=83f902 asm=cmp ecx, 2 ok=True
  positive 0x40876a: bytes=c7431002000000 asm=mov dword ptr [ebx + 0x10], 2 ok=True
  positive 0x408789: bytes=894b10 asm=mov dword ptr [ebx + 0x10], ecx ok=True
  positive 0x4087b0: bytes=8b4b04 asm=mov ecx, dword ptr [ebx + 4] ok=True
  negative 0x40879c: window=43100fafc28b4e04 insn_bytes=43 asm=inc ebx is_claimed_mov=False expected_false=True

## F. exact encoding counts in function range
  894310: count=0 in 0x408610..0x4087d0
  894314: count=3 in 0x408610..0x4087d0

## G. .text streaming lite sweep / raw cross-reference counts
  .text=0x401000..0x7e038d bytes=0x3df38d; chunk=0xf000; lite_instructions=1392711
  raw 894310: count=18
  raw 894310 first<=18 addresses: 0x40a3ee 0x5242b7 0x66a9cd 0x66aefc 0x66b0a3 0x66bd4f 0x66c057 0x66da5e 0x66f896 0x69894c 0x6b97bd 0x706838 0x755e4d 0x75d733 0x75dc4f 0x7b250e 0x7c0e0e 0x7c282f
  raw 894314: count=35
  raw 894314 first<=35 addresses: 0x4078ce 0x408798 0x4087b6 0x4087c3 0x408be4 0x4bae79 0x58d287 0x5a0539 0x5a0748 0x611943 0x66b5a4 0x66bf55 0x66c25d 0x66d636 0x66d963 0x66dc6b 0x66deee 0x66e806 0x66e92d 0x66ea54 0x66f072 0x66f425 0x672bf1 0x68a36c 0x698974 0x755e9b 0x75dd0c 0x7bfec3 0x7bff8b 0x7c001b 0x7c0089 0x7c0464 0x7c6379 0x7c647b 0x7c69a3
  linear-sweep direct call sites to 0x408610: count=3
    call-site 0x401837 e8d46d0000 call 0x408610
    call-site 0x407c51 e8ba090000 call 0x408610
    call-site 0x7208b8 e8537dceff call 0x408610

## H. caller window 0x407b40..0x407ba0
  0x00407b40  8b4114                mov eax, dword ptr [ecx + 0x14]
  0x00407b43  899094000000          mov dword ptr [eax + 0x94], edx
  0x00407b49  c3                    ret
  0x00407b4a  90                    nop
  0x00407b4b  90                    nop
  0x00407b4c  90                    nop
  0x00407b4d  90                    nop
  0x00407b4e  90                    nop
  0x00407b4f  90                    nop
  0x00407b50  8b4114                mov eax, dword ptr [ecx + 0x14]
  0x00407b53  89909c000000          mov dword ptr [eax + 0x9c], edx
  0x00407b59  c3                    ret
  0x00407b5a  90                    nop
  0x00407b5b  90                    nop
  0x00407b5c  90                    nop
  0x00407b5d  90                    nop
  0x00407b5e  90                    nop
  0x00407b5f  90                    nop
  0x00407b60  53                    push ebx
  0x00407b61  55                    push ebp
  0x00407b62  56                    push esi
  0x00407b63  8bf1                  mov esi, ecx
  0x00407b65  57                    push edi
  0x00407b66  8bfa                  mov edi, edx
  0x00407b68  33ed                  xor ebp, ebp
  0x00407b6a  8b8688000000          mov eax, dword ptr [esi + 0x88]
  0x00407b70  3bc5                  cmp eax, ebp
  0x00407b72  0f857a030000          jne 0x407ef2
  0x00407b78  396e14                cmp dword ptr [esi + 0x14], ebp
  0x00407b7b  741e                  je 0x407b9b
  0x00407b7d  68f8e78700            push 0x87e7f8
  0x00407b82  ff15e8117e00          call dword ptr [0x7e11e8]
  0x00407b88  8b4e14                mov ecx, dword ptr [esi + 0x14]
  0x00407b8b  e820aaffff            call 0x4025b0
  0x00407b90  68f8e78700            push 0x87e7f8
  0x00407b95  ff15ec117e00          call dword ptr [0x7e11ec]
  0x00407b9b  8b4e7c                mov ecx, dword ptr [esi + 0x7c]
  0x00407b9e  3bcd                  cmp ecx, ebp
  caller writes/reads [ebx+0x10] in window: count=0
  caller candidate 0x407b61: bytes=55 asm=push ebp mem=[]

## I. symbol table lookup (explicit hits only)
[symbols] file=/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json
[symbols] top_type=dict top_keys=['source', 'image_base', 'text_sha256', 'diagnostics', 'classes']
[symbols] token_hits=0 field_name_hits=0

## J. adjudication
[verdict-source] H1
[verdict-condition] H5
[reason-source] H1: in-function write to [ebx+0x10] exists before 0x40879b.
[reason-condition] H5: ecx_load_ok=True cmp_ok=True ecx_mods=[{'addr': '0x4087b0', 'bytes': '8b4b04', 'asm': 'mov ecx, dword ptr [ebx + 4]'}]
[condition-chain] exact ecx dataflow: 0x4087a1 mov ecx,[esi+4] -> used by 0x4087aa imul eax,ecx and 0x4087ad mov [ebx+8],ecx; 0x4087b0 mov ecx,[ebx+4] -> compared by 0x4087b3 cmp ecx,1 and 0x4087bb cmp ecx,2.
[key-evidence]
  0x40876a: c7431002000000  mov dword ptr [ebx + 0x10], 2
  0x408789: 894b10  mov dword ptr [ebx + 0x10], ecx
  0x40879b: 8b4310  mov eax, dword ptr [ebx + 0x10]
  0x4087a1: 8b4e04  mov ecx, dword ptr [esi + 4]
  0x4087b0: 8b4b04  mov ecx, dword ptr [ebx + 4]
  0x4087b3: 83f901  cmp ecx, 1
  0x4087bb: 83f902  cmp ecx, 2
  0x4087c0: c1f802  sar eax, 2
  0x4087c3: 894314  mov dword ptr [ebx + 0x14], eax
[excluded]
  H2 excluded: no confirmed caller-side initialization of [ebx+0x10].
  H3 excluded: positive source-side evidence is present.
  H4 excluded: byte-confirmed 0x4087b0 mov ecx,[ebx+4] overwrites the ecx loaded from [esi+4] before both cmp instructions.
  H6 excluded: positive byte-level dataflow evidence is present.
[cannot-qualify] cmp ecx,1 / cmp ecx,2 are byte-confirmed but are NOT qualified as PCM/ADPCM or any format enum: no runtime value and no explicit symbols.json type/field hit.
[missing]
  - Runtime values of [esi+4] and [ebx+0x10]; static-only task cannot observe them.
  - Symbol/type confirmation for the object at esi/ebx unless symbols.json hits above explicitly name it.
  - No explicit WAVEFORMATEX/wFormatTag/nChannels/nSamplesPerSec symbol hit in symbols.json; +4 is discussed only as a byte-offset layout reference, not as a confirmed field name.
  - No dynamic proof that any particular caller instantiated the object; caller evidence is static decode only.
