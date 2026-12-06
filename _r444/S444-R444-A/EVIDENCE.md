# S444-R444-A EVIDENCE (hy4 / executor)

- 申请轮次: 80
- 实际轮次: __FILL__
- OVERTIME: __FILL__
- 家族/模型: hy4 / work/cn:hy4flash-free
- 约束: 静态取证; 未启动 gamemd.exe; 未做运行期推断; 未改门禁/台账/四件套/FACT_INDEX

---

### S444-R444-A SINGLE-RUN STATIC EVIDENCE (hy4) ###
utc=2026-12-06T11:32:47.877311+00:00
card_sha256=e6cf1166418d2dafcb75a28b05bfc561e3453f713265cfd38773a09b8f22b8f2 card_lines=15 card_bytes=3244

== A. FILE & HASH ==
path=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size=4825360 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True

== B. PE MAP / VA->RAW ==
section .text    VA=0x00401000 VSize=0x3DF38D raw=0x1000 RSize=0x3E0000
section .rdata   VA=0x007E1000 VSize=0x30074 raw=0x3E1000 RSize=0x31000
section .data    VA=0x00812000 VSize=0x367BE4 raw=0x412000 RSize=0x6C000
section .rsrc    VA=0x00B7A000 VSize=0x18128 raw=0x47E000 RSize=0x19000
section .detour  VA=0x00B93000 VSize=0x2718 raw=0x497000 RSize=0x3000
VA=0x007CF7BD simple=0x3CF7BD pe=0x3CF7BD agree=True
VA=0x007CF7E8 simple=0x3CF7E8 pe=0x3CF7E8 agree=True
VA=0x007C93E0 simple=0x3C93E0 pe=0x3C93E0 agree=True
VA=0x007CFB03 simple=0x3CFB03 pe=0x3CFB03 agree=True
VA=0x007CFB08 simple=0x3CFB08 pe=0x3CFB08 agree=True
VA=0x007CFB12 simple=0x3CFB12 pe=0x3CFB12 agree=True

== C. BYTE CONTROLS ==
pos1 VA=0x7CFB03 map=simple raw=0x3CFB03 got=a3908bb700 expect=a3088bb700 match=False
pos1 VA=0x7CFB03 map=pe raw=0x3CFB03 got=a3908bb700 expect=a3088bb700 match=False
pos2 VA=0x7CFB08 map=simple raw=0x3CFB08 got=8935888bb700 expect=890d888bb700 match=False
pos2 VA=0x7CFB08 map=pe raw=0x3CFB08 got=8935888bb700 expect=890d888bb700 match=False

-- negative control: literal LE address hits in whole file --
literal 0xB78B90         pat=908bb700 hits=21 first=['0x3CF79E', '0x3CFA15', '0x3CFA48', '0x3CFA57', '0x3CFA6D', '0x3CFA78', '0x3CFA8A', '0x3CFA9D']
literal 0xB78B88         pat=888bb700 hits=8 first=['0x3CFA23', '0x3CFA43', '0x3CFA5D', '0x3CFB0A', '0x3CFE02', '0x3D02CD', '0x3D02EA', '0x3D0304']
literal 0xB78B08         pat=088bb700 hits=0 first=[]
literal 0xB78B8E_FAKE    pat=8e8bb700 hits=0 first=[]

== D. DISASM WINDOWS (capstone detail=True, streaming) ==

--- W1 start=0x7CF7BD len=0x60 raw=0x3CF7BD ---
0x007CF7BD a1948bb700         mov     eax, dword ptr [0xb78b94]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B94] sz=4 acc=1 WR=['eax']
0x007CF7C2 8d0c80             lea     ecx, [eax + eax*4]                     ; REG ecx sz=4 acc=2 | MEM [base=eax,idx=eax*x4,disp=0x0] sz=4 acc=1 WR=['ecx']
0x007CF7C5 a1988bb700         mov     eax, dword ptr [0xb78b98]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B98] sz=4 acc=1 WR=['eax']
0x007CF7CA 8d0c88             lea     ecx, [eax + ecx*4]                     ; REG ecx sz=4 acc=2 | MEM [base=eax,idx=ecx*x4,disp=0x0] sz=4 acc=1 WR=['ecx']
0x007CF7CD 3bc1               cmp     eax, ecx                               ; REG eax sz=4 acc=1 | REG ecx sz=4 acc=1 WR=['-']
0x007CF7CF 7314               jae     0x7cf7e5                               ; IMM 0x7CF7E5 sz=4 acc=0 WR=['-']
0x007CF7D1 8b542404           mov     edx, dword ptr [esp + 4]               ; REG edx sz=4 acc=2 | MEM [base=esp,disp=0x4] sz=4 acc=1 WR=['edx']
0x007CF7D5 2b500c             sub     edx, dword ptr [eax + 0xc]             ; REG edx sz=4 acc=3 | MEM [base=eax,disp=0xC] sz=4 acc=1 WR=['edx']
0x007CF7D8 81fa00001000       cmp     edx, 0x100000                          ; REG edx sz=4 acc=1 | IMM 0x100000 sz=4 acc=0 WR=['-']
0x007CF7DE 7207               jb      0x7cf7e7                               ; IMM 0x7CF7E7 sz=4 acc=0 WR=['-']
0x007CF7E0 83c014             add     eax, 0x14                              ; REG eax sz=4 acc=3 | IMM 0x14 sz=4 acc=0 WR=['eax']
0x007CF7E3 ebe8               jmp     0x7cf7cd                               ; IMM 0x7CF7CD sz=4 acc=0 WR=['-']
0x007CF7E5 33c0               xor     eax, eax                               ; REG eax sz=4 acc=3 | REG eax sz=4 acc=1 WR=['eax']
0x007CF7E7 c3                 ret                                            ;  WR=['-']
0x007CF7E8 55                 push    ebp                                    ; REG ebp sz=4 acc=1 WR=['-']
0x007CF7E9 8bec               mov     ebp, esp                               ; REG ebp sz=4 acc=2 | REG esp sz=4 acc=1 WR=['ebp']
0x007CF7EB 83ec14             sub     esp, 0x14                              ; REG esp sz=4 acc=3 | IMM 0x14 sz=4 acc=0 WR=['esp']
0x007CF7EE 8b550c             mov     edx, dword ptr [ebp + 0xc]             ; REG edx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['edx']
0x007CF7F1 8b4d08             mov     ecx, dword ptr [ebp + 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
0x007CF7F4 53                 push    ebx                                    ; REG ebx sz=4 acc=1 WR=['-']
0x007CF7F5 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
0x007CF7F6 8b4110             mov     eax, dword ptr [ecx + 0x10]            ; REG eax sz=4 acc=2 | MEM [base=ecx,disp=0x10] sz=4 acc=1 WR=['eax']
0x007CF7F9 8bf2               mov     esi, edx                               ; REG esi sz=4 acc=2 | REG edx sz=4 acc=1 WR=['esi']
0x007CF7FB 2b710c             sub     esi, dword ptr [ecx + 0xc]             ; REG esi sz=4 acc=3 | MEM [base=ecx,disp=0xC] sz=4 acc=1 WR=['esi']
0x007CF7FE 8b5afc             mov     ebx, dword ptr [edx - 4]               ; REG ebx sz=4 acc=2 | MEM [base=edx,disp=0xFFFFFFFC] sz=4 acc=1 WR=['ebx']
0x007CF801 83c2fc             add     edx, -4                                ; REG edx sz=4 acc=3 | IMM 0xFFFFFFFC sz=4 acc=0 WR=['edx']
0x007CF804 57                 push    edi                                    ; REG edi sz=4 acc=1 WR=['-']
0x007CF805 c1ee0f             shr     esi, 0xf                               ; REG esi sz=4 acc=3 | IMM 0xF sz=1 acc=0 WR=['esi']
0x007CF808 8bce               mov     ecx, esi                               ; REG ecx sz=4 acc=2 | REG esi sz=4 acc=1 WR=['ecx']
0x007CF80A 8b7afc             mov     edi, dword ptr [edx - 4]               ; REG edi sz=4 acc=2 | MEM [base=edx,disp=0xFFFFFFFC] sz=4 acc=1 WR=['edi']
0x007CF80D 69c904020000       imul    ecx, ecx, 0x204                        ; REG ecx sz=4 acc=2 | REG ecx sz=4 acc=1 | IMM 0x204 sz=4 acc=0 WR=['ecx']
0x007CF813 4b                 dec     ebx                                    ; REG ebx sz=4 acc=3 WR=['ebx']
0x007CF814 897dfc             mov     dword ptr [ebp - 4], edi               ; MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
--- W1 END instructions=33 ---

--- W2 start=0x7CF7E8 len=0x140 raw=0x3CF7E8 ---
0x007CF7E8 55                 push    ebp                                    ; REG ebp sz=4 acc=1 WR=['-']
0x007CF7E9 8bec               mov     ebp, esp                               ; REG ebp sz=4 acc=2 | REG esp sz=4 acc=1 WR=['ebp']
0x007CF7EB 83ec14             sub     esp, 0x14                              ; REG esp sz=4 acc=3 | IMM 0x14 sz=4 acc=0 WR=['esp']
0x007CF7EE 8b550c             mov     edx, dword ptr [ebp + 0xc]             ; REG edx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['edx']
0x007CF7F1 8b4d08             mov     ecx, dword ptr [ebp + 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
0x007CF7F4 53                 push    ebx                                    ; REG ebx sz=4 acc=1 WR=['-']
0x007CF7F5 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
0x007CF7F6 8b4110             mov     eax, dword ptr [ecx + 0x10]            ; REG eax sz=4 acc=2 | MEM [base=ecx,disp=0x10] sz=4 acc=1 WR=['eax']
0x007CF7F9 8bf2               mov     esi, edx                               ; REG esi sz=4 acc=2 | REG edx sz=4 acc=1 WR=['esi']
0x007CF7FB 2b710c             sub     esi, dword ptr [ecx + 0xc]             ; REG esi sz=4 acc=3 | MEM [base=ecx,disp=0xC] sz=4 acc=1 WR=['esi']
0x007CF7FE 8b5afc             mov     ebx, dword ptr [edx - 4]               ; REG ebx sz=4 acc=2 | MEM [base=edx,disp=0xFFFFFFFC] sz=4 acc=1 WR=['ebx']
0x007CF801 83c2fc             add     edx, -4                                ; REG edx sz=4 acc=3 | IMM 0xFFFFFFFC sz=4 acc=0 WR=['edx']
0x007CF804 57                 push    edi                                    ; REG edi sz=4 acc=1 WR=['-']
0x007CF805 c1ee0f             shr     esi, 0xf                               ; REG esi sz=4 acc=3 | IMM 0xF sz=1 acc=0 WR=['esi']
0x007CF808 8bce               mov     ecx, esi                               ; REG ecx sz=4 acc=2 | REG esi sz=4 acc=1 WR=['ecx']
0x007CF80A 8b7afc             mov     edi, dword ptr [edx - 4]               ; REG edi sz=4 acc=2 | MEM [base=edx,disp=0xFFFFFFFC] sz=4 acc=1 WR=['edi']
0x007CF80D 69c904020000       imul    ecx, ecx, 0x204                        ; REG ecx sz=4 acc=2 | REG ecx sz=4 acc=1 | IMM 0x204 sz=4 acc=0 WR=['ecx']
0x007CF813 4b                 dec     ebx                                    ; REG ebx sz=4 acc=3 WR=['ebx']
0x007CF814 897dfc             mov     dword ptr [ebp - 4], edi               ; MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
0x007CF817 8d8c0144010000     lea     ecx, [ecx + eax + 0x144]               ; REG ecx sz=4 acc=2 | MEM [base=ecx,idx=eax*x1,disp=0x144] sz=4 acc=1 WR=['ecx']
0x007CF81E 895df4             mov     dword ptr [ebp - 0xc], ebx             ; MEM [base=ebp,disp=0xFFFFFFF4] sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['-']
0x007CF821 894df0             mov     dword ptr [ebp - 0x10], ecx            ; MEM [base=ebp,disp=0xFFFFFFF0] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CF824 8b0c13             mov     ecx, dword ptr [ebx + edx]             ; REG ecx sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x0] sz=4 acc=1 WR=['ecx']
0x007CF827 f6c101             test    cl, 1                                  ; REG cl sz=1 acc=1 | IMM 0x1 sz=1 acc=0 WR=['-']
0x007CF82A 894df8             mov     dword ptr [ebp - 8], ecx               ; MEM [base=ebp,disp=0xFFFFFFF8] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CF82D 757f               jne     0x7cf8ae                               ; IMM 0x7CF8AE sz=4 acc=0 WR=['-']
0x007CF82F c1f904             sar     ecx, 4                                 ; REG ecx sz=4 acc=3 | IMM 0x4 sz=1 acc=0 WR=['ecx']
0x007CF832 6a3f               push    0x3f                                   ; IMM 0x3F sz=4 acc=0 WR=['-']
0x007CF834 49                 dec     ecx                                    ; REG ecx sz=4 acc=3 WR=['ecx']
0x007CF835 5f                 pop     edi                                    ; REG edi sz=4 acc=2 WR=['edi']
0x007CF836 894d0c             mov     dword ptr [ebp + 0xc], ecx             ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CF839 3bcf               cmp     ecx, edi                               ; REG ecx sz=4 acc=1 | REG edi sz=4 acc=1 WR=['-']
0x007CF83B 7603               jbe     0x7cf840                               ; IMM 0x7CF840 sz=4 acc=0 WR=['-']
0x007CF83D 897d0c             mov     dword ptr [ebp + 0xc], edi             ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
0x007CF840 8b4c1304           mov     ecx, dword ptr [ebx + edx + 4]         ; REG ecx sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x4] sz=4 acc=1 WR=['ecx']
0x007CF844 3b4c1308           cmp     ecx, dword ptr [ebx + edx + 8]         ; REG ecx sz=4 acc=1 | MEM [base=ebx,idx=edx*x1,disp=0x8] sz=4 acc=1 WR=['-']
0x007CF848 7548               jne     0x7cf892                               ; IMM 0x7CF892 sz=4 acc=0 WR=['-']
0x007CF84A 8b4d0c             mov     ecx, dword ptr [ebp + 0xc]             ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
0x007CF84D 83f920             cmp     ecx, 0x20                              ; REG ecx sz=4 acc=1 | IMM 0x20 sz=4 acc=0 WR=['-']
0x007CF850 731c               jae     0x7cf86e                               ; IMM 0x7CF86E sz=4 acc=0 WR=['-']
0x007CF852 bf00000080         mov     edi, 0x80000000                        ; REG edi sz=4 acc=2 | IMM 0x80000000 sz=4 acc=0 WR=['edi']
0x007CF857 d3ef               shr     edi, cl                                ; REG edi sz=4 acc=3 | REG cl sz=1 acc=1 WR=['edi']
0x007CF859 8d4c0104           lea     ecx, [ecx + eax + 4]                   ; REG ecx sz=4 acc=2 | MEM [base=ecx,idx=eax*x1,disp=0x4] sz=4 acc=1 WR=['ecx']
0x007CF85D f7d7               not     edi                                    ; REG edi sz=4 acc=3 WR=['edi']
0x007CF85F 217cb044           and     dword ptr [eax + esi*4 + 0x44], edi    ; MEM [base=eax,idx=esi*x4,disp=0x44] sz=4 acc=3 | REG edi sz=4 acc=1 WR=['-']
0x007CF863 fe09               dec     byte ptr [ecx]                         ; MEM [base=ecx,disp=0x0] sz=1 acc=3 WR=['-']
0x007CF865 752b               jne     0x7cf892                               ; IMM 0x7CF892 sz=4 acc=0 WR=['-']
0x007CF867 8b4d08             mov     ecx, dword ptr [ebp + 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
0x007CF86A 2139               and     dword ptr [ecx], edi                   ; MEM [base=ecx,disp=0x0] sz=4 acc=3 | REG edi sz=4 acc=1 WR=['-']
0x007CF86C eb24               jmp     0x7cf892                               ; IMM 0x7CF892 sz=4 acc=0 WR=['-']
0x007CF86E 83c1e0             add     ecx, -0x20                             ; REG ecx sz=4 acc=3 | IMM 0xFFFFFFE0 sz=4 acc=0 WR=['ecx']
0x007CF871 bf00000080         mov     edi, 0x80000000                        ; REG edi sz=4 acc=2 | IMM 0x80000000 sz=4 acc=0 WR=['edi']
0x007CF876 d3ef               shr     edi, cl                                ; REG edi sz=4 acc=3 | REG cl sz=1 acc=1 WR=['edi']
0x007CF878 8b4d0c             mov     ecx, dword ptr [ebp + 0xc]             ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
0x007CF87B 8d4c0104           lea     ecx, [ecx + eax + 4]                   ; REG ecx sz=4 acc=2 | MEM [base=ecx,idx=eax*x1,disp=0x4] sz=4 acc=1 WR=['ecx']
0x007CF87F f7d7               not     edi                                    ; REG edi sz=4 acc=3 WR=['edi']
0x007CF881 21bcb0c4000000     and     dword ptr [eax + esi*4 + 0xc4], edi    ; MEM [base=eax,idx=esi*x4,disp=0xC4] sz=4 acc=3 | REG edi sz=4 acc=1 WR=['-']
0x007CF888 fe09               dec     byte ptr [ecx]                         ; MEM [base=ecx,disp=0x0] sz=1 acc=3 WR=['-']
0x007CF88A 7506               jne     0x7cf892                               ; IMM 0x7CF892 sz=4 acc=0 WR=['-']
0x007CF88C 8b4d08             mov     ecx, dword ptr [ebp + 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
0x007CF88F 217904             and     dword ptr [ecx + 4], edi               ; MEM [base=ecx,disp=0x4] sz=4 acc=3 | REG edi sz=4 acc=1 WR=['-']
0x007CF892 8b4c1308           mov     ecx, dword ptr [ebx + edx + 8]         ; REG ecx sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x8] sz=4 acc=1 WR=['ecx']
0x007CF896 8b7c1304           mov     edi, dword ptr [ebx + edx + 4]         ; REG edi sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x4] sz=4 acc=1 WR=['edi']
0x007CF89A 897904             mov     dword ptr [ecx + 4], edi               ; MEM [base=ecx,disp=0x4] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
0x007CF89D 8b4c1304           mov     ecx, dword ptr [ebx + edx + 4]         ; REG ecx sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x4] sz=4 acc=1 WR=['ecx']
0x007CF8A1 8b7c1308           mov     edi, dword ptr [ebx + edx + 8]         ; REG edi sz=4 acc=2 | MEM [base=ebx,idx=edx*x1,disp=0x8] sz=4 acc=1 WR=['edi']
0x007CF8A5 035df8             add     ebx, dword ptr [ebp - 8]               ; REG ebx sz=4 acc=3 | MEM [base=ebp,disp=0xFFFFFFF8] sz=4 acc=1 WR=['ebx']
0x007CF8A8 897908             mov     dword ptr [ecx + 8], edi               ; MEM [base=ecx,disp=0x8] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
0x007CF8AB 895df4             mov     dword ptr [ebp - 0xc], ebx             ; MEM [base=ebp,disp=0xFFFFFFF4] sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['-']
0x007CF8AE 8bfb               mov     edi, ebx                               ; REG edi sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['edi']
0x007CF8B0 c1ff04             sar     edi, 4                                 ; REG edi sz=4 acc=3 | IMM 0x4 sz=1 acc=0 WR=['edi']
0x007CF8B3 4f                 dec     edi                                    ; REG edi sz=4 acc=3 WR=['edi']
0x007CF8B4 83ff3f             cmp     edi, 0x3f                              ; REG edi sz=4 acc=1 | IMM 0x3F sz=4 acc=0 WR=['-']
0x007CF8B7 7603               jbe     0x7cf8bc                               ; IMM 0x7CF8BC sz=4 acc=0 WR=['-']
0x007CF8B9 6a3f               push    0x3f                                   ; IMM 0x3F sz=4 acc=0 WR=['-']
0x007CF8BB 5f                 pop     edi                                    ; REG edi sz=4 acc=2 WR=['edi']
0x007CF8BC 8b4dfc             mov     ecx, dword ptr [ebp - 4]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=1 WR=['ecx']
0x007CF8BF 83e101             and     ecx, 1                                 ; REG ecx sz=4 acc=3 | IMM 0x1 sz=4 acc=0 WR=['ecx']
0x007CF8C2 894dec             mov     dword ptr [ebp - 0x14], ecx            ; MEM [base=ebp,disp=0xFFFFFFEC] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CF8C5 0f85a0000000       jne     0x7cf96b                               ; IMM 0x7CF96B sz=4 acc=0 WR=['-']
0x007CF8CB 2b55fc             sub     edx, dword ptr [ebp - 4]               ; REG edx sz=4 acc=3 | MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=1 WR=['edx']
0x007CF8CE 8b4dfc             mov     ecx, dword ptr [ebp - 4]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=1 WR=['ecx']
0x007CF8D1 c1f904             sar     ecx, 4                                 ; REG ecx sz=4 acc=3 | IMM 0x4 sz=1 acc=0 WR=['ecx']
0x007CF8D4 6a3f               push    0x3f                                   ; IMM 0x3F sz=4 acc=0 WR=['-']
0x007CF8D6 8955f8             mov     dword ptr [ebp - 8], edx               ; MEM [base=ebp,disp=0xFFFFFFF8] sz=4 acc=2 | REG edx sz=4 acc=1 WR=['-']
0x007CF8D9 49                 dec     ecx                                    ; REG ecx sz=4 acc=3 WR=['ecx']
0x007CF8DA 5a                 pop     edx                                    ; REG edx sz=4 acc=2 WR=['edx']
0x007CF8DB 3bca               cmp     ecx, edx                               ; REG ecx sz=4 acc=1 | REG edx sz=4 acc=1 WR=['-']
0x007CF8DD 894d0c             mov     dword ptr [ebp + 0xc], ecx             ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CF8E0 7605               jbe     0x7cf8e7                               ; IMM 0x7CF8E7 sz=4 acc=0 WR=['-']
0x007CF8E2 89550c             mov     dword ptr [ebp + 0xc], edx             ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG edx sz=4 acc=1 WR=['-']
0x007CF8E5 8bca               mov     ecx, edx                               ; REG ecx sz=4 acc=2 | REG edx sz=4 acc=1 WR=['ecx']
0x007CF8E7 035dfc             add     ebx, dword ptr [ebp - 4]               ; REG ebx sz=4 acc=3 | MEM [base=ebp,disp=0xFFFFFFFC] sz=4 acc=1 WR=['ebx']
0x007CF8EA 8bfb               mov     edi, ebx                               ; REG edi sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['edi']
0x007CF8EC 895df4             mov     dword ptr [ebp - 0xc], ebx             ; MEM [base=ebp,disp=0xFFFFFFF4] sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['-']
0x007CF8EF c1ff04             sar     edi, 4                                 ; REG edi sz=4 acc=3 | IMM 0x4 sz=1 acc=0 WR=['edi']
0x007CF8F2 4f                 dec     edi                                    ; REG edi sz=4 acc=3 WR=['edi']
0x007CF8F3 3bfa               cmp     edi, edx                               ; REG edi sz=4 acc=1 | REG edx sz=4 acc=1 WR=['-']
0x007CF8F5 7602               jbe     0x7cf8f9                               ; IMM 0x7CF8F9 sz=4 acc=0 WR=['-']
0x007CF8F7 8bfa               mov     edi, edx                               ; REG edi sz=4 acc=2 | REG edx sz=4 acc=1 WR=['edi']
0x007CF8F9 3bcf               cmp     ecx, edi                               ; REG ecx sz=4 acc=1 | REG edi sz=4 acc=1 WR=['-']
0x007CF8FB 746b               je      0x7cf968                               ; IMM 0x7CF968 sz=4 acc=0 WR=['-']
0x007CF8FD 8b4df8             mov     ecx, dword ptr [ebp - 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xFFFFFFF8] sz=4 acc=1 WR=['ecx']
0x007CF900 8b5104             mov     edx, dword ptr [ecx + 4]               ; REG edx sz=4 acc=2 | MEM [base=ecx,disp=0x4] sz=4 acc=1 WR=['edx']
0x007CF903 3b5108             cmp     edx, dword ptr [ecx + 8]               ; REG edx sz=4 acc=1 | MEM [base=ecx,disp=0x8] sz=4 acc=1 WR=['-']
0x007CF906 7548               jne     0x7cf950                               ; IMM 0x7CF950 sz=4 acc=0 WR=['-']
0x007CF908 8b4d0c             mov     ecx, dword ptr [ebp + 0xc]             ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
0x007CF90B 83f920             cmp     ecx, 0x20                              ; REG ecx sz=4 acc=1 | IMM 0x20 sz=4 acc=0 WR=['-']
0x007CF90E 731c               jae     0x7cf92c                               ; IMM 0x7CF92C sz=4 acc=0 WR=['-']
0x007CF910 ba00000080         mov     edx, 0x80000000                        ; REG edx sz=4 acc=2 | IMM 0x80000000 sz=4 acc=0 WR=['edx']
0x007CF915 d3ea               shr     edx, cl                                ; REG edx sz=4 acc=3 | REG cl sz=1 acc=1 WR=['edx']
0x007CF917 8d4c0104           lea     ecx, [ecx + eax + 4]                   ; REG ecx sz=4 acc=2 | MEM [base=ecx,idx=eax*x1,disp=0x4] sz=4 acc=1 WR=['ecx']
0x007CF91B f7d2               not     edx                                    ; REG edx sz=4 acc=3 WR=['edx']
0x007CF91D 2154b044           and     dword ptr [eax + esi*4 + 0x44], edx    ; MEM [base=eax,idx=esi*x4,disp=0x44] sz=4 acc=3 | REG edx sz=4 acc=1 WR=['-']
0x007CF921 fe09               dec     byte ptr [ecx]                         ; MEM [base=ecx,disp=0x0] sz=1 acc=3 WR=['-']
0x007CF923 752b               jne     0x7cf950                               ; IMM 0x7CF950 sz=4 acc=0 WR=['-']
0x007CF925 8b4d08             mov     ecx, dword ptr [ebp + 8]               ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
--- W2 END instructions=117 ---

--- W3 start=0x7C93E0 len=0x40 raw=0x3C93E0 ---
0x007C93E0 d28bc65e5bc2       ror     byte ptr [ebx - 0x3da4a13a], cl        ; MEM [base=ebx,disp=0xC25B5EC6] sz=1 acc=1 | REG cl sz=1 acc=1 WR=['-']
0x007C93E6 1000               adc     byte ptr [eax], al                     ; MEM [base=eax,disp=0x0] sz=1 acc=3 | REG al sz=1 acc=1 WR=['-']
0x007C93E8 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
0x007C93E9 8b742408           mov     esi, dword ptr [esp + 8]               ; REG esi sz=4 acc=2 | MEM [base=esp,disp=0x8] sz=4 acc=1 WR=['esi']
0x007C93ED 85f6               test    esi, esi                               ; REG esi sz=4 acc=1 | REG esi sz=4 acc=1 WR=['-']
0x007C93EF 743d               je      0x7c942e                               ; IMM 0x7C942E sz=4 acc=0 WR=['-']
0x007C93F1 6a09               push    9                                      ; IMM 0x9 sz=4 acc=0 WR=['-']
0x007C93F3 e8fd450000         call    0x7cd9f5                               ; IMM 0x7CD9F5 sz=4 acc=0 WR=['-']
0x007C93F8 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
0x007C93F9 e8bf630000         call    0x7cf7bd                               ; IMM 0x7CF7BD sz=4 acc=0 WR=['-']
0x007C93FE 59                 pop     ecx                                    ; REG ecx sz=4 acc=2 WR=['ecx']
0x007C93FF 85c0               test    eax, eax                               ; REG eax sz=4 acc=1 | REG eax sz=4 acc=1 WR=['-']
0x007C9401 59                 pop     ecx                                    ; REG ecx sz=4 acc=2 WR=['ecx']
0x007C9402 7413               je      0x7c9417                               ; IMM 0x7C9417 sz=4 acc=0 WR=['-']
0x007C9404 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
0x007C9405 50                 push    eax                                    ; REG eax sz=4 acc=1 WR=['-']
0x007C9406 e8dd630000         call    0x7cf7e8                               ; IMM 0x7CF7E8 sz=4 acc=0 WR=['-']
0x007C940B 6a09               push    9                                      ; IMM 0x9 sz=4 acc=0 WR=['-']
0x007C940D e844460000         call    0x7cda56                               ; IMM 0x7CDA56 sz=4 acc=0 WR=['-']
0x007C9412 83c40c             add     esp, 0xc                               ; REG esp sz=4 acc=3 | IMM 0xC sz=4 acc=0 WR=['esp']
0x007C9415 5e                 pop     esi                                    ; REG esi sz=4 acc=2 WR=['esi']
0x007C9416 c3                 ret                                            ;  WR=['-']
0x007C9417 6a09               push    9                                      ; IMM 0x9 sz=4 acc=0 WR=['-']
0x007C9419 e838460000         call    0x7cda56                               ; IMM 0x7CDA56 sz=4 acc=0 WR=['-']
0x007C941E 59                 pop     ecx                                    ; REG ecx sz=4 acc=2 WR=['ecx']
0x007C941F 56                 push    esi                                    ; REG esi sz=4 acc=1 WR=['-']
--- W3 END instructions=26 ---

--- W4 start=0x7CFAF0 len=0x30 raw=0x3CFAF0 ---
(W4 = bounded write-site window 0x7CFAF0..0x7CFB20; supplementary to card-mandated W1/W2/W3)
0x007CFAF0 e8148b0d98         call    0x988a8609                             ; IMM 0x988A8609 sz=4 acc=0 WR=['-']
0x007CFAF5 8bb700890d8c       mov     esi, dword ptr [edi - 0x73f27700]      ; REG esi sz=4 acc=2 | MEM [base=edi,disp=0x8C0D8900] sz=4 acc=1 WR=['esi']
0x007CFAFB 8bb700eb038b       mov     esi, dword ptr [edi - 0x74fc1500]      ; REG esi sz=4 acc=2 | MEM [base=edi,disp=0x8B03EB00] sz=4 acc=1 WR=['esi']
0x007CFB01 45                 inc     ebp                                    ; REG ebp sz=4 acc=3 WR=['ebp']
0x007CFB02 08a3908bb700       or      byte ptr [ebx + 0xb78b90], ah          ; MEM [base=ebx,disp=0xB78B90] sz=1 acc=3 | REG ah sz=1 acc=1 WR=['-']
0x007CFB08 8935888bb700       mov     dword ptr [0xb78b88], esi              ; MEM [disp=0xB78B88] sz=4 acc=2 | REG esi sz=4 acc=1 WR=['-']
0x007CFB0E 5f                 pop     edi                                    ; REG edi sz=4 acc=2 WR=['edi']
0x007CFB0F 5e                 pop     esi                                    ; REG esi sz=4 acc=2 WR=['esi']
0x007CFB10 5b                 pop     ebx                                    ; REG ebx sz=4 acc=2 WR=['ebx']
0x007CFB11 c9                 leave                                          ;  WR=['-']
0x007CFB12 c3                 ret                                            ;  WR=['-']
0x007CFB13 55                 push    ebp                                    ; REG ebp sz=4 acc=1 WR=['-']
0x007CFB14 8bec               mov     ebp, esp                               ; REG ebp sz=4 acc=2 | REG esp sz=4 acc=1 WR=['ebp']
0x007CFB16 83ec14             sub     esp, 0x14                              ; REG esp sz=4 acc=3 | IMM 0x14 sz=4 acc=0 WR=['esp']
0x007CFB19 a1948bb700         mov     eax, dword ptr [0xb78b94]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B94] sz=4 acc=1 WR=['eax']
--- W4 END instructions=15 ---

--- W5 start=0x7CFB03 len=0x10 raw=0x3CFB03 ---
(W5 = DISASM FROM EXACT 0x7CFB03 to avoid W4 linear-desync at 0x7CFB02)
0x007CFB03 a3908bb700         mov     dword ptr [0xb78b90], eax              ; MEM [disp=0xB78B90] sz=4 acc=2 | REG eax sz=4 acc=1 WR=['-']
0x007CFB08 8935888bb700       mov     dword ptr [0xb78b88], esi              ; MEM [disp=0xB78B88] sz=4 acc=2 | REG esi sz=4 acc=1 WR=['-']
0x007CFB0E 5f                 pop     edi                                    ; REG edi sz=4 acc=2 WR=['edi']
0x007CFB0F 5e                 pop     esi                                    ; REG esi sz=4 acc=2 WR=['esi']
0x007CFB10 5b                 pop     ebx                                    ; REG ebx sz=4 acc=2 WR=['ebx']
0x007CFB11 c9                 leave                                          ;  WR=['-']
0x007CFB12 c3                 ret                                            ;  WR=['-']
--- W5 END instructions=7 ---

--- W6 start=0x7CFA00 len=0x110 raw=0x3CFA00 ---
(W6 = bounded write-site tail 0x7CFA00..0x7CFB10; for last-writer analysis before global stores)
0x007CFA00 8b5df4             mov     ebx, dword ptr [ebp - 0xc]             ; REG ebx sz=4 acc=2 | MEM [base=ebp,disp=0xFFFFFFF4] sz=4 acc=1 WR=['ebx']
0x007CFA03 8b45f0             mov     eax, dword ptr [ebp - 0x10]            ; REG eax sz=4 acc=2 | MEM [base=ebp,disp=0xFFFFFFF0] sz=4 acc=1 WR=['eax']
0x007CFA06 891a               mov     dword ptr [edx], ebx                   ; MEM [base=edx,disp=0x0] sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['-']
0x007CFA08 895c13fc           mov     dword ptr [ebx + edx - 4], ebx         ; MEM [base=ebx,idx=edx*x1,disp=0xFFFFFFFC] sz=4 acc=2 | REG ebx sz=4 acc=1 WR=['-']
0x007CFA0C ff08               dec     dword ptr [eax]                        ; MEM [base=eax,disp=0x0] sz=4 acc=3 WR=['-']
0x007CFA0E 0f85fa000000       jne     0x7cfb0e                               ; IMM 0x7CFB0E sz=4 acc=0 WR=['-']
0x007CFA14 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA19 85c0               test    eax, eax                               ; REG eax sz=4 acc=1 | REG eax sz=4 acc=1 WR=['-']
0x007CFA1B 0f84df000000       je      0x7cfb00                               ; IMM 0x7CFB00 sz=4 acc=0 WR=['-']
0x007CFA21 8b0d888bb700       mov     ecx, dword ptr [0xb78b88]              ; REG ecx sz=4 acc=2 | MEM [disp=0xB78B88] sz=4 acc=1 WR=['ecx']
0x007CFA27 8b3d90127e00       mov     edi, dword ptr [0x7e1290]              ; REG edi sz=4 acc=2 | MEM [disp=0x7E1290] sz=4 acc=1 WR=['edi']
0x007CFA2D c1e10f             shl     ecx, 0xf                               ; REG ecx sz=4 acc=3 | IMM 0xF sz=1 acc=0 WR=['ecx']
0x007CFA30 03480c             add     ecx, dword ptr [eax + 0xc]             ; REG ecx sz=4 acc=3 | MEM [base=eax,disp=0xC] sz=4 acc=1 WR=['ecx']
0x007CFA33 bb00800000         mov     ebx, 0x8000                            ; REG ebx sz=4 acc=2 | IMM 0x8000 sz=4 acc=0 WR=['ebx']
0x007CFA38 6800400000         push    0x4000                                 ; IMM 0x4000 sz=4 acc=0 WR=['-']
0x007CFA3D 53                 push    ebx                                    ; REG ebx sz=4 acc=1 WR=['-']
0x007CFA3E 51                 push    ecx                                    ; REG ecx sz=4 acc=1 WR=['-']
0x007CFA3F ffd7               call    edi                                    ; REG edi sz=4 acc=1 WR=['-']
0x007CFA41 8b0d888bb700       mov     ecx, dword ptr [0xb78b88]              ; REG ecx sz=4 acc=2 | MEM [disp=0xB78B88] sz=4 acc=1 WR=['ecx']
0x007CFA47 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA4C ba00000080         mov     edx, 0x80000000                        ; REG edx sz=4 acc=2 | IMM 0x80000000 sz=4 acc=0 WR=['edx']
0x007CFA51 d3ea               shr     edx, cl                                ; REG edx sz=4 acc=3 | REG cl sz=1 acc=1 WR=['edx']
0x007CFA53 095008             or      dword ptr [eax + 8], edx               ; MEM [base=eax,disp=0x8] sz=4 acc=3 | REG edx sz=4 acc=1 WR=['-']
0x007CFA56 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA5B 8b0d888bb700       mov     ecx, dword ptr [0xb78b88]              ; REG ecx sz=4 acc=2 | MEM [disp=0xB78B88] sz=4 acc=1 WR=['ecx']
0x007CFA61 8b4010             mov     eax, dword ptr [eax + 0x10]            ; REG eax sz=4 acc=2 | MEM [base=eax,disp=0x10] sz=4 acc=1 WR=['eax']
0x007CFA64 83a488c400000000   and     dword ptr [eax + ecx*4 + 0xc4], 0      ; MEM [base=eax,idx=ecx*x4,disp=0xC4] sz=4 acc=3 | IMM 0x0 sz=4 acc=0 WR=['-']
0x007CFA6C a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA71 8b4010             mov     eax, dword ptr [eax + 0x10]            ; REG eax sz=4 acc=2 | MEM [base=eax,disp=0x10] sz=4 acc=1 WR=['eax']
0x007CFA74 fe4843             dec     byte ptr [eax + 0x43]                  ; MEM [base=eax,disp=0x43] sz=1 acc=3 WR=['-']
0x007CFA77 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA7C 8b4810             mov     ecx, dword ptr [eax + 0x10]            ; REG ecx sz=4 acc=2 | MEM [base=eax,disp=0x10] sz=4 acc=1 WR=['ecx']
0x007CFA7F 80794300           cmp     byte ptr [ecx + 0x43], 0               ; MEM [base=ecx,disp=0x43] sz=1 acc=1 | IMM 0x0 sz=1 acc=0 WR=['-']
0x007CFA83 7509               jne     0x7cfa8e                               ; IMM 0x7CFA8E sz=4 acc=0 WR=['-']
0x007CFA85 836004fe           and     dword ptr [eax + 4], 0xfffffffe        ; MEM [base=eax,disp=0x4] sz=4 acc=3 | IMM 0xFFFFFFFE sz=4 acc=0 WR=['-']
0x007CFA89 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFA8E 837808ff           cmp     dword ptr [eax + 8], -1                ; MEM [base=eax,disp=0x8] sz=4 acc=1 | IMM 0xFFFFFFFF sz=4 acc=0 WR=['-']
0x007CFA92 756c               jne     0x7cfb00                               ; IMM 0x7CFB00 sz=4 acc=0 WR=['-']
0x007CFA94 53                 push    ebx                                    ; REG ebx sz=4 acc=1 WR=['-']
0x007CFA95 6a00               push    0                                      ; IMM 0x0 sz=4 acc=0 WR=['-']
0x007CFA97 ff700c             push    dword ptr [eax + 0xc]                  ; MEM [base=eax,disp=0xC] sz=4 acc=1 WR=['-']
0x007CFA9A ffd7               call    edi                                    ; REG edi sz=4 acc=1 WR=['-']
0x007CFA9C a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFAA1 ff7010             push    dword ptr [eax + 0x10]                 ; MEM [base=eax,disp=0x10] sz=4 acc=1 WR=['-']
0x007CFAA4 6a00               push    0                                      ; IMM 0x0 sz=4 acc=0 WR=['-']
0x007CFAA6 ff359c8bb700       push    dword ptr [0xb78b9c]                   ; MEM [disp=0xB78B9C] sz=4 acc=1 WR=['-']
0x007CFAAC ff157c127e00       call    dword ptr [0x7e127c]                   ; MEM [disp=0x7E127C] sz=4 acc=1 WR=['-']
0x007CFAB2 a1948bb700         mov     eax, dword ptr [0xb78b94]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B94] sz=4 acc=1 WR=['eax']
0x007CFAB7 8b15988bb700       mov     edx, dword ptr [0xb78b98]              ; REG edx sz=4 acc=2 | MEM [disp=0xB78B98] sz=4 acc=1 WR=['edx']
0x007CFABD 8d0480             lea     eax, [eax + eax*4]                     ; REG eax sz=4 acc=2 | MEM [base=eax,idx=eax*x4,disp=0x0] sz=4 acc=1 WR=['eax']
0x007CFAC0 c1e002             shl     eax, 2                                 ; REG eax sz=4 acc=3 | IMM 0x2 sz=1 acc=0 WR=['eax']
0x007CFAC3 8bc8               mov     ecx, eax                               ; REG ecx sz=4 acc=2 | REG eax sz=4 acc=1 WR=['ecx']
0x007CFAC5 a1908bb700         mov     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=2 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['eax']
0x007CFACA 2bc8               sub     ecx, eax                               ; REG ecx sz=4 acc=3 | REG eax sz=4 acc=1 WR=['ecx']
0x007CFACC 8d4c11ec           lea     ecx, [ecx + edx - 0x14]                ; REG ecx sz=4 acc=2 | MEM [base=ecx,idx=edx*x1,disp=0xFFFFFFEC] sz=4 acc=1 WR=['ecx']
0x007CFAD0 51                 push    ecx                                    ; REG ecx sz=4 acc=1 WR=['-']
0x007CFAD1 8d4814             lea     ecx, [eax + 0x14]                      ; REG ecx sz=4 acc=2 | MEM [base=eax,disp=0x14] sz=4 acc=1 WR=['ecx']
0x007CFAD4 51                 push    ecx                                    ; REG ecx sz=4 acc=1 WR=['-']
0x007CFAD5 50                 push    eax                                    ; REG eax sz=4 acc=1 WR=['-']
0x007CFAD6 e8b5a5ffff         call    0x7ca090                               ; IMM 0x7CA090 sz=4 acc=0 WR=['-']
0x007CFADB 8b4508             mov     eax, dword ptr [ebp + 8]               ; REG eax sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['eax']
0x007CFADE 83c40c             add     esp, 0xc                               ; REG esp sz=4 acc=3 | IMM 0xC sz=4 acc=0 WR=['esp']
0x007CFAE1 ff0d948bb700       dec     dword ptr [0xb78b94]                   ; MEM [disp=0xB78B94] sz=4 acc=3 WR=['-']
0x007CFAE7 3b05908bb700       cmp     eax, dword ptr [0xb78b90]              ; REG eax sz=4 acc=1 | MEM [disp=0xB78B90] sz=4 acc=1 WR=['-']
0x007CFAED 7603               jbe     0x7cfaf2                               ; IMM 0x7CFAF2 sz=4 acc=0 WR=['-']
0x007CFAEF 83e814             sub     eax, 0x14                              ; REG eax sz=4 acc=3 | IMM 0x14 sz=4 acc=0 WR=['eax']
0x007CFAF2 8b0d988bb700       mov     ecx, dword ptr [0xb78b98]              ; REG ecx sz=4 acc=2 | MEM [disp=0xB78B98] sz=4 acc=1 WR=['ecx']
0x007CFAF8 890d8c8bb700       mov     dword ptr [0xb78b8c], ecx              ; MEM [disp=0xB78B8C] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
0x007CFAFE eb03               jmp     0x7cfb03                               ; IMM 0x7CFB03 sz=4 acc=0 WR=['-']
0x007CFB00 8b4508             mov     eax, dword ptr [ebp + 8]               ; REG eax sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['eax']
0x007CFB03 a3908bb700         mov     dword ptr [0xb78b90], eax              ; MEM [disp=0xB78B90] sz=4 acc=2 | REG eax sz=4 acc=1 WR=['-']
0x007CFB08 8935888bb700       mov     dword ptr [0xb78b88], esi              ; MEM [disp=0xB78B88] sz=4 acc=2 | REG esi sz=4 acc=1 WR=['-']
0x007CFB0E 5f                 pop     edi                                    ; REG edi sz=4 acc=2 WR=['edi']
0x007CFB0F 5e                 pop     esi                                    ; REG esi sz=4 acc=2 WR=['esi']
--- W6 END instructions=74 ---

== E. FOCUSED DEF-USE ==
[E1] W1 (0x7CF7BD..0x7CF7E7) eax writers:
   0x007CF7BD a1948bb700 mov eax, dword ptr [0xb78b94]
   0x007CF7C5 a1988bb700 mov eax, dword ptr [0xb78b98]
   0x007CF7E0 83c014 add eax, 0x14
   0x007CF7E5 33c0 xor eax, eax
[E1] LAST eax writer inside W1 = 0x007CF7E5: xor eax, eax ; REG eax sz=4 acc=3 | REG eax sz=4 acc=1
[E1] w1_count=14 (all window 33; tail beyond W1 boundary excluded)
[E2] W2 refs to [ebp+8]/[ebp+0xc]:
   0x007CF7EE 8b550c mov edx, dword ptr [ebp + 0xc] ; REG edx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['edx']
   0x007CF7F1 8b4d08 mov ecx, dword ptr [ebp + 8] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
   0x007CF836 894d0c mov dword ptr [ebp + 0xc], ecx ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
   0x007CF83D 897d0c mov dword ptr [ebp + 0xc], edi ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG edi sz=4 acc=1 WR=['-']
   0x007CF84A 8b4d0c mov ecx, dword ptr [ebp + 0xc] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
   0x007CF867 8b4d08 mov ecx, dword ptr [ebp + 8] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
   0x007CF878 8b4d0c mov ecx, dword ptr [ebp + 0xc] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
   0x007CF88C 8b4d08 mov ecx, dword ptr [ebp + 8] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
   0x007CF8DD 894d0c mov dword ptr [ebp + 0xc], ecx ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG ecx sz=4 acc=1 WR=['-']
   0x007CF8E2 89550c mov dword ptr [ebp + 0xc], edx ; MEM [base=ebp,disp=0xC] sz=4 acc=2 | REG edx sz=4 acc=1 WR=['-']
   0x007CF908 8b4d0c mov ecx, dword ptr [ebp + 0xc] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0xC] sz=4 acc=1 WR=['ecx']
   0x007CF925 8b4d08 mov ecx, dword ptr [ebp + 8] ; REG ecx sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1 WR=['ecx']
[E2] count=12
[E6] W6 last writers before stores at 0x7CFB03/0x7CFB08:
   eax last=0x007CFB00 mov eax, dword ptr [ebp + 8] ; REG eax sz=4 acc=2 | MEM [base=ebp,disp=0x8] sz=4 acc=1
   esi last=NONE in W6
[E6] W6 count(before 0x7CFB08)=71 total=74
[E3] W2 instructions writing eax/ecx/esi:
   0x007CF7F1 8b4d08 mov ecx, dword ptr [ebp + 8] WR=['ecx']
   0x007CF7F6 8b4110 mov eax, dword ptr [ecx + 0x10] WR=['eax']
   0x007CF7F9 8bf2 mov esi, edx WR=['esi']
   0x007CF7FB 2b710c sub esi, dword ptr [ecx + 0xc] WR=['esi']
   0x007CF805 c1ee0f shr esi, 0xf WR=['esi']
   0x007CF808 8bce mov ecx, esi WR=['ecx']
   0x007CF80D 69c904020000 imul ecx, ecx, 0x204 WR=['ecx']
   0x007CF817 8d8c0144010000 lea ecx, [ecx + eax + 0x144] WR=['ecx']
   0x007CF824 8b0c13 mov ecx, dword ptr [ebx + edx] WR=['ecx']
   0x007CF82F c1f904 sar ecx, 4 WR=['ecx']
   0x007CF834 49 dec ecx WR=['ecx']
   0x007CF840 8b4c1304 mov ecx, dword ptr [ebx + edx + 4] WR=['ecx']
   0x007CF84A 8b4d0c mov ecx, dword ptr [ebp + 0xc] WR=['ecx']
   0x007CF859 8d4c0104 lea ecx, [ecx + eax + 4] WR=['ecx']
   0x007CF867 8b4d08 mov ecx, dword ptr [ebp + 8] WR=['ecx']
   0x007CF86E 83c1e0 add ecx, -0x20 WR=['ecx']
   0x007CF878 8b4d0c mov ecx, dword ptr [ebp + 0xc] WR=['ecx']
   0x007CF87B 8d4c0104 lea ecx, [ecx + eax + 4] WR=['ecx']
   0x007CF88C 8b4d08 mov ecx, dword ptr [ebp + 8] WR=['ecx']
   0x007CF892 8b4c1308 mov ecx, dword ptr [ebx + edx + 8] WR=['ecx']
   0x007CF89D 8b4c1304 mov ecx, dword ptr [ebx + edx + 4] WR=['ecx']
   0x007CF8BC 8b4dfc mov ecx, dword ptr [ebp - 4] WR=['ecx']
   0x007CF8BF 83e101 and ecx, 1 WR=['ecx']
   0x007CF8CE 8b4dfc mov ecx, dword ptr [ebp - 4] WR=['ecx']
   0x007CF8D1 c1f904 sar ecx, 4 WR=['ecx']
   0x007CF8D9 49 dec ecx WR=['ecx']
   0x007CF8E5 8bca mov ecx, edx WR=['ecx']
   0x007CF8FD 8b4df8 mov ecx, dword ptr [ebp - 8] WR=['ecx']
   0x007CF908 8b4d0c mov ecx, dword ptr [ebp + 0xc] WR=['ecx']
   0x007CF917 8d4c0104 lea ecx, [ecx + eax + 4] WR=['ecx']
   0x007CF925 8b4d08 mov ecx, dword ptr [ebp + 8] WR=['ecx']
[E4] W3 caller window:
   0x007C93E0 d28bc65e5bc2 ror byte ptr [ebx - 0x3da4a13a], cl ; MEM [base=ebx,disp=0xC25B5EC6] sz=1 acc=1 | REG cl sz=1 acc=1 WR=['-']
   0x007C93E6 1000 adc byte ptr [eax], al ; MEM [base=eax,disp=0x0] sz=1 acc=3 | REG al sz=1 acc=1 WR=['-']
   0x007C93E8 56 push esi ; REG esi sz=4 acc=1 WR=['-']
   0x007C93E9 8b742408 mov esi, dword ptr [esp + 8] ; REG esi sz=4 acc=2 | MEM [base=esp,disp=0x8] sz=4 acc=1 WR=['esi']
   0x007C93ED 85f6 test esi, esi ; REG esi sz=4 acc=1 | REG esi sz=4 acc=1 WR=['-']
   0x007C93EF 743d je 0x7c942e ; IMM 0x7C942E sz=4 acc=0 WR=['-']
   0x007C93F1 6a09 push 9 ; IMM 0x9 sz=4 acc=0 WR=['-']
   0x007C93F3 e8fd450000 call 0x7cd9f5 ; IMM 0x7CD9F5 sz=4 acc=0 WR=['-']
   0x007C93F8 56 push esi ; REG esi sz=4 acc=1 WR=['-']
   0x007C93F9 e8bf630000 call 0x7cf7bd ; IMM 0x7CF7BD sz=4 acc=0 WR=['-']
   0x007C93FE 59 pop ecx ; REG ecx sz=4 acc=2 WR=['ecx']
   0x007C93FF 85c0 test eax, eax ; REG eax sz=4 acc=1 | REG eax sz=4 acc=1 WR=['-']
   0x007C9401 59 pop ecx ; REG ecx sz=4 acc=2 WR=['ecx']
   0x007C9402 7413 je 0x7c9417 ; IMM 0x7C9417 sz=4 acc=0 WR=['-']
   0x007C9404 56 push esi ; REG esi sz=4 acc=1 WR=['-']
   0x007C9405 50 push eax ; REG eax sz=4 acc=1 WR=['-']
   0x007C9406 e8dd630000 call 0x7cf7e8 ; IMM 0x7CF7E8 sz=4 acc=0 WR=['-']
   0x007C940B 6a09 push 9 ; IMM 0x9 sz=4 acc=0 WR=['-']
   0x007C940D e844460000 call 0x7cda56 ; IMM 0x7CDA56 sz=4 acc=0 WR=['-']
   0x007C9412 83c40c add esp, 0xc ; REG esp sz=4 acc=3 | IMM 0xC sz=4 acc=0 WR=['esp']
   0x007C9415 5e pop esi ; REG esi sz=4 acc=2 WR=['esi']
   0x007C9416 c3 ret  ;  WR=['-']
   0x007C9417 6a09 push 9 ; IMM 0x9 sz=4 acc=0 WR=['-']
   0x007C9419 e838460000 call 0x7cda56 ; IMM 0x7CDA56 sz=4 acc=0 WR=['-']
   0x007C941E 59 pop ecx ; REG ecx sz=4 acc=2 WR=['ecx']
   0x007C941F 56 push esi ; REG esi sz=4 acc=1 WR=['-']
[E5] between call 0x7C93F9 and push esi 0x7C9404 count=4
   0x007C93FE 59 pop ecx WR=['ecx']
   0x007C93FF 85c0 test eax, eax WR=['-']
   0x007C9401 59 pop ecx WR=['ecx']
   0x007C9402 7413 je 0x7c9417 WR=['-']
[E5] mid writes eax/esi = []

== F. WRITE-SITE BYTE CONTEXT (+/-6) ==
VA=0x7CFAFD raw=0x3CFAFD pre6=00890d8c8bb7 | post6=00eb038b4508
VA=0x7CFB03 raw=0x3CFB03 pre6=00eb038b4508 | post6=a3908bb70089
VA=0x7CFB08 raw=0x3CFB08 pre6=08a3908bb700 | post6=8935888bb700
VA=0x7CFB12 raw=0x3CFB12 pre6=b7005f5e5bc9 | post6=c3558bec83ec
bytes after ret@0x7CFB12 (+16): c3558bec83ec14a1948bb7008b15988b
manual 0x7CFB03: op=A3 target=0x00B78B90 is_a3=True
manual 0x7CFB08: op=8935 target=0x00B78B88 is_890d=False is_8935=True
note: card positive-control expected 890d888bb700; actual is 8935888bb700; both encode mov [0xB78B88], reg (modrm 0x0d=ecx / 0x35=esi). recorded per measured bytes.

== G. OUTPUTS ==
