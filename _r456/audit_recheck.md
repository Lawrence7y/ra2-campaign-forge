# S456-R456-AUDIT 独立复核：H3 链表语义边界与 H1 同源数组结论反证

- 角色=audit，家族=hy4，provider=magpie-anthropic，model=work/cn:hy4flash-free
- 目标：`ra2bench/gamemd.exe`（PE32，ImageBase=0x400000）；只读复核，产物仅本文件。
- 未启动 gamemd.exe；未对整段 .text 做 detail 解码（仅局部 0x7cf64c..0x7cfa20 及函数入口局部解码）；无后台/孤儿进程。
- EXE 字节数=4825360，SHA-256=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 节表：`.text VA=0x401000 VS=0x3DF38D RAW=0x3E0000 PTR=0x1000 sha256=c0368a179f6e1a0f` / `.rdata VA=0x7e1000 VS=0x30074 RAW=0x31000 PTR=0x3E1000 sha256=efce5b84ebf6fbb2` / `.data VA=0x812000 VS=0x367BE4 RAW=0x6C000 PTR=0x412000 sha256=c67eaa0fffa56fe7` / `.rsrc VA=0xb7a000 VS=0x18128 RAW=0x19000 PTR=0x47E000 sha256=02259fd60cbdbd5b` / `.detour VA=0xb93000 VS=0x2718 RAW=0x3000 PTR=0x497000 sha256=5caa9431b4fca0b0`
- .text 原始字节 SHA-256=`c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`

## 1. 局部反汇编全量 0x7CF7E8..0x7CFA20

- 函数入口候选（向前最近 `55 8b ec`）= 0x7cf64c；本次 CFG 解码起点=0x7cf64c；请求窗口解码指令数=195，CFG 局部解码指令数=342。
- 格式：`地址  字节  mnemonic operands  标记`；标记 J=跳转目标，S=[ebp-0x10] 触摸，C=ecx 写，D=edi 写，X=四组交叉写地址。

```asm
007CF7E8  55                   push    ebp                                
007CF7E9  8bec                 mov     ebp, esp                           
007CF7EB  83ec14               sub     esp, 0x14                          
007CF7EE  8b550c               mov     edx, dword ptr [ebp + 0xc]         
007CF7F1  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF7F4  53                   push    ebx                                
007CF7F5  56                   push    esi                                
007CF7F6  8b4110               mov     eax, dword ptr [ecx + 0x10]        
007CF7F9  8bf2                 mov     esi, edx                           
007CF7FB  2b710c               sub     esi, dword ptr [ecx + 0xc]         
007CF7FE  8b5afc               mov     ebx, dword ptr [edx - 4]           
007CF801  83c2fc               add     edx, -4                            
007CF804  57                   push    edi                                
007CF805  c1ee0f               shr     esi, 0xf                           
007CF808  8bce                 mov     ecx, esi                           C
007CF80A  8b7afc               mov     edi, dword ptr [edx - 4]           D
007CF80D  69c904020000         imul    ecx, ecx, 0x204                    C
007CF813  4b                   dec     ebx                                
007CF814  897dfc               mov     dword ptr [ebp - 4], edi           
007CF817  8d8c0144010000       lea     ecx, [ecx + eax + 0x144]           C
007CF81E  895df4               mov     dword ptr [ebp - 0xc], ebx         
007CF821  894df0               mov     dword ptr [ebp - 0x10], ecx        S
007CF824  8b0c13               mov     ecx, dword ptr [ebx + edx]         C
007CF827  f6c101               test    cl, 1                              
007CF82A  894df8               mov     dword ptr [ebp - 8], ecx           
007CF82D  757f                 jne     0x7cf8ae                           
007CF82F  c1f904               sar     ecx, 4                             C
007CF832  6a3f                 push    0x3f                               
007CF834  49                   dec     ecx                                C
007CF835  5f                   pop     edi                                D
007CF836  894d0c               mov     dword ptr [ebp + 0xc], ecx         
007CF839  3bcf                 cmp     ecx, edi                           
007CF83B  7603                 jbe     0x7cf840                           
007CF83D  897d0c               mov     dword ptr [ebp + 0xc], edi         
007CF840  8b4c1304             mov     ecx, dword ptr [ebx + edx + 4]     J C
007CF844  3b4c1308             cmp     ecx, dword ptr [ebx + edx + 8]     
007CF848  7548                 jne     0x7cf892                           
007CF84A  8b4d0c               mov     ecx, dword ptr [ebp + 0xc]         C
007CF84D  83f920               cmp     ecx, 0x20                          
007CF850  731c                 jae     0x7cf86e                           
007CF852  bf00000080           mov     edi, 0x80000000                    D
007CF857  d3ef                 shr     edi, cl                            D
007CF859  8d4c0104             lea     ecx, [ecx + eax + 4]               C
007CF85D  f7d7                 not     edi                                D
007CF85F  217cb044             and     dword ptr [eax + esi*4 + 0x44], edi 
007CF863  fe09                 dec     byte ptr [ecx]                     
007CF865  752b                 jne     0x7cf892                           
007CF867  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF86A  2139                 and     dword ptr [ecx], edi               
007CF86C  eb24                 jmp     0x7cf892                           
007CF86E  83c1e0               add     ecx, -0x20                         J C
007CF871  bf00000080           mov     edi, 0x80000000                    D
007CF876  d3ef                 shr     edi, cl                            D
007CF878  8b4d0c               mov     ecx, dword ptr [ebp + 0xc]         C
007CF87B  8d4c0104             lea     ecx, [ecx + eax + 4]               C
007CF87F  f7d7                 not     edi                                D
007CF881  21bcb0c4000000       and     dword ptr [eax + esi*4 + 0xc4], edi 
007CF888  fe09                 dec     byte ptr [ecx]                     
007CF88A  7506                 jne     0x7cf892                           
007CF88C  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF88F  217904               and     dword ptr [ecx + 4], edi           
007CF892  8b4c1308             mov     ecx, dword ptr [ebx + edx + 8]     J C
007CF896  8b7c1304             mov     edi, dword ptr [ebx + edx + 4]     D
007CF89A  897904               mov     dword ptr [ecx + 4], edi           X
007CF89D  8b4c1304             mov     ecx, dword ptr [ebx + edx + 4]     C
007CF8A1  8b7c1308             mov     edi, dword ptr [ebx + edx + 8]     D
007CF8A5  035df8               add     ebx, dword ptr [ebp - 8]           
007CF8A8  897908               mov     dword ptr [ecx + 8], edi           X
007CF8AB  895df4               mov     dword ptr [ebp - 0xc], ebx         
007CF8AE  8bfb                 mov     edi, ebx                           J D
007CF8B0  c1ff04               sar     edi, 4                             D
007CF8B3  4f                   dec     edi                                D
007CF8B4  83ff3f               cmp     edi, 0x3f                          
007CF8B7  7603                 jbe     0x7cf8bc                           
007CF8B9  6a3f                 push    0x3f                               
007CF8BB  5f                   pop     edi                                D
007CF8BC  8b4dfc               mov     ecx, dword ptr [ebp - 4]           J C
007CF8BF  83e101               and     ecx, 1                             C
007CF8C2  894dec               mov     dword ptr [ebp - 0x14], ecx        
007CF8C5  0f85a0000000         jne     0x7cf96b                           
007CF8CB  2b55fc               sub     edx, dword ptr [ebp - 4]           
007CF8CE  8b4dfc               mov     ecx, dword ptr [ebp - 4]           C
007CF8D1  c1f904               sar     ecx, 4                             C
007CF8D4  6a3f                 push    0x3f                               
007CF8D6  8955f8               mov     dword ptr [ebp - 8], edx           
007CF8D9  49                   dec     ecx                                C
007CF8DA  5a                   pop     edx                                
007CF8DB  3bca                 cmp     ecx, edx                           
007CF8DD  894d0c               mov     dword ptr [ebp + 0xc], ecx         
007CF8E0  7605                 jbe     0x7cf8e7                           
007CF8E2  89550c               mov     dword ptr [ebp + 0xc], edx         
007CF8E5  8bca                 mov     ecx, edx                           C
007CF8E7  035dfc               add     ebx, dword ptr [ebp - 4]           J
007CF8EA  8bfb                 mov     edi, ebx                           D
007CF8EC  895df4               mov     dword ptr [ebp - 0xc], ebx         
007CF8EF  c1ff04               sar     edi, 4                             D
007CF8F2  4f                   dec     edi                                D
007CF8F3  3bfa                 cmp     edi, edx                           
007CF8F5  7602                 jbe     0x7cf8f9                           
007CF8F7  8bfa                 mov     edi, edx                           D
007CF8F9  3bcf                 cmp     ecx, edi                           J
007CF8FB  746b                 je      0x7cf968                           
007CF8FD  8b4df8               mov     ecx, dword ptr [ebp - 8]           C
007CF900  8b5104               mov     edx, dword ptr [ecx + 4]           
007CF903  3b5108               cmp     edx, dword ptr [ecx + 8]           
007CF906  7548                 jne     0x7cf950                           
007CF908  8b4d0c               mov     ecx, dword ptr [ebp + 0xc]         C
007CF90B  83f920               cmp     ecx, 0x20                          
007CF90E  731c                 jae     0x7cf92c                           
007CF910  ba00000080           mov     edx, 0x80000000                    
007CF915  d3ea                 shr     edx, cl                            
007CF917  8d4c0104             lea     ecx, [ecx + eax + 4]               C
007CF91B  f7d2                 not     edx                                
007CF91D  2154b044             and     dword ptr [eax + esi*4 + 0x44], edx 
007CF921  fe09                 dec     byte ptr [ecx]                     
007CF923  752b                 jne     0x7cf950                           
007CF925  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF928  2111                 and     dword ptr [ecx], edx               
007CF92A  eb24                 jmp     0x7cf950                           
007CF92C  83c1e0               add     ecx, -0x20                         J C
007CF92F  ba00000080           mov     edx, 0x80000000                    
007CF934  d3ea                 shr     edx, cl                            
007CF936  8b4d0c               mov     ecx, dword ptr [ebp + 0xc]         C
007CF939  8d4c0104             lea     ecx, [ecx + eax + 4]               C
007CF93D  f7d2                 not     edx                                
007CF93F  2194b0c4000000       and     dword ptr [eax + esi*4 + 0xc4], edx 
007CF946  fe09                 dec     byte ptr [ecx]                     
007CF948  7506                 jne     0x7cf950                           
007CF94A  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF94D  215104               and     dword ptr [ecx + 4], edx           
007CF950  8b4df8               mov     ecx, dword ptr [ebp - 8]           J C
007CF953  8b5108               mov     edx, dword ptr [ecx + 8]           
007CF956  8b4904               mov     ecx, dword ptr [ecx + 4]           C
007CF959  894a04               mov     dword ptr [edx + 4], ecx           X
007CF95C  8b4df8               mov     ecx, dword ptr [ebp - 8]           C
007CF95F  8b5104               mov     edx, dword ptr [ecx + 4]           
007CF962  8b4908               mov     ecx, dword ptr [ecx + 8]           C
007CF965  894a08               mov     dword ptr [edx + 8], ecx           X
007CF968  8b55f8               mov     edx, dword ptr [ebp - 8]           J
007CF96B  837dec00             cmp     dword ptr [ebp - 0x14], 0          J
007CF96F  7509                 jne     0x7cf97a                           
007CF971  397d0c               cmp     dword ptr [ebp + 0xc], edi         
007CF974  0f8489000000         je      0x7cfa03                           
007CF97A  8b4df0               mov     ecx, dword ptr [ebp - 0x10]        J S C
007CF97D  8d0cf9               lea     ecx, [ecx + edi*8]                 C
007CF980  8b4904               mov     ecx, dword ptr [ecx + 4]           C
007CF983  894a04               mov     dword ptr [edx + 4], ecx           X
007CF986  8b4df0               mov     ecx, dword ptr [ebp - 0x10]        S C
007CF989  8d0cf9               lea     ecx, [ecx + edi*8]                 C
007CF98C  894a08               mov     dword ptr [edx + 8], ecx           X
007CF98F  895104               mov     dword ptr [ecx + 4], edx           X
007CF992  8b4a04               mov     ecx, dword ptr [edx + 4]           C
007CF995  895108               mov     dword ptr [ecx + 8], edx           X
007CF998  8b4a04               mov     ecx, dword ptr [edx + 4]           C
007CF99B  3b4a08               cmp     ecx, dword ptr [edx + 8]           
007CF99E  7563                 jne     0x7cfa03                           
007CF9A0  8a4c0704             mov     cl, byte ptr [edi + eax + 4]       
007CF9A4  83ff20               cmp     edi, 0x20                          
007CF9A7  884d0f               mov     byte ptr [ebp + 0xf], cl           
007CF9AA  fec1                 inc     cl                                 
007CF9AC  884c0704             mov     byte ptr [edi + eax + 4], cl       
007CF9B0  7325                 jae     0x7cf9d7                           
007CF9B2  807d0f00             cmp     byte ptr [ebp + 0xf], 0            
007CF9B6  750e                 jne     0x7cf9c6                           
007CF9B8  bb00000080           mov     ebx, 0x80000000                    
007CF9BD  8bcf                 mov     ecx, edi                           C
007CF9BF  d3eb                 shr     ebx, cl                            
007CF9C1  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF9C4  0919                 or      dword ptr [ecx], ebx               
007CF9C6  bb00000080           mov     ebx, 0x80000000                    J
007CF9CB  8bcf                 mov     ecx, edi                           C
007CF9CD  d3eb                 shr     ebx, cl                            
007CF9CF  8d44b044             lea     eax, [eax + esi*4 + 0x44]          
007CF9D3  0918                 or      dword ptr [eax], ebx               
007CF9D5  eb29                 jmp     0x7cfa00                           
007CF9D7  807d0f00             cmp     byte ptr [ebp + 0xf], 0            J
007CF9DB  7510                 jne     0x7cf9ed                           
007CF9DD  8d4fe0               lea     ecx, [edi - 0x20]                  C
007CF9E0  bb00000080           mov     ebx, 0x80000000                    
007CF9E5  d3eb                 shr     ebx, cl                            
007CF9E7  8b4d08               mov     ecx, dword ptr [ebp + 8]           C
007CF9EA  095904               or      dword ptr [ecx + 4], ebx           
007CF9ED  8d4fe0               lea     ecx, [edi - 0x20]                  J C
007CF9F0  bf00000080           mov     edi, 0x80000000                    D
007CF9F5  d3ef                 shr     edi, cl                            D
007CF9F7  8d84b0c4000000       lea     eax, [eax + esi*4 + 0xc4]          
007CF9FE  0938                 or      dword ptr [eax], edi               
007CFA00  8b5df4               mov     ebx, dword ptr [ebp - 0xc]         J
007CFA03  8b45f0               mov     eax, dword ptr [ebp - 0x10]        J S
007CFA06  891a                 mov     dword ptr [edx], ebx               
007CFA08  895c13fc             mov     dword ptr [ebx + edx - 4], ebx     
007CFA0C  ff08                 dec     dword ptr [eax]                    
007CFA0E  0f85fa000000         jne     0x7cfb0e                           
007CFA14  a1908bb700           mov     eax, dword ptr [0xb78b90]          
007CFA19  85c0                 test    eax, eax                           
```

## 2. 控制流与 [ebp-0x10] / ecx / edi 写入清单

### 2.1 [ebp-0x10] 全部触摸（请求窗口内）

| VA | 访问 | 指令 |
|---|---|---|
| 0x7cf821 | W | mov dword ptr [ebp - 0x10], ecx |
| 0x7cf97a | R | mov ecx, dword ptr [ebp - 0x10] |
| 0x7cf986 | R | mov ecx, dword ptr [ebp - 0x10] |
| 0x7cfa03 | R | mov eax, dword ptr [ebp - 0x10] |
- 区间 `0x7CF821 <= VA <= 0x7CF97A` 内触摸数=2；区间 `0x7CF821 <= VA < 0x7CF97A` 内触摸数=1。
- 全窗口内对 EBP 的写入数=1（(8189929, 'mov', 'ebp, esp')）。

### 2.2 ecx / edi 写入（0x7CF821..0x7CF97A）

- ecx 写：闭区间 32 条，开区间 31 条；edi 写：闭区间 17 条，开区间 17 条；二者合计闭区间 49。
- ecx 写清单（32）：
```
  0x7cf824  mov ecx, dword ptr [ebx + edx]
  0x7cf82f  sar ecx, 4
  0x7cf834  dec ecx
  0x7cf840  mov ecx, dword ptr [ebx + edx + 4]
  0x7cf84a  mov ecx, dword ptr [ebp + 0xc]
  0x7cf859  lea ecx, [ecx + eax + 4]
  0x7cf867  mov ecx, dword ptr [ebp + 8]
  0x7cf86e  add ecx, -0x20
  0x7cf878  mov ecx, dword ptr [ebp + 0xc]
  0x7cf87b  lea ecx, [ecx + eax + 4]
  0x7cf88c  mov ecx, dword ptr [ebp + 8]
  0x7cf892  mov ecx, dword ptr [ebx + edx + 8]
  0x7cf89d  mov ecx, dword ptr [ebx + edx + 4]
  0x7cf8bc  mov ecx, dword ptr [ebp - 4]
  0x7cf8bf  and ecx, 1
  0x7cf8ce  mov ecx, dword ptr [ebp - 4]
  0x7cf8d1  sar ecx, 4
  0x7cf8d9  dec ecx
  0x7cf8e5  mov ecx, edx
  0x7cf8fd  mov ecx, dword ptr [ebp - 8]
  0x7cf908  mov ecx, dword ptr [ebp + 0xc]
  0x7cf917  lea ecx, [ecx + eax + 4]
  0x7cf925  mov ecx, dword ptr [ebp + 8]
  0x7cf92c  add ecx, -0x20
  0x7cf936  mov ecx, dword ptr [ebp + 0xc]
  0x7cf939  lea ecx, [ecx + eax + 4]
  0x7cf94a  mov ecx, dword ptr [ebp + 8]
  0x7cf950  mov ecx, dword ptr [ebp - 8]
  0x7cf956  mov ecx, dword ptr [ecx + 4]
  0x7cf95c  mov ecx, dword ptr [ebp - 8]
  0x7cf962  mov ecx, dword ptr [ecx + 8]
  0x7cf97a  mov ecx, dword ptr [ebp - 0x10]
```
- edi 写清单（17）：
```
  0x7cf835  pop edi
  0x7cf852  mov edi, 0x80000000
  0x7cf857  shr edi, cl
  0x7cf85d  not edi
  0x7cf871  mov edi, 0x80000000
  0x7cf876  shr edi, cl
  0x7cf87f  not edi
  0x7cf896  mov edi, dword ptr [ebx + edx + 4]
  0x7cf8a1  mov edi, dword ptr [ebx + edx + 8]
  0x7cf8ae  mov edi, ebx
  0x7cf8b0  sar edi, 4
  0x7cf8b3  dec edi
  0x7cf8bb  pop edi
  0x7cf8ea  mov edi, ebx
  0x7cf8ef  sar edi, 4
  0x7cf8f2  dec edi
  0x7cf8f7  mov edi, edx
```

### 2.3 覆盖路径检查：跳入 / push-pop 别名 / call 返回值

- 函数入口至 0x7CF821 之前、且跳入 (0x7CF821, 0x7CF97A] 的分支数=0：无
- 请求窗口内 call 数=0（无）；因此不存在窗口内 call 返回值覆盖 ecx/edi 的路径。
- push/pop 共 10 条：
```
  0x7cf7e8  push ebp
  0x7cf7f4  push ebx
  0x7cf7f5  push esi
  0x7cf804  push edi
  0x7cf832  push 0x3f
  0x7cf835  pop edi
  0x7cf8b9  push 0x3f
  0x7cf8bb  pop edi
  0x7cf8d4  push 0x3f
  0x7cf8da  pop edx
```
- 其中 `push 0x3f; pop edi`（0x7CF8B9/0x7CF8BB）构成常量别名覆盖 edi；未见 `push [ebp-0x10]` 或 `pop [ebp-0x10]` 形式的栈别名改写。
- 窗口内跳转清单（25）：
```
  0x7cf82d  jne -> 0x7cf8ae
  0x7cf83b  jbe -> 0x7cf840
  0x7cf848  jne -> 0x7cf892
  0x7cf850  jae -> 0x7cf86e
  0x7cf865  jne -> 0x7cf892
  0x7cf86c  jmp -> 0x7cf892
  0x7cf88a  jne -> 0x7cf892
  0x7cf8b7  jbe -> 0x7cf8bc
  0x7cf8c5  jne -> 0x7cf96b
  0x7cf8e0  jbe -> 0x7cf8e7
  0x7cf8f5  jbe -> 0x7cf8f9
  0x7cf8fb  je -> 0x7cf968
  0x7cf906  jne -> 0x7cf950
  0x7cf90e  jae -> 0x7cf92c
  0x7cf923  jne -> 0x7cf950
  0x7cf92a  jmp -> 0x7cf950
  0x7cf948  jne -> 0x7cf950
  0x7cf96f  jne -> 0x7cf97a
  0x7cf974  je -> 0x7cfa03
  0x7cf99e  jne -> 0x7cfa03
  0x7cf9b0  jae -> 0x7cf9d7
  0x7cf9b6  jne -> 0x7cf9c6
  0x7cf9d5  jmp -> 0x7cfa00
  0x7cf9db  jne -> 0x7cf9ed
  0x7cfa0e  jne -> 0x7cfb0e
```

### 2.4 关键点的线性符号状态（独立符号执行，非卡A/卡B结论复用）

| VA | 指令 | 执行前 ecx | 执行前 edi | [ebp-0x10] 状态 |
|---|---|---|---|---|
| 0x7cf821 | mov dword ptr [ebp - 0x10], ecx | LEA:[ecxeax*1+0x144] | MEM:[edx-0x4] | UNSET |
| 0x7cf8ae | mov edi, ebx | MEM:[ebxedx*1+0x4] | MEM:[ebxedx*1+0x8] | LEA:[ecxeax*1+0x144] |
| 0x7cf8b0 | sar edi, 4 | MEM:[ebxedx*1+0x4] | add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]) | LEA:[ecxeax*1+0x144] |
| 0x7cf8b3 | dec edi | MEM:[ebxedx*1+0x4] | sar(add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]),IMM:0x4) | LEA:[ecxeax*1+0x144] |
| 0x7cf8b4 | cmp edi, 0x3f | MEM:[ebxedx*1+0x4] | dec(sar(add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]),IMM:0x4)) | LEA:[ecxeax*1+0x144] |
| 0x7cf8b7 | jbe 0x7cf8bc | MEM:[ebxedx*1+0x4] | dec(sar(add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]),IMM:0x4)) | LEA:[ecxeax*1+0x144] |
| 0x7cf8b9 | push 0x3f | MEM:[ebxedx*1+0x4] | dec(sar(add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]),IMM:0x4)) | LEA:[ecxeax*1+0x144] |
| 0x7cf8bb | pop edi | MEM:[ebxedx*1+0x4] | dec(sar(add(dec(MEM:[edx-0x4]),MEM:[ebxedx*1]),IMM:0x4)) | LEA:[ecxeax*1+0x144] |
| 0x7cf97a | mov ecx, dword ptr [ebp - 0x10] | MEM:[ecx+0x8] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf97d | lea ecx, [ecx + edi*8] | LEA:[ecxeax*1+0x144] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf980 | mov ecx, dword ptr [ecx + 4] | LEA:[ecxedi*8] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf986 | mov ecx, dword ptr [ebp - 0x10] | MEM:[ecx+0x4] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf989 | lea ecx, [ecx + edi*8] | LEA:[ecxeax*1+0x144] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf89a | mov dword ptr [ecx + 4], edi | MEM:[ebxedx*1+0x8] | MEM:[ebxedx*1+0x4] | LEA:[ecxeax*1+0x144] |
| 0x7cf8a8 | mov dword ptr [ecx + 8], edi | MEM:[ebxedx*1+0x4] | MEM:[ebxedx*1+0x8] | LEA:[ecxeax*1+0x144] |
| 0x7cf959 | mov dword ptr [edx + 4], ecx | MEM:[ecx+0x4] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf965 | mov dword ptr [edx + 8], ecx | MEM:[ecx+0x8] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf983 | mov dword ptr [edx + 4], ecx | MEM:[ecx+0x4] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf98c | mov dword ptr [edx + 8], ecx | LEA:[ecxedi*8] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf98f | mov dword ptr [ecx + 4], edx | LEA:[ecxedi*8] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cf995 | mov dword ptr [ecx + 8], edx | MEM:[edx+0x4] | IMM:0x3f | LEA:[ecxeax*1+0x144] |
| 0x7cfa03 | mov eax, dword ptr [ebp - 0x10] | LEA:[edi-0x20] | shr(IMM:0x80000000,inc(MEM:[edieax*1+0x4])) | LEA:[ecxeax*1+0x144] |
| 0x7cfa06 | mov dword ptr [edx], ebx | LEA:[edi-0x20] | shr(IMM:0x80000000,inc(MEM:[edieax*1+0x4])) | LEA:[ecxeax*1+0x144] |
| 0x7cfa0c | dec dword ptr [eax] | LEA:[edi-0x20] | shr(IMM:0x80000000,inc(MEM:[edieax*1+0x4])) | LEA:[ecxeax*1+0x144] |

## 3. 锚点精确复算

判定列：EX=VA 处字面命中，+1/+10=错锚字面命中；FW=全镜像命中数，.text=节内命中数，W=本窗口内命中数，Shift=VA+1..VA+0x11 窗口内命中数。

| VA | 模式 | EX | +1 | +0x10 | FW | .text | W | Shift | 全镜像命中 VA（最多 40） |
|---|---|---|---|---|---|---|---|---|---|
| 0x7cf821 | `894df0` | True | False | False | 5 | 5 | 1 | 0 | 0x7bb0c3, 0x7cadca, 0x7cf821, 0x7cfb39, 0x7d7c69 |
| 0x7cf97a | `8b4df0` | True | False | False | 31 | 31 | 2 | 1 | 0x47f1dd, 0x551ee0, 0x551f2d, 0x6bbe43, 0x6bbec3, 0x6bc327, 0x6bd871, 0x6bd891, 0x6be163, 0x7ca91d, 0x7caa6f, 0x7cab13, 0x7cae66, 0x7cc821, 0x7cc859, 0x7ce2ca, 0x7ce2d1, 0x7cf97a, 0x7cf986, 0x7d052e, 0x7d1255, 0x7d6c22, 0x7d7c98, 0x7d9863, 0x7da2a7, 0x7da4b0, 0x7da993, 0x7dc5cd, 0x7dc6eb, 0x7dd529, 0x7dd538 |
| 0x7cf986 | `8b4df0` | True | False | False | 31 | 31 | 2 | 0 | 0x47f1dd, 0x551ee0, 0x551f2d, 0x6bbe43, 0x6bbec3, 0x6bc327, 0x6bd871, 0x6bd891, 0x6be163, 0x7ca91d, 0x7caa6f, 0x7cab13, 0x7cae66, 0x7cc821, 0x7cc859, 0x7ce2ca, 0x7ce2d1, 0x7cf97a, 0x7cf986, 0x7d052e, 0x7d1255, 0x7d6c22, 0x7d7c98, 0x7d9863, 0x7da2a7, 0x7da4b0, 0x7da993, 0x7dc5cd, 0x7dc6eb, 0x7dd529, 0x7dd538 |
| 0x7cf97d | `8d0cf9` | True | False | False | 4 | 4 | 2 | 1 | 0x4565ad, 0x45660d, 0x7cf97d, 0x7cf989 |
| 0x7cf989 | `8d0cf9` | True | False | False | 4 | 4 | 2 | 0 | 0x4565ad, 0x45660d, 0x7cf97d, 0x7cf989 |
| 0x7cfa06 | `891a` | True | False | False | 37 | 35 | 1 | 0 | 0x40ab0d, 0x421c53, 0x42c8af, 0x43fd63, 0x472224, 0x486417, 0x48645a, 0x48649e, 0x4864e1, 0x48b3ad, 0x48b3b9, 0x48b3c9, 0x495e1a, 0x4a78bf, 0x4d151a, 0x51ae1d, 0x51b9de, 0x55b1c4, 0x588528, 0x5ccaad, 0x5d2136, 0x62ab18, 0x638069, 0x659333, 0x68fb8a, 0x6923eb, 0x6a5519, 0x6b9c07, 0x6e1473, 0x741f91, 0x763b79, 0x7c6103, 0x7c61fd, 0x7c8c54, 0x7cfa06, 0x82e848, 0x868b51 |
| 0x7cfa0c | `ff08` | True | False | False | 173 | 151 | 1 | 0 | 0x4168ee, 0x416a31, 0x4170dc, 0x4195e2, 0x4252dd, 0x431217, 0x4314ad, 0x445558, 0x452ab4, 0x4677fb, 0x46dd58, 0x47cbc5, 0x47cc79, 0x47cd42, 0x47ce23, 0x47fce7, 0x47ffcd, 0x480c63, 0x48195b, 0x4819ba, 0x481e3b, 0x481e90, 0x485a2a, 0x4891b6, 0x4a9be9, 0x4a9f96, 0x4aa202, 0x4ab150, 0x4ab23d, 0x4ab32c, 0x4ace59, 0x4b1792, 0x4b2057, 0x4b2162, 0x4b252c, 0x4b4a45, 0x4b4ab9, 0x4b6b22, 0x4b730f, 0x4c343c |

- 卡B自报 `8d0cf9=4`、`8b4df0=31`：独立实测 `8d0cf9` FW=4/.text=4，VA=0x4565ad, 0x45660d, 0x7cf97d, 0x7cf989；`8b4df0` FW=31/.text=31，VA=0x47f1dd, 0x551ee0, 0x551f2d, 0x6bbe43, 0x6bbec3, 0x6bc327, 0x6bd871, 0x6bd891, 0x6be163, 0x7ca91d, 0x7caa6f, 0x7cab13, 0x7cae66, 0x7cc821, 0x7cc859, 0x7ce2ca, 0x7ce2d1, 0x7cf97a, 0x7cf986, 0x7d052e, 0x7d1255, 0x7d6c22, 0x7d7c98, 0x7d9863, 0x7da2a7, 0x7da4b0, 0x7da993, 0x7dc5cd, 0x7dc6eb, 0x7dd529, 0x7dd538。
- 卡A自报 `891a` FW=37/.text=35、`ff08` FW=173/.text=151：独立实测 `891a` FW=37/.text=35，`ff08` FW=173/.text=151。
- 全部 7 个锚 EX=7；错锚 +1=0、+0x10=0。

## 4. 卡A“严格交叉写”四组独立判定

判据：组1 写 `[x+4]<-y`、组2 写 `[y+8]<-x`（允许组内两地址互换角色），且 x/y 的符号来源必须一致；仅当 base1==value2 且 value1==base2 且 disp 为 4/8 组合时判 True。

| 组 | 地址 | 字节 | 指令 | base 符号 | disp | value 符号 | 严格交叉 |
|---|---|---|---|---|---|---|---|
| 0x7cf89a/0x7cf8a8 | 0x7cf89a | `897904` | mov dword ptr [ecx + 4], edi | MEM:[ebxedx*1+0x8] | +0x4 | MEM:[ebxedx*1+0x4] | True |
| 0x7cf89a/0x7cf8a8 | 0x7cf8a8 | `897908` | mov dword ptr [ecx + 8], edi | MEM:[ebxedx*1+0x4] | +0x8 | MEM:[ebxedx*1+0x8] | True |
| 0x7cf959/0x7cf965 | 0x7cf959 | `894a04` | mov dword ptr [edx + 4], ecx | MEM:[ecx+0x8] | +0x4 | MEM:[ecx+0x4] | True |
| 0x7cf959/0x7cf965 | 0x7cf965 | `894a08` | mov dword ptr [edx + 8], ecx | MEM:[ecx+0x4] | +0x8 | MEM:[ecx+0x8] | True |
| 0x7cf983/0x7cf98c | 0x7cf983 | `894a04` | mov dword ptr [edx + 4], ecx | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | +0x4 | MEM:[ecx+0x4] | False |
| 0x7cf983/0x7cf98c | 0x7cf98c | `894a08` | mov dword ptr [edx + 8], ecx | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | +0x8 | LEA:[ecxedi*8] | False |
| 0x7cf98f/0x7cf995 | 0x7cf98f | `895104` | mov dword ptr [ecx + 4], edx | LEA:[ecxedi*8] | +0x4 | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | False |
| 0x7cf98f/0x7cf995 | 0x7cf995 | `895108` | mov dword ptr [ecx + 8], edx | MEM:[edx+0x4] | +0x8 | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | False |

- 组1 =True；组2 =True；组3 =False；组4 =False。
- 遗漏路径搜索：窗口内所有 `[reg+4]/[reg+8]` 存储如下（供等价互链复核）：

| VA | 指令 | base 符号 | disp | value 符号 |
|---|---|---|---|---|
| 0x7cf89a | mov dword ptr [ecx + 4], edi | MEM:[ebxedx*1+0x8] | +0x4 | MEM:[ebxedx*1+0x4] |
| 0x7cf8a8 | mov dword ptr [ecx + 8], edi | MEM:[ebxedx*1+0x4] | +0x8 | MEM:[ebxedx*1+0x8] |
| 0x7cf959 | mov dword ptr [edx + 4], ecx | MEM:[ecx+0x8] | +0x4 | MEM:[ecx+0x4] |
| 0x7cf965 | mov dword ptr [edx + 8], ecx | MEM:[ecx+0x4] | +0x8 | MEM:[ecx+0x8] |
| 0x7cf983 | mov dword ptr [edx + 4], ecx | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | +0x4 | MEM:[ecx+0x4] |
| 0x7cf98c | mov dword ptr [edx + 8], ecx | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) | +0x8 | LEA:[ecxedi*8] |
| 0x7cf98f | mov dword ptr [ecx + 4], edx | LEA:[ecxedi*8] | +0x4 | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) |
| 0x7cf995 | mov dword ptr [ecx + 8], edx | MEM:[edx+0x4] | +0x8 | sub(add(MEM:[ebp+0xc],IMM:0xfffffffc),MEM:[edx-0x4]) |
| 0x7cf9ac | mov byte ptr [edi + eax + 4], cl | IMM:0x3f | +0x4 | inc(MEM:[edieax*1+0x4]) |

## 5. 卡B H1 反证检查

- (a) 0x7CF97A `mov ecx,[ebp-0x10]`：线性符号状态中 [ebp-0x10]=`LEA:[ecxeax*1+0x144]`，执行前 ecx=`MEM:[ecx+0x8]`。
- (b) 0x7CF8AE..0x7CF8BB edi 链是否被中间分支改写：该链区间内分支=(8190135, 'jbe', '0x7cf8bc')；0x7CF8BB 之后至 0x7CF97A 之前 edi 写数=4（(8190186, 'mov', 'edi, ebx'), (8190191, 'sar', 'edi, 4'), (8190194, 'dec', 'edi'), (8190199, 'mov', 'edi, edx')）。
- (c) 0x7CF980 `mov ecx,[ecx+4]` 后的使用：0x7CF98C 写 `[edx+8]` 的 value 符号=`LEA:[ecxedi*8]`，0x7CF98F 写 `[ecx+4]` 的 base 符号=`LEA:[ecxedi*8]`。
- 若两者相同，则 +4 字段读出的值被当作节点基址，同一偏移 +4 同时承载“被读数据”与“链指针”两种语义；卡B“槽内含可读 +4 字段”的表述应加风险注记。

## 6. 统计口径核对（只核数字，不升格语义）

- 模式 A 三种口径：v1（第二条起点在 o+3..o+3+12 闭区间）=661；v2（o+3..o+3+12 开区间）=605；v3（从 o 起 0..12 字节重叠）=596；卡A自报=665。命中样例（前 10）：0x401a25->0x401a30, 0x403824->0x403827, 0x40387d->0x403880, 0x405beb->0x405bee, 0x4072c2->0x4072c5, 0x40739a->0x40739d, 0x4086df->0x4086e2, 0x40e324->0x40e327, 0x40e3ad->0x40e3b6, 0x410d28->0x410d30。
- `ff08`：FW=173 / .text=151（卡A 173/151）；`891a`：FW=37 / .text=35（卡A 37/35）。
- `8d0cf9`：FW=4 / .text=4（卡B 4/4）；`8b4df0`：FW=31 / .text=31（卡B 31/31）。
- 反控：DEADBEEF_LE FW=0/.text=0; DEADBEEF_BE FW=0/.text=0; 894f05 FW=0/.text=0; misalign_8d0cfa FW=0/.text=0

## 7. 独立结论

- **卡A H3：未被反证（在本窗口内）。** 组1/组2 严格交叉写成立==True/=True；组3/组4 成立==False/=False。目标链 0x7CF97A/0x7CF986 的两条写入不满足 x+4=y 且 y+8=x 的符号互链条件，卡A 的 H3 判定在静态层面保持。
- **卡B H1：主结论未被反证，但“+4 字段”表述存在语义风险。** ecx 基址同源与 edi clamp 链在本次独立符号执行下成立；若 0x7CF980 读出的 [ecx+4] 值被 0x7CF98F 当作节点基址写回，则 +4 的双语义风险成立，H1 的“同源数组”结论本身不因此被推翻，但“槽内含可读 +4 字段”应限定为“+4 处可读取一个被后续用作指针的值”。
- **两者可同时成立**：卡B 判的是“二次索引基址同源 + 步长 8”，卡A 判的是“目标链是否严格互链”；同源数组不蕴含互链，互链也不要求同源索引，二者不在同一逻辑层面，无冲突。
- **仍存疑点**：（1）本次为线性符号执行，未对全函数做支配/数据流不动点分析；（2）运行期对象身份、分配器与节点大小仍不可证；（3）模式 A 的 665 仅为字节层统计口径，不能升格为链语义；（4）+4 字段双语义需要运行期采样或调用点交叉证据才能定论。

---

取证命令：单次 Python（pefile 映射 + capstone 局部 detail 解码 + 线性符号执行 + 原始字节统计），无外部进程残留。

