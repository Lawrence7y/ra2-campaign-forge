# S452-R452-A EVIDENCE · 0x7CFB08 处 ESI 精确来源与 0xB78B88 写入值全路径追踪

## 0. 取证口径
纯静态取证：只读 ra2bench/gamemd.exe；capstone x86-32 detail=True 仅解码 0x7CF7E8..0x7CFB11 共 810 字节；未启动 gamemd.exe，未做运行期推断，未猜测任何符号名。
解码结果：263 条指令，无法解码字节 0 处（无）。
操作数写检测：capstone operand.access 方式=有效；交叉文本复核 ESI 写 4 条、EAX 写 20 条。

## 1. 文件与节表
文件长度 4825360 字节；sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；期望 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；结果 MATCH。
ImageBase 0x400000
节 .text    VA 0x401000  raw 0x1000  raw_size 0x3E0000  virt_size 0x3DF38D
节 .rdata   VA 0x7E1000  raw 0x3E1000  raw_size 0x31000  virt_size 0x30074
节 .data    VA 0x812000  raw 0x412000  raw_size 0x6C000  virt_size 0x367BE4
节 .rsrc    VA 0xB7A000  raw 0x47E000  raw_size 0x19000  virt_size 0x18128
节 .detour  VA 0xB93000  raw 0x497000  raw_size 0x3000  virt_size 0x2718
解码区间 0x007CF7E8..0x007CFB12 落在 .text（VA 0x401000）内，文件偏移 0x3CF7E8。

## 2. 全量线性解码（0x7CF7E8..0x7CFB11，逐条地址/字节/文本）
  007CF7E8  55                    push ebp
  007CF7E9  8bec                  mov ebp, esp
  007CF7EB  83ec14                sub esp, 0x14
  007CF7EE  8b550c                mov edx, dword ptr [ebp + 0xc]
  007CF7F1  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF7F4  53                    push ebx
  007CF7F5  56                    push esi
  007CF7F6  8b4110                mov eax, dword ptr [ecx + 0x10]
  007CF7F9  8bf2                  mov esi, edx
  007CF7FB  2b710c                sub esi, dword ptr [ecx + 0xc]
  007CF7FE  8b5afc                mov ebx, dword ptr [edx - 4]
  007CF801  83c2fc                add edx, -4
  007CF804  57                    push edi
  007CF805  c1ee0f                shr esi, 0xf
  007CF808  8bce                  mov ecx, esi
  007CF80A  8b7afc                mov edi, dword ptr [edx - 4]
  007CF80D  69c904020000          imul ecx, ecx, 0x204
  007CF813  4b                    dec ebx
  007CF814  897dfc                mov dword ptr [ebp - 4], edi
  007CF817  8d8c0144010000        lea ecx, [ecx + eax + 0x144]
  007CF81E  895df4                mov dword ptr [ebp - 0xc], ebx
  007CF821  894df0                mov dword ptr [ebp - 0x10], ecx
  007CF824  8b0c13                mov ecx, dword ptr [ebx + edx]
  007CF827  f6c101                test cl, 1
  007CF82A  894df8                mov dword ptr [ebp - 8], ecx
  007CF82D  757f                  jne 0x7cf8ae
  007CF82F  c1f904                sar ecx, 4
  007CF832  6a3f                  push 0x3f
  007CF834  49                    dec ecx
  007CF835  5f                    pop edi
  007CF836  894d0c                mov dword ptr [ebp + 0xc], ecx
  007CF839  3bcf                  cmp ecx, edi
  007CF83B  7603                  jbe 0x7cf840
  007CF83D  897d0c                mov dword ptr [ebp + 0xc], edi
  007CF840  8b4c1304              mov ecx, dword ptr [ebx + edx + 4]
  007CF844  3b4c1308              cmp ecx, dword ptr [ebx + edx + 8]
  007CF848  7548                  jne 0x7cf892
  007CF84A  8b4d0c                mov ecx, dword ptr [ebp + 0xc]
  007CF84D  83f920                cmp ecx, 0x20
  007CF850  731c                  jae 0x7cf86e
  007CF852  bf00000080            mov edi, 0x80000000
  007CF857  d3ef                  shr edi, cl
  007CF859  8d4c0104              lea ecx, [ecx + eax + 4]
  007CF85D  f7d7                  not edi
  007CF85F  217cb044              and dword ptr [eax + esi*4 + 0x44], edi
  007CF863  fe09                  dec byte ptr [ecx]
  007CF865  752b                  jne 0x7cf892
  007CF867  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF86A  2139                  and dword ptr [ecx], edi
  007CF86C  eb24                  jmp 0x7cf892
  007CF86E  83c1e0                add ecx, -0x20
  007CF871  bf00000080            mov edi, 0x80000000
  007CF876  d3ef                  shr edi, cl
  007CF878  8b4d0c                mov ecx, dword ptr [ebp + 0xc]
  007CF87B  8d4c0104              lea ecx, [ecx + eax + 4]
  007CF87F  f7d7                  not edi
  007CF881  21bcb0c4000000        and dword ptr [eax + esi*4 + 0xc4], edi
  007CF888  fe09                  dec byte ptr [ecx]
  007CF88A  7506                  jne 0x7cf892
  007CF88C  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF88F  217904                and dword ptr [ecx + 4], edi
  007CF892  8b4c1308              mov ecx, dword ptr [ebx + edx + 8]
  007CF896  8b7c1304              mov edi, dword ptr [ebx + edx + 4]
  007CF89A  897904                mov dword ptr [ecx + 4], edi
  007CF89D  8b4c1304              mov ecx, dword ptr [ebx + edx + 4]
  007CF8A1  8b7c1308              mov edi, dword ptr [ebx + edx + 8]
  007CF8A5  035df8                add ebx, dword ptr [ebp - 8]
  007CF8A8  897908                mov dword ptr [ecx + 8], edi
  007CF8AB  895df4                mov dword ptr [ebp - 0xc], ebx
  007CF8AE  8bfb                  mov edi, ebx
  007CF8B0  c1ff04                sar edi, 4
  007CF8B3  4f                    dec edi
  007CF8B4  83ff3f                cmp edi, 0x3f
  007CF8B7  7603                  jbe 0x7cf8bc
  007CF8B9  6a3f                  push 0x3f
  007CF8BB  5f                    pop edi
  007CF8BC  8b4dfc                mov ecx, dword ptr [ebp - 4]
  007CF8BF  83e101                and ecx, 1
  007CF8C2  894dec                mov dword ptr [ebp - 0x14], ecx
  007CF8C5  0f85a0000000          jne 0x7cf96b
  007CF8CB  2b55fc                sub edx, dword ptr [ebp - 4]
  007CF8CE  8b4dfc                mov ecx, dword ptr [ebp - 4]
  007CF8D1  c1f904                sar ecx, 4
  007CF8D4  6a3f                  push 0x3f
  007CF8D6  8955f8                mov dword ptr [ebp - 8], edx
  007CF8D9  49                    dec ecx
  007CF8DA  5a                    pop edx
  007CF8DB  3bca                  cmp ecx, edx
  007CF8DD  894d0c                mov dword ptr [ebp + 0xc], ecx
  007CF8E0  7605                  jbe 0x7cf8e7
  007CF8E2  89550c                mov dword ptr [ebp + 0xc], edx
  007CF8E5  8bca                  mov ecx, edx
  007CF8E7  035dfc                add ebx, dword ptr [ebp - 4]
  007CF8EA  8bfb                  mov edi, ebx
  007CF8EC  895df4                mov dword ptr [ebp - 0xc], ebx
  007CF8EF  c1ff04                sar edi, 4
  007CF8F2  4f                    dec edi
  007CF8F3  3bfa                  cmp edi, edx
  007CF8F5  7602                  jbe 0x7cf8f9
  007CF8F7  8bfa                  mov edi, edx
  007CF8F9  3bcf                  cmp ecx, edi
  007CF8FB  746b                  je 0x7cf968
  007CF8FD  8b4df8                mov ecx, dword ptr [ebp - 8]
  007CF900  8b5104                mov edx, dword ptr [ecx + 4]
  007CF903  3b5108                cmp edx, dword ptr [ecx + 8]
  007CF906  7548                  jne 0x7cf950
  007CF908  8b4d0c                mov ecx, dword ptr [ebp + 0xc]
  007CF90B  83f920                cmp ecx, 0x20
  007CF90E  731c                  jae 0x7cf92c
  007CF910  ba00000080            mov edx, 0x80000000
  007CF915  d3ea                  shr edx, cl
  007CF917  8d4c0104              lea ecx, [ecx + eax + 4]
  007CF91B  f7d2                  not edx
  007CF91D  2154b044              and dword ptr [eax + esi*4 + 0x44], edx
  007CF921  fe09                  dec byte ptr [ecx]
  007CF923  752b                  jne 0x7cf950
  007CF925  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF928  2111                  and dword ptr [ecx], edx
  007CF92A  eb24                  jmp 0x7cf950
  007CF92C  83c1e0                add ecx, -0x20
  007CF92F  ba00000080            mov edx, 0x80000000
  007CF934  d3ea                  shr edx, cl
  007CF936  8b4d0c                mov ecx, dword ptr [ebp + 0xc]
  007CF939  8d4c0104              lea ecx, [ecx + eax + 4]
  007CF93D  f7d2                  not edx
  007CF93F  2194b0c4000000        and dword ptr [eax + esi*4 + 0xc4], edx
  007CF946  fe09                  dec byte ptr [ecx]
  007CF948  7506                  jne 0x7cf950
  007CF94A  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF94D  215104                and dword ptr [ecx + 4], edx
  007CF950  8b4df8                mov ecx, dword ptr [ebp - 8]
  007CF953  8b5108                mov edx, dword ptr [ecx + 8]
  007CF956  8b4904                mov ecx, dword ptr [ecx + 4]
  007CF959  894a04                mov dword ptr [edx + 4], ecx
  007CF95C  8b4df8                mov ecx, dword ptr [ebp - 8]
  007CF95F  8b5104                mov edx, dword ptr [ecx + 4]
  007CF962  8b4908                mov ecx, dword ptr [ecx + 8]
  007CF965  894a08                mov dword ptr [edx + 8], ecx
  007CF968  8b55f8                mov edx, dword ptr [ebp - 8]
  007CF96B  837dec00              cmp dword ptr [ebp - 0x14], 0
  007CF96F  7509                  jne 0x7cf97a
  007CF971  397d0c                cmp dword ptr [ebp + 0xc], edi
  007CF974  0f8489000000          je 0x7cfa03
  007CF97A  8b4df0                mov ecx, dword ptr [ebp - 0x10]
  007CF97D  8d0cf9                lea ecx, [ecx + edi*8]
  007CF980  8b4904                mov ecx, dword ptr [ecx + 4]
  007CF983  894a04                mov dword ptr [edx + 4], ecx
  007CF986  8b4df0                mov ecx, dword ptr [ebp - 0x10]
  007CF989  8d0cf9                lea ecx, [ecx + edi*8]
  007CF98C  894a08                mov dword ptr [edx + 8], ecx
  007CF98F  895104                mov dword ptr [ecx + 4], edx
  007CF992  8b4a04                mov ecx, dword ptr [edx + 4]
  007CF995  895108                mov dword ptr [ecx + 8], edx
  007CF998  8b4a04                mov ecx, dword ptr [edx + 4]
  007CF99B  3b4a08                cmp ecx, dword ptr [edx + 8]
  007CF99E  7563                  jne 0x7cfa03
  007CF9A0  8a4c0704              mov cl, byte ptr [edi + eax + 4]
  007CF9A4  83ff20                cmp edi, 0x20
  007CF9A7  884d0f                mov byte ptr [ebp + 0xf], cl
  007CF9AA  fec1                  inc cl
  007CF9AC  884c0704              mov byte ptr [edi + eax + 4], cl
  007CF9B0  7325                  jae 0x7cf9d7
  007CF9B2  807d0f00              cmp byte ptr [ebp + 0xf], 0
  007CF9B6  750e                  jne 0x7cf9c6
  007CF9B8  bb00000080            mov ebx, 0x80000000
  007CF9BD  8bcf                  mov ecx, edi
  007CF9BF  d3eb                  shr ebx, cl
  007CF9C1  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF9C4  0919                  or dword ptr [ecx], ebx
  007CF9C6  bb00000080            mov ebx, 0x80000000
  007CF9CB  8bcf                  mov ecx, edi
  007CF9CD  d3eb                  shr ebx, cl
  007CF9CF  8d44b044              lea eax, [eax + esi*4 + 0x44]
  007CF9D3  0918                  or dword ptr [eax], ebx
  007CF9D5  eb29                  jmp 0x7cfa00
  007CF9D7  807d0f00              cmp byte ptr [ebp + 0xf], 0
  007CF9DB  7510                  jne 0x7cf9ed
  007CF9DD  8d4fe0                lea ecx, [edi - 0x20]
  007CF9E0  bb00000080            mov ebx, 0x80000000
  007CF9E5  d3eb                  shr ebx, cl
  007CF9E7  8b4d08                mov ecx, dword ptr [ebp + 8]
  007CF9EA  095904                or dword ptr [ecx + 4], ebx
  007CF9ED  8d4fe0                lea ecx, [edi - 0x20]
  007CF9F0  bf00000080            mov edi, 0x80000000
  007CF9F5  d3ef                  shr edi, cl
  007CF9F7  8d84b0c4000000        lea eax, [eax + esi*4 + 0xc4]
  007CF9FE  0938                  or dword ptr [eax], edi
  007CFA00  8b5df4                mov ebx, dword ptr [ebp - 0xc]
  007CFA03  8b45f0                mov eax, dword ptr [ebp - 0x10]
  007CFA06  891a                  mov dword ptr [edx], ebx
  007CFA08  895c13fc              mov dword ptr [ebx + edx - 4], ebx
  007CFA0C  ff08                  dec dword ptr [eax]
  007CFA0E  0f85fa000000          jne 0x7cfb0e
  007CFA14  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA19  85c0                  test eax, eax
  007CFA1B  0f84df000000          je 0x7cfb00
  007CFA21  8b0d888bb700          mov ecx, dword ptr [0xb78b88]
  007CFA27  8b3d90127e00          mov edi, dword ptr [0x7e1290]
  007CFA2D  c1e10f                shl ecx, 0xf
  007CFA30  03480c                add ecx, dword ptr [eax + 0xc]
  007CFA33  bb00800000            mov ebx, 0x8000
  007CFA38  6800400000            push 0x4000
  007CFA3D  53                    push ebx
  007CFA3E  51                    push ecx
  007CFA3F  ffd7                  call edi
  007CFA41  8b0d888bb700          mov ecx, dword ptr [0xb78b88]
  007CFA47  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA4C  ba00000080            mov edx, 0x80000000
  007CFA51  d3ea                  shr edx, cl
  007CFA53  095008                or dword ptr [eax + 8], edx
  007CFA56  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA5B  8b0d888bb700          mov ecx, dword ptr [0xb78b88]
  007CFA61  8b4010                mov eax, dword ptr [eax + 0x10]
  007CFA64  83a488c400000000      and dword ptr [eax + ecx*4 + 0xc4], 0
  007CFA6C  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA71  8b4010                mov eax, dword ptr [eax + 0x10]
  007CFA74  fe4843                dec byte ptr [eax + 0x43]
  007CFA77  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA7C  8b4810                mov ecx, dword ptr [eax + 0x10]
  007CFA7F  80794300              cmp byte ptr [ecx + 0x43], 0
  007CFA83  7509                  jne 0x7cfa8e
  007CFA85  836004fe              and dword ptr [eax + 4], 0xfffffffe
  007CFA89  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA8E  837808ff              cmp dword ptr [eax + 8], -1
  007CFA92  756c                  jne 0x7cfb00
  007CFA94  53                    push ebx
  007CFA95  6a00                  push 0
  007CFA97  ff700c                push dword ptr [eax + 0xc]
  007CFA9A  ffd7                  call edi
  007CFA9C  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFAA1  ff7010                push dword ptr [eax + 0x10]
  007CFAA4  6a00                  push 0
  007CFAA6  ff359c8bb700          push dword ptr [0xb78b9c]
  007CFAAC  ff157c127e00          call dword ptr [0x7e127c]
  007CFAB2  a1948bb700            mov eax, dword ptr [0xb78b94]
  007CFAB7  8b15988bb700          mov edx, dword ptr [0xb78b98]
  007CFABD  8d0480                lea eax, [eax + eax*4]
  007CFAC0  c1e002                shl eax, 2
  007CFAC3  8bc8                  mov ecx, eax
  007CFAC5  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFACA  2bc8                  sub ecx, eax
  007CFACC  8d4c11ec              lea ecx, [ecx + edx - 0x14]
  007CFAD0  51                    push ecx
  007CFAD1  8d4814                lea ecx, [eax + 0x14]
  007CFAD4  51                    push ecx
  007CFAD5  50                    push eax
  007CFAD6  e8b5a5ffff            call 0x7ca090
  007CFADB  8b4508                mov eax, dword ptr [ebp + 8]
  007CFADE  83c40c                add esp, 0xc
  007CFAE1  ff0d948bb700          dec dword ptr [0xb78b94]
  007CFAE7  3b05908bb700          cmp eax, dword ptr [0xb78b90]
  007CFAED  7603                  jbe 0x7cfaf2
  007CFAEF  83e814                sub eax, 0x14
  007CFAF2  8b0d988bb700          mov ecx, dword ptr [0xb78b98]
  007CFAF8  890d8c8bb700          mov dword ptr [0xb78b8c], ecx
  007CFAFE  eb03                  jmp 0x7cfb03
  007CFB00  8b4508                mov eax, dword ptr [ebp + 8]
  007CFB03  a3908bb700            mov dword ptr [0xb78b90], eax
  007CFB08  8935888bb700          mov dword ptr [0xb78b88], esi
  007CFB0E  5f                    pop edi
  007CFB0F  5e                    pop esi
  007CFB10  5b                    pop ebx
  007CFB11  c9                    leave 

## 3. 目的含 ESI 的写指令全量枚举（函数入口 0x7CF7E8 到写点 0x7CFB08）
  007CF7F9  8bf2                  mov esi, edx
  007CF7FB  2b710c                sub esi, dword ptr [ecx + 0xc]
  007CF805  c1ee0f                shr esi, 0xf   <== 到达写点的支配写
  007CFB0F  5e                    pop esi
  0x7CF7F5  56                    push esi      （栈保存；op.access 标记为读 esi，不改 ESI 寄存器值）
  0x7CFB0F  5e                    pop esi       （位于写点 0x7CFB08 之后，不能反向到达）
数据流推导：0x7CF7EE edx=[ebp+0xc]；0x7CF7F1 ecx=[ebp+8]；0x7CF7F6 eax=[ecx+0x10]；0x7CF7F9 esi=edx；0x7CF7FB esi=esi-[ecx+0xc]；0x7CF805 esi=esi>>0xf。
故 0x7CFB08 写入 0xB78B88 的 ESI = (([ebp+0xc] - [[ebp+8]+0xc]) >> 15)，为局部派生值，不是入参 [ebp+0xc] 原值。
首个分支在 0x7CF82D，上述两次改写均在分支之前的公共直线上，支配其后的全部路径。

## 4. 控制流路径与支配写判定
函数边界实测：0x7CFB11 c9 leave 之后 0x7CFB12 字节=0xC3；0x7CFB12 起解码：007CFB12 c3 ret  | 007CFB13 55 push ebp | 007CFB14 8bec mov ebp, esp
0x7CFB13 为 55 push ebp / 8bec mov ebp,esp 的新函数入口。因此卡面所述 jge 0x7CFB53 实际位于 0x7CFB43，属于 0x7CFB13 开始的相邻函数；0x7CFB45 or esi,0xffffffff、0x7CFB48 shr esi,cl、0x7CFB59 xor esi,esi 同属该相邻函数，均在 0x7CFB12 ret 之后，不能反向到达 0x7CFB08。R451 的“同一函数体内”前提不成立。
本函数 0x7CF7E8..0x7CFB11 内跳转共 30 条，其中向后跳转 0 条（无），控制流为前向 DAG。
前向 reaching-definitions 迭代收敛后，0x7CFB08 处 ESI 的到达定义集合 = {0x007CF805}。
支配集判定：0x7CF805 in dom[0x7CFB08] = YES；0x7CF7F9 in dom = YES；0x7CF7FB in dom = YES。
结论：所有到达 0x7CFB08 的路径（含 0x7CFAFE jmp 0x7CFB03 路径与 0x7CFB00 顺序路径）在 ESI 上最后一次写一致为 0x7CF805 shr esi,0xf；“jge 0x7CFB53 分支”不属于本函数，不构成到达 0x7CFB08 的分支。

## 5. EAX 在 0x7CFB03 前的写与到达定义
  007CF7F6  8b4110                mov eax, dword ptr [ecx + 0x10]
  007CF9CF  8d44b044              lea eax, [eax + esi*4 + 0x44]
  007CF9F7  8d84b0c4000000        lea eax, [eax + esi*4 + 0xc4]
  007CFA03  8b45f0                mov eax, dword ptr [ebp - 0x10]
  007CFA14  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA47  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA56  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA61  8b4010                mov eax, dword ptr [eax + 0x10]
  007CFA6C  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA71  8b4010                mov eax, dword ptr [eax + 0x10]
  007CFA77  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA89  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFA9C  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFAB2  a1948bb700            mov eax, dword ptr [0xb78b94]
  007CFABD  8d0480                lea eax, [eax + eax*4]
  007CFAC0  c1e002                shl eax, 2
  007CFAC5  a1908bb700            mov eax, dword ptr [0xb78b90]
  007CFADB  8b4508                mov eax, dword ptr [ebp + 8]
  007CFAEF  83e814                sub eax, 0x14
  007CFB00  8b4508                mov eax, dword ptr [ebp + 8]
线性紧邻前驱：0x7CFB00 8b4508 mov eax,[ebp+8]（R451 预期值，实测一致）。
但 0x7CFAFE eb03 jmp 0x7CFB03 绕过 0x7CFB00：该路径上 0x7CFADB mov eax,[ebp+8]，且 0x7CFAED jbe 不跳时经 0x7CFAEF sub eax,0x14。
到达 0x7CFB03 的 EAX 定义集合实测 = {0x007CFADB,0x007CFAEF,0x007CFB00}。
关键字节：
  007CFADB  007CFADB  8b4508                mov eax, dword ptr [ebp + 8]
  007CFAEF  007CFAEF  83e814                sub eax, 0x14
  007CFAFE  007CFAFE  eb03                  jmp 0x7cfb03
  007CFB00  007CFB00  8b4508                mov eax, dword ptr [ebp + 8]
  007CFB03  007CFB03  a3908bb700            mov dword ptr [0xb78b90], eax
即 R451“EAX 源自 0x7CFB00”只对经 0x7CFA1B/0x7CFA92 的路径成立；所有定义仍都是 [ebp+8] 或其减 0x14，EAX 侧未出现与入参无关的派生。

## 6. 正反控制
  关键 007CF7F9 007CF7F9  8bf2                  mov esi, edx
  关键 007CF7FB 007CF7FB  2b710c                sub esi, dword ptr [ecx + 0xc]
  关键 007CF805 007CF805  c1ee0f                shr esi, 0xf
  关键 007CFB08 007CFB08  8935888bb700          mov dword ptr [0xb78b88], esi
  正控 0x7CFB03 字节 a3908bb700 期望 a3908bb700 OK
  正控 0x7CFB08 字节 8935888bb700 期望 8935888bb700 OK
  反控 0x7CFB13..0x7CFB3D 解码 34 条，写 0xB78B88/0xB78B90 命中 0 条；扩展到 0x7CFB70 命中 0 条。反控成立

## 7. 裁定与残余不确定性
H1（ESI 保持 [ebp+0xc] 入参原值）排除：0x7CF7FB sub esi,[ecx+0xc] 与 0x7CF805 shr esi,0xf 在到达写点前无条件改写 ESI，写点值为 (arg2-[arg1+0xc])>>15，不是 arg2 原值。
H2（写点值为局部派生）核心成立，但需修正派生位置：派生发生在 0x7CF7FB/0x7CF805 的公共路径，不在 0x7CFB45..0x7CFB60 分支；后者属于相邻函数，与 0x7CFB08 无控制流关系。
H3（静态不可判定）排除：前向 reaching-definitions 给出唯一到达定义 0x7CF805，且 0x7CF805 支配 0x7CFB08，两条实际路径的 ESI 末次写一致。
仍缺证据：本轮为纯静态取证，未取得 arg2 与 [arg1+0xc] 的运行期数值；0xB78B88 的具体写入数值需动态采样，按卡面禁令未执行。未给出任何函数符号名。

