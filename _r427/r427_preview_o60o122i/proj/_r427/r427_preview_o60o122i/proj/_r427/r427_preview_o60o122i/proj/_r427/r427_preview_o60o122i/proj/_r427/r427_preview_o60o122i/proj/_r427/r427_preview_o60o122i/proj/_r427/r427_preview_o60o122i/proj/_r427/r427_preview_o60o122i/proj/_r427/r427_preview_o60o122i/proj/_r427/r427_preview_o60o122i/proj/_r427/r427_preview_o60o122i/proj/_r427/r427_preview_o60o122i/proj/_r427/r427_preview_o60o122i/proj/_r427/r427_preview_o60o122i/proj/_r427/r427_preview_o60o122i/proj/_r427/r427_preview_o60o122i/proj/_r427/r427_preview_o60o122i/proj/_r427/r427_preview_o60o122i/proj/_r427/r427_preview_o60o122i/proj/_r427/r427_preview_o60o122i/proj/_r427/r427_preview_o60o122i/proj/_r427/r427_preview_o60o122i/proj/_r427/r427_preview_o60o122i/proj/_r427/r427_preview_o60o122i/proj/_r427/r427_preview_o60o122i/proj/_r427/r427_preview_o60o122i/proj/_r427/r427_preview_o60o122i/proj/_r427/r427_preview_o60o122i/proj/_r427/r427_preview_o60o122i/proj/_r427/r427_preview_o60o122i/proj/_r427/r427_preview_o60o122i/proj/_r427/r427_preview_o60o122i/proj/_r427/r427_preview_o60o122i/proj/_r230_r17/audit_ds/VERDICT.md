# R230R17 A1 跨家族只读审计 VERDICT (deepseek, audit-only)

- 目标二进制: ra2bench/gamemd.exe  sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- .text VA 0x401000 .. 0x7e038d (VA size 4060045); .rdata 0x7e1000..; .data 0x812000.. (raw 窗口末 0x87e000); .rsrc 0xb7a000; .detour 0xb93000
- 全段扫描口径: 先按线性 disasm_lite 铺满 [0x401000,0x7e038d)，65 处非法字节处 +1 重同步，合计 1392527 条指令；无 detail=True，无整段对象常驻
- 复算最小命令(单条即可复现 A1/A3/A9/A2): python3 -c "import sys;sys.path.insert(0,'_r230_r17');import lib_r230 as L;e=L.extent(0x7d10c2);print(e[2],hex(e[0]),hex(e[1]),L.fmt(e[3][-1]));print([(hex(i[0]),L.bytes_at(i[0],i[1]).hex()) for i in e[3] if i[2].startswith('ret')]);print([(hex(s),hex(t)) for s,t in L.e8_sites(L.TEXT_VA0,L.TEXT_VSZ_END) if t==0x7d10c2])"

---

## A1 VERDICT TRUE
CFG 恰 177 条，唯一 ret 在 0x7d1263 且恰为 c3，末条 0x7d12e1 为 jmp 0x7d1252（体非以 ret 收尾），extent 0x7d10c2..0x7d12e6。

```
extent -> (7d10c2, 7d12e6, 177)
ret 起点全集 -> [('0x7d1263','c3')]
7d12e1  e96cffffff  jmp 0x7d1252
```
补充: 对 [0x7d10c2,0x7d12e6) 做纯线性扫描得 193 条，多出的 16 条全为 SEH filter/handler 字节区
(0x7d11d2/0x7d11d4/0x7d11d5/0x7d11d6/0x7d11d9/0x7d11db/0x7d11de/0x7d11e2 与 0x7d1286..0x7d1295)，不可达故不入 CFG——两口径差异已解释，177 站得住。

## A2 VERDICT PARTIAL
4 个站点的指令与语义对，全 .text imm32 命中数也恰为 4；但「4 处全部落在指令边界」不成立，4 处均起于指令起点 +2 的 imm32 操作数字段。

```
7d10ea  393dcc82b700  cmp dword ptr [0xb782cc], edi      imm32@0x7d10ec
7d110e  891dcc82b700  mov dword ptr [0xb782cc], ebx      imm32@0x7d1110
7d112e  c705cc82b70002000000  mov dword ptr [0xb782cc], 2  imm32@0x7d1130
7d114d  a1cc82b700    mov eax, dword ptr [0xb782cc]      imm32@0x7d114e
```
- 全 .text 小端 cc 82 b7 00 命中 4 次: 0x7d10ec / 0x7d1110 / 0x7d1130 / 0x7d114e（数量对）。
- 边界核验: 四点分别被 0x7d10ea-0x7d10f0 / 0x7d110e-0x7d1114 / 0x7d112e-0x7d1138 / 0x7d114d-0x7d1152 完整包含，属 in-instruction 操作数，起点本身不是指令边界。
- BSS 陷阱: 0xb782cc off_of=None，.data 未映射区（raw 窗口止于 0x87e000，0xb782cc 远超），静态读到空。故「读判 0」「写 1/写 2」的运行时取值不能在静态阶段坐实，只能确认编码。

## A3 VERDICT TRUE
两口径各 6 处、完全一致，且 6 处全在指令边界。

```
(a) 字节 find 0xe8+rel32  -> 7c98e7 / 7cb106 / 7d3793 / 7d37bb / 7dd089 / 7dd0b7  (6)
(b) 全段 disasm_lite call 目标 -> 同上 6 处                                     (6)
7c98e7  e8d6770000  call 0x7d10c2
7cb106  e8b75f0000  call 0x7d10c2
7d3793  e82ad9ffff  call 0x7d10c2
7d37bb  e802d9ffff  call 0x7d10c2
7dd089  e83440ffff  call 0x7d10c2
7dd0b7  e80640ffff  call 0x7d10c2
```
(b) 口径下指令起点集合包含以上 6 址（aligned 全 True），无第 7 处。

## A4 VERDICT TRUE
6 站各 8 个 dword 实参成立；0x7dd089 站连同 0x7dd077 的 push ebx 共 9 push，而紧随 call 的 add esp 立即数为 0x20（32 字节 = 8 个 dword），故 push ebx 非实参。

```
7dd077  53          push ebx        <- 非实参(被调用者/本函数临时保存)
7dd078  6a01        push 1          \
7dd07a  56          push esi         |
7dd07b  56          push esi         |
7dd07c  56          push esi         | 8 个实参
7dd07d  6aff        push -1          |
7dd07f  ff7508      push [ebp+8]     |
7dd087  56          push esi         |
7dd088  50          push eax        /
7dd089  e83440ffff  call 0x7d10c2
7dd08e  8bd8        mov ebx, eax
7dd090  83c420      add esp, 0x20   <- 立即数 0x20 = 32 字节
```
- 0x7dd077 块入口由 0x7dd038 jne 0x7dd077 进入，是函数体内分支块，不是外挂参数；该 push ebx 由 0x7dd0d4 的 pop ebx 配平（add esp,0x20 只清 8 个实参，ebx 仍在栈顶）。
- 其余站实参清点（均为 8，允许 lea 穿插）: 0x7c98e7 站 7c98d0/7c98d2/7c98d4/7c98d6/7c98d7/7c98db/7c98dc/7c98e1，add esp,0x20；0x7cb106 站 7cb0f1/7cb0f2/7cb0f7/7cb0f9/7cb0fa/7cb0fe/7cb0ff/7cb100，add esp,0x20；0x7d3793 站 7d3774/7d377c/7d3782/7d3783/7d378a/7d378b/7d378c/7d378d，与 0x7d37bb 站共享末段 add esp,0x5c(92=28+32+32)；0x7d37bb 站 7d3798/7d37a0/7d37a6/7d37a7/7d37ae/7d37af/7d37b0/7d37b5；0x7dd0b7 站 7dd0a5/7dd0a7/7dd0a9/7dd0aa/7dd0ab/7dd0ad/7dd0b0/7dd0b1，add esp,0x20。
- 卡面措辞小瑕: 0x7dd077 是距 call 最「远」的一 push，不是「最靠近 call 之外」；地址与判定本身正确。

## A5 VERDICT TRUE
两 filter 均 6a 01 58 c3，两 handler 首条均 8b 65 e8。

```
7d11d2  6a0158c3  push 1 / pop eax / ret      (EAX=1 EXCEPTION_EXECUTE_HANDLER)
7d11d6  8b65e8    mov esp, dword ptr [ebp - 0x18]
7d1286  6a0158c3  push 1 / pop eax / ret
7d128a  8b65e8    mov esp, dword ptr [ebp - 0x18]
```
逐指令复核 0x7d11d2=push 1(6a01) / 0x7d11d4=pop eax(58) / 0x7d11d5=ret(c3)；0x7d1286 同构。

## A6 VERDICT PARTIAL
scope 表两条与 push -1 / push scopetable / push handler 三连的主体口径成立；但「再前一条是 push 0x7f9xxx 或 0x7faxxx」只对 13/14 站成立，0x6bb9aa 站为 push 0x7f3718。

```
7f98f0  ffffffff d2117d00 d6117d00  -> {-1, 0x7d11d2, 0x7d11d6}
7f98fc  ffffffff 86127d00 8a127d00  -> {-1, 0x7d1286, 0x7d128a}
push 0x7cc1d4 站点 14 个: 6bb9aa 7ca8f9 7caa0f 7caaee 7cd819 7d10cc 7d9733 7da0fb
                         7da2c0 7da72f 7dc1cc 7dc245 7dc4d3 7dc5e6
7d10c5 6aff / 7d10c7 68f0987f00(push 0x7f98f0) / 7d10cc 68d4c17c00(push 0x7cc1d4)
6bb9a3 6aff / 6bb9a5 6872377f00(push 0x7f3718) / 6bb9aa push 0x7cc1d4   <- 不在 7f9/7fa
```
- 0x7f3718 内容 {ffffff ff, 0x6be068, 0x6be075} 是合法 scope 表，只是落在 .rdata 低段；故「7f9/7fa 前缀」这条区间假设需放宽为「.rdata 内 scope 表」。

## A7 VERDICT TRUE
CFG 73 条、唯一 ret 0x7cc290(c3)、六条特征全在、E8 调用者 0 个。

```
extent (7cc1d4, 7cc291, 73);  ret 起点全集 [('0x7cc290','c3')]
7cc1e5  f7400406000000  test dword ptr [eax + 4], 6
7cc207  83feff          cmp esi, -1
7cc20c  8d0c76          lea ecx, [esi + esi*2]
7cc21b  ff548f04        call dword ptr [edi + ecx*4 + 4]
7cc254  89430c          mov dword ptr [ebx + 0xc], eax
7cc257  ff548f08        call dword ptr [edi + ecx*4 + 8]
```
- E8 口径: 全 .text 字节 find 0xe8 且 rel32 目标等于 0x7cc1d4 的站点数为 0；全段 disasm_lite 的 call 目标统计亦为 0。它只经 push 0x7cc1d4 三连注册（14 处），无直接调用者。

## A8 VERDICT TRUE
0x7ca650 与 0x7ca610 差异全部核实。

```
7ca650 51                  push ecx          (n=17, first)
7ca651 3d00100000          cmp eax, 0x1000
7ca669 3d00100000          cmp eax, 0x1000
7ca65c 81e900100000      sub ecx, 0x1000
7ca676 8be1              mov esp, ecx
7ca67e c3                ret               (唯一, last)
0x7ca650 CFG 17 / 无 call / 无 push ebp
7ca610 55 8bec 57 56 53 ...  c3 @0x7ca647  (n=31, push ebp, ret 0x7ca647)
0x7ca610 体内「0x1000」立即数 0 处
```

## A9 VERDICT TRUE
两参读取、两 ret、返回语义、唯一 E8 调用点(0x7d1143) 全部成立。

```
7d12e6  8b542408  mov edx, [esp+8]
7d12ea  8b442404  mov eax, [esp+4]
7d1309  2b442404  sub eax, [esp+4]     -> 0x7d130d c3   (返回实际长度)
7d130e  8bc2      mov eax, edx         -> 0x7d1310 c3   (返回上界)
E8 -> 0x7d12e6: [('0x7d1143', aligned True)]  共 1 处
```

## A10 VERDICT TRUE
pefile 独立解析导入表（372 项，地址 0x7e1000..0xb93758）结果与定名一致；0x87c2a0 不在导入表。

```
0x7e11c4  (KERNEL32.dll, MultiByteToWideChar)
0x7e124c  (KERNEL32.dll, WideCharToMultiByte)
0x7e12a8  (KERNEL32.dll, LCMapStringW)
0x7e12b0  (KERNEL32.dll, LCMapStringA)
0x7e127c  (KERNEL32.dll, HeapFree)
0x87c2a0  NOT_IN_IAT —— 属 .data(off_of=4702880)，内容 dword=0x7cbded
```

## A11 VERDICT TRUE
9 处 IAT 调用逐地址对上，分类计数无误。

```
LCMapStringW   [0x7e12a8] x4: 7d1104 ff15a8127e00 / 7d120f / 7d1242 / 7d12aa
LCMapStringA   [0x7e12b0] x2: 7d1120 ff15b0127e00 / 7d1169
MultiByteToW. [0x7e11c4] x2: 7d11a1 ff15c4117e00 / 7d11f9
WideCharToM.   [0x7e124c] x1: 7d12cf ff154c127e00
合计 9 处
```

## A12 VERDICT TRUE
12 字节可完整解为 6 条指令（卡面写「12 条指令」是字节数笔误），语义确是 arg8 非零 → 9、为零 → 1，且确被 0x7d11a1 的 MultiByteToWideChar 当 dwFlags 消费。

```
7d1192  8b4524    mov eax, dword ptr [ebp + 0x24]   arg8
7d1195  f7d8      neg eax
7d1197  1bc0      sbb eax, eax      -> -1 / 0
7d1199  83e008    and eax, 8        -> 8 / 0
7d119c  40        inc eax           -> 9 / 1
7d119d  50        push eax
7d119e  ff7520    push dword ptr [ebp + 0x20]
7d11a1  ff15c4117e00  call dword ptr [0x7e11c4]
```

## A13 VERDICT TRUE
5 字节 68 20 02 00 00 = push 0x220，位置 0x7d12c7 正确（WideCharToMultiByte 调用 0x7d12cf 倒数第二压）。

```
7d12c5 56           push esi
7d12c6 53           push ebx
7d12c7 6820020000   push 0x220
7d12cc ff7520       push dword ptr [ebp + 0x20]
7d12cf ff154c127e00 call dword ptr [0x7e124c]
```

## A14 VERDICT TRUE
两处各 8 字节确为全 0，不能当单字符常量解读。

```
7f98e4  0000000000000000
7f98e8  0000000000000000
7f98dc 区段 32 字节: 20 个 00 之后紧接 ffffffff(d2117d00)(d6117d00) —— 零区即 scope 表前哨
```
- 用法为成对推送空串: push 0x7f98e8 站点 7d10f8 / 7d9762 / 7da12a / 7da2ec；push 0x7f98e4 站点 7d1119 / 7d977b / 7da143 / 7da30d。是全零空串(宽/窄双视图)，非 L"..." 单字符。

## A15 VERDICT TRUE
五条指令序列与语义完全一致。

```
7d113d  ff7514    push dword ptr [ebp + 0x14]
7d1140  ff7510    push dword ptr [ebp + 0x10]
7d1143  e89e010000 call 0x7d12e6
7d1148  59        pop ecx
7d1149  59        pop ecx
7d114a  894514    mov dword ptr [ebp + 0x14], eax
```

## A16 VERDICT TRUE
六行类别表逐字段核对通过。

```
87c480 dc977f00 00000000 46e07c00  name=0x7f97dc LC_ALL       val=0        hook=0x7ce046
87c48c d0977f00 70c38700 e76c7d00  LC_COLLATE   val=0x87c370  hook=0x7d6ce7
87c498 c4977f00 70c38700 a26a7d00  LC_CTYPE     val=0x87c370  hook=0x7d6aa2
87c4a4 b8977f00 70c38700 30687d00  LC_MONETARY  val=0x87c370  hook=0x7d6830
87c4b0 ac977f00 70c38700 24667d00  LC_NUMERIC   val=0x87c370  hook=0x7d6624
87c4bc a4977f00 70c38700 b5607d00  LC_TIME      val=0x87c370  hook=0x7d60b5
87c4c8 58987f00 48987f00 d27e7d00  name=0x7f9858 "(null)"  val=0x7f9848  hook=0x7d7ed2
87c370 43000000 43000000 00000000  -> 0x43 / 0x43 / 0
```

---

TOTAL 16, TRUE 14 / PARTIAL 2 / FALSE 0

## 负控（断言「不存在」并给出确认方法）

1. **不存在第二个 E8 直达 0x7cc1d4 的调用者（含「任意处」）。** 方法: 对 [0x401000,0x7e038d) 做 e8_sites 全量字节扫描后过滤 target==0x7cc1d4，结果 0；再用重同步全段 disasm_lite 统计 call 目标，亦 0。故 __except_handler3 只能经 push 注册被引用。
2. **0x7ca610 体内不存在 0x1000 立即数**（其 CFG 31 条逐条查 op 串含 "1000" 为 0 处）。方法: L.extent(0x7ca610) 后对每条 op 做子串过滤。
3. **0x87c2a0 不是导入函数指针**（不进 IAT）。方法: pefile 解析 IMPORT 目录得 372 槽，key 集合不含 0x87c2a0；同时 L.sec_of(0x87c2a0)='.data' 且 dword 值 0x7cbded（.text 内代码地址），属自建函数指针全局。
4. **0xb782cc 处没有可读的静态 4 字节值**（OUT_OF_IMAGE）。方法: L.off_of(0xb782cc) 返回 None，L.bytes_at 返回 b''；.data 原始窗口上限 0x87e000 < 0xb782cc。所以卡面「读判 0」的任何运行时取值主张必须标为不可静态证。
5. **0x7d10c2 CFG 体内除 0x7d1263 外不存在其它 c3 指令起点**。方法: 取 extent 全 177 条，按起点取 1 字节与 c3 比较，仅命中 0x7d1263（0x7d11d2/0x7d1286 处 c3 属 SEH filter，不在 CFG 内）。

## 备注（不影响判定）
- 卡面 A2 与 A6 属「数量对、附带的边界/区间子句错」，故判 PARTIAL；两者主结论（4 站点 / 14 站点 三连结构）均可复现。
- 未执行任何写操作除本文件；未启动 gamemd.exe；未联网。
