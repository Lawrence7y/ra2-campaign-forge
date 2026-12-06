# R290 卡 A 执行报告 · 0x50c170 返回语义与 0x68ace9 索引链

角色: exec / hy4flash-free。本报告只依据本机静态取证，不引用主会话结论。所有地址与字节来自 TSV 全语料检索 + lib.dis 交叉核验。产物目录 _r290a/。

---

## 断言总表

| 编号 | 断言 | 判定 |
|---|---|---|
| P1 | 0x68acd0 的完整指令序列，lea ecx,[esp+0x24] 的栈槽与 call 实参构造 | CONFIRMED |
| P2 | 0x50c170 返回值语义是表索引（非对象指针、非布尔） | CONFIRMED |
| P3 | ecx 参数是被查找名字符串指针，非 this 对象；栈槽 [esp+0x24] 由 0x528a10 写入 | 修正主会话断言（PARTIAL） |
| P4 | 8 处调用站点中 7 处判 -1 直接索引，1 处用返回值作移位位数 | CONFIRMED |
| P5 | 0xa8022c/0xa80238 在 .data 虚拟段内但超出 raw 末端，rd 返回空；写站点 2 处 | CONFIRMED |
| P6 | 元素步长确为 4，两处以上站点验证；未发现反例 | CONFIRMED |

主会话断言「0x68ace9 处 mov dword ptr [0xa83d4c], eax 的 eax 来自 [0xa8022c]+idx*4，idx 由 0x50c170 返回，且返回 -1 时代码把它当 0」——整体 CONFIRMED。唯一需修正的是「idx = -1 时索引 -1 读到 [a8022c]-4」的担忧：该站点确实把 -1 改成 0 再索引，但这是 8 站点中唯一的一处特判；其余 3 个直接索引站点在 -1 分支上均已跳转退出，不存在实际越界索引。

---

## P1：0x68acd0 到 0x68acf1 完整指令序列

TSV 与 capstone 双源一致。逐条（地址 / 原始字节 hex / 助记符操作数）：

    68acd0  8d4c2424        lea    ecx, [esp + 0x24]
    68acd4  e89714e8ff      call   0x50c170
    68acd9  83f8ff          cmp    eax, -1
    68acdc  7502            jne    0x68ace0
    68acde  33c0            xor    eax, eax
    68ace0  8b152c02a800    mov    edx, dword ptr [0xa8022c]
    68ace6  8b0482          mov    eax, dword ptr [edx + eax*4]
    68ace9  a34c3da800      mov    dword ptr [0xa83d4c], eax
    68acee  8b4034          mov    eax, dword ptr [eax + 0x34]
    68acf1  8b88b8000000    mov    ecx, dword ptr [eax + 0xb8]

判据与结论：

- 传参方式：唯一实参通过 ecx（thiscall 的首参数寄存器）传入，ecx = [esp+0x24] 的**地址**（lea，不是 mov），即指向栈上一个字符串的指针。call 前无 push 实参。
- 栈槽来源：0x68acb3 也是 lea ecx,[esp+0x24]，随后 0x68acb7-0x68accb 连续 push 五个参数调用 0x528a10。在 0x68a000-0x68acd4 范围内对 [esp+0x24] 的唯一写入是 0x68acb3 的 lea（以及两个早期无关函数的 mov 0x68a404、0x68a556）。0x528a10 内部 0x528a8b mov dword ptr [esp + 0x24], eax（eax 来自 0x4a1de0 的返回值）正是把结果写回该栈槽。所以 0x68acd0 传给 0x50c170 的字符串由 0x528a10 填充。
- -1 处理：0x68acd9 cmp / 0x68acdc jne / 0x68acde xor eax,eax。若返回 -1，则在 0x68ace0 之前 eax 被清零，0x68ace6 实际索引的是 0 而非 -1。因此 0x68ace9 写入的永远是 [0xa8022c+0]（当 -1 时），不会读 [0xa8022c]-4。
- P1 = CONFIRMED。

---

## P2：0x50c170 完整函数体与返回值来源

入口 0x50c170，共 2 条 ret：

| ret 地址 | 字节 | 前序 eax 赋值 | 字节 | 来源 |
|---|---|---|---|---|
| 0x50c202 | c3 | 0x50c1fb or eax, 0xffffffff | 83c8ff | 常量 -1 |
| 0x50c20c | c3 | 0x50c206 mov eax, edx | 8bc2 | 循环计数器 edx = 匹配元素下标 |

函数逻辑（入口到 ret）：

    50c170  83ec18        sub    esp, 0x18
    50c173  a13802a800    mov    eax, dword ptr [0xa80238]     ; 元素个数 count
    50c178  53            push   ebx
    50c179  55            push   ebp
    50c17a  33d2          xor    edx, edx                      ; edx = 0 (index)
    50c17c  56            push   esi
    50c17d  57            push   edi
    50c17e  85c0          test   eax, eax
    50c180  894c2410      mov    dword ptr [esp + 0x10], ecx    ; 保存入参 ecx
    50c184  7e72          jle    0x50c1f8                      ; count<=0 -> ret -1
    50c186  8b2d2c02a800  mov    ebp, dword ptr [0xa8022c]     ; 表基址
    50c18c  8b7d00        mov    edi, dword ptr [ebp]          ; table[idx] 首字段
    ... (字符串拷贝 + 逐字节 strcmp 循环，0x50c18c-0x50c1e7) ...
    50c1de  33c0          xor    eax, eax                      ; 字符串相等
    50c1e0  eb05          jmp    0x50c1e7
    50c1e2  1bc0          sbb    eax, eax                      ; 不等 -> eax = -1
    50c1e4  83d8ff        sbb    eax, -1
    50c1e7  85c0          test   eax, eax
    50c1e9  7418          je     0x50c203                      ; 相等 -> 返回 edx
    50c1eb  a13802a800    mov    eax, dword ptr [0xa80238]
    50c1f0  42            inc    edx                           ; index++
    50c1f1  83c504        add    ebp, 4                        ; 步长 4
    50c1f4  3bd0          cmp    edx, eax
    50c1f6  7c94          jl     0x50c18c                      ; 继续遍历
    50c1f8  5f            pop    edi
    50c1f9  5e            pop    esi
    50c1fa  5d            pop    ebp
    50c1fb  83c8ff        or     eax, 0xffffffff                ; 未找到 -> -1
    50c1fe  5b            pop    ebx
    50c1ff  83c418        add    esp, 0x18
    50c202  c3            ret
    50c203  5f            pop    edi
    50c204  5e            pop    esi
    50c205  5d            pop    ebp
    50c206  8bc2          mov    eax, edx                       ; 返回 index
    50c208  5b            pop    ebx
    50c209  83c418        add    esp, 0x18
    50c20c  c3            ret

判据（返回值语义 = 表索引）：

1. 返回值 edx 在 0x50c17a 初始化为 0，在 0x50c1f0 对每条表项 inc，在 0x50c206 直接作为 eax 返回——这是典型下标计数器。
2. 0x50c1f1 add ebp, 4 表明表元素步长 4；ebp 初值 [0xa8022c] 为表基址。
3. 未找到时 0x50c1fb 返回 -1，这是索引查找失败哨兵值，而非对象指针（对象指针查找失败通常返回 0 或 NULL）。
4. 布尔值只能是 0/1；此处返回值可为任意 0..count-1 以及 -1，排除布尔。
5. 所有直接索引调用站点都用 [base + eax*4] 形态，进一步坐实返回值是 4 字节元素数组的索引。

P2 = CONFIRMED。

---

## P3：ecx 参数类型与栈槽写入者

**修正主会话断言。** ecx 不是 this 对象指针，而是**待查找的 C 字符串指针**。

依据 0x50c170 内部对 ecx 的使用：

- 0x50c180 mov dword ptr [esp + 0x10], ecx：保存入参。
- 0x50c1ba mov esi, dword ptr [esp + 0x10]：把入参载入 esi。
- 0x50c1c2 cmp bl, byte ptr [esi] / 0x50c1cf cmp bl, byte ptr [esi + 1]：把 esi 当**字节串**逐字符比较，而非读 [ecx+off] 对象字段。
- 函数体内**没有任何** [ecx + offset] 形式的对象字段读取。所有偏移读取都是 [ebp]（表元素）和 [esp+0x10]（保存的入参）。

栈槽 [esp+0x24] 的写入链：

- 0x68acb3 lea ecx, [esp+0x24] → 作为 0x528a10 的第 3 个 push 实参（0x68acb9 push ecx）。
- 0x528a10 内部 0x528a8b mov dword ptr [esp + 0x24], eax：eax 来自 0x528a7e call 0x4a1de0 的返回值（字符串构造/查找结果）。
- 0x68acd0 再次 lea ecx,[esp+0x24] 把同一栈槽地址传给 0x50c170。

P3 = PARTIAL（返回值索引断言成立；「ecx 是 this」不成立，实为字符串指针）。

---

## P4：-1 判空统计

全语料对 0x50c170 的调用站点共 **8 处**：

| 站点 | -1 判定 | 判定指令 | 后续行为 |
|---|---|---|---|
| 0x41b17d | 是 | 41b184 cmp esi,-1 / 41b187 je 41b409 | 跳转退出；否则 41b1b9 [edx+esi*4] |
| 0x44f8a8 | 是 | 44f8ad cmp eax,-1 / 44f8b0 je 44fe32 | 跳转退出；否则 44f8bc [ecx+eax*4] |
| 0x4752ad | **否** | 无 | 返回值直接作移位位数：4752b7 mov ecx,eax / 4752b9 shl edx,cl |
| 0x51fb6d | 是 | 51fb72 cmp eax,-1 / 51fb75 je 51fec1 | 跳转退出；否则 51fb88 [edx+eax*4] |
| 0x6877e9 | 是 | 6877ee cmp eax,-1 / 6877f1 je 68780f | 另加 6877f3 cmp eax,[a80238] 上界检查；687801 [edx+eax*4] |
| 0x68789b | 是 | 6878a0 cmp eax,-1 / 6878a3 je 6878c1 | 另加上界检查；6878b3 [ecx+eax*4] |
| 0x68acd4 | 是 | 68acd9 cmp eax,-1 / 68acdc jne / 68acde xor eax,eax | -1 时清零再索引 68ace6 [edx+eax*4] |
| 0x74330f | 是 | 743314 mov esi,eax / 743316 cmp esi,-1 / 743319 je 74364c | 跳转退出；否则 74333f [edx+esi*4] |

统计：

- 做 -1 判空的站点：**7 处**（0x41b17d, 0x44f8a8, 0x51fb6d, 0x6877e9, 0x68789b, 0x68acd4, 0x74330f）。
- 不判空直接索引的站点：**0 处**。
- 不判空但也不索引的站点：**1 处**（0x4752ad，用返回值作移位位数 shl edx,cl；-1 在 x86 下移位数被屏蔽为 31，属于有意或无害行为，不构成越界索引）。

判据：主会话担心「大量站点不判空导致 -1 索引到 [a8022c]-4」——**此担忧不成立**。7 个判空站点中 6 个直接跳转退出，1 个（0x68acd4）把 -1 清零后再索引；没有任何站点以 -1 作索引访问 [a8022c]-4。

P4 = CONFIRMED（判空事实）；主会话担忧（越界索引）= REFUTED。

---

## P5：0xa8022c / 0xa80238 原始数据与写站点

PE 段表：

    ImageBase = 0x400000, FileSize = 0x49A5D0 (4825360)
    .text    VA=0x001000 VSz=0x3df38d RawPtr=0x001000 RawSz=0x003e0000
    .rdata   VA=0x3e1000 VSz=0x00030074 RawPtr=0x3e1000 RawSz=0x00031000
    .data    VA=0x412000 VSz=0x00367be4 RawPtr=0x412000 RawSz=0x0006c000
    .rsrc    VA=0x77a000 VSz=0x00018128 RawPtr=0x47e000 RawSz=0x00019000
    .detour  VA=0x793000 VSz=0x00002718 RawPtr=0x497000 RawSz=0x00003000

地址换算：

- 0xa8022c：RVA=0x68022c，落在 .data 虚拟范围 [0x412000, 0x788be4) 内，sec_of 返回 .data。
- 文件偏移 = 0x412000 + (0x68022c-0x412000) = **0x68022c**。
- .data 原始区末端 = RawPtr + RawSz = 0x412000 + 0x6c000 = **0x47e000**。
- 0x68022c > 0x47e000 → **超出 raw 末端**，rd() 返回空字节。
- 同理 0xa80238：文件偏移 0x680238，同样超出 raw 末端，rd() 返回空字节。

实测输出：

    VA=00a8022c sec=.data off=6816300 in_raw=False bytes=
    VA=00a80238 sec=.data off=6816312 in_raw=False bytes=

（off 为十进制：6816300 = 0x68022c，6816312 = 0x680238。）

这是 .data 的未初始化/零填充区（BSS 语义），运行时由初始化代码填充，静态文件中无固定字节。

对 0xa8022c 的直接写站点（形态 mov dword ptr [0xa8022c], reg）共 **2 处**：

| 地址 | 字节 | 指令 | 上下文 |
|---|---|---|---|
| 0x4e6ce7 | a32c02a800 | mov dword ptr [0xa8022c], eax | 初始化例程入口，eax 由 4e6ce0 xor eax,eax 清零；同时 4e6cec 写 [a80230]=0，4e6cf1 写 [a80234]=1，4e6d11 写 [a80238]=0 |
| 0x4e6d47 | 891d2c02a800 | mov dword ptr [0xa8022c], ebx | 清理例程，ebx 由 4e6d26 xor ebx,ebx 清零；同时写 [a80230]=0、[a80235]=0 |

两处都把表基址设为 0（空表），符合 BSS 区特性。表在运行时由其他代码路径分配填充。

P5 = CONFIRMED。

---

## P6：步长 4 反控验证

0x50c170 内部 0x50c1f1 add ebp, 4 已直接证明步长 4。另在调用站点验证（至少两处）：

| 站点 | 索引指令 | 字节 | 步长证据 |
|---|---|---|---|
| 0x44f8bc | mov eax, dword ptr [ecx + eax*4] | 8b0481 | eax=0x50c170 返回值，乘 4 |
| 0x51fb88 | mov edi, dword ptr [edx + eax*4] | 8b3c82 | eax=返回值，乘 4 |
| 0x687801 | mov eax, dword ptr [edx + eax*4] | 8b0482 | eax=返回值，乘 4 |
| 0x6878b3 | mov edx, dword ptr [ecx + eax*4] | 8b1481 | eax=返回值，乘 4 |
| 0x68ace6 | mov eax, dword ptr [edx + eax*4] | 8b0482 | eax=返回值，乘 4 |
| 0x41b1b9 | mov esi, dword ptr [edx + esi*4] | 8b34b2 | esi=返回值，乘 4 |
| 0x74333f | mov esi, dword ptr [edx + esi*4] | 8b34b2 | esi=返回值，乘 4 |

共 **7 处**调用站点用 *4 索引，步长全部为 4。未发现任何非 4 步长站点。0x4752ad 不使用索引（用返回值作移位位数），不构成反例。

P6 = CONFIRMED。主会话断言未被推翻。

---

## 复算方法

    cd /home/t628/projects/ra2-campaign-forge
    python3 _r290a/a_probe.py > _r290a/a_probe.txt

脚本一次运行打印全部证据（TSV 全语料检索 + capstone 交叉核验 + PE 段表 + 统计）。输出已保存为 _r290a/a_probe.txt（568 行）。
