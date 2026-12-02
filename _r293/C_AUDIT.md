# R293-C · 跨家族只读审计（13 条裁决）

角色=audit，家族=deepseek，model=work/cn:deepseek-v4.1-flash。
只读：未写入任何托管文件（R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE 均未触碰）。
未重扫 .text，未开 detail=True；反汇编仅用于 4 个 insn.tsv 失步点（0x680ff9 / 0x5ef6a8 / 0x5efed0 / 0x5f0140）的定点核验。

## 0 · 语料与凭证

| 项 | 值 |
|---|---|
| insn.tsv sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| insn.tsv 行数 | 1392706，末条 VA 0x7e038c |
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| A_REPORT.md sha256 | 8ed79fd2f48dca17fa23d84c18876ed7ccfe20c24f6d9e45e108abbb48885c73（514 行） |
| B_REPORT.md sha256 | 8d0ed942abd0c4b8d4f996292ef27c8e6ff89c55018dc8b29004c92fbcf7c8d3（219 行） |
| m10_recalc.py sha256 | cf269c5ba0ed62e82e9d2b498af58dd3fb3ced2c5f44e8abf51144e4780c41de |
| m11_adjudicate.py sha256 | 0221c5dfbe176502999582e38406e2bfafb0147682a86953a94518e916a28de7 |

两脚本本轮实际运行复现：m10 = 23 PASS / 0 FAIL，m11 = 15 PASS / 0 FAIL。复现无误，但 m11 的 15 条中有 2 条是空断言（见第 14 节）。

## 1 · 裁决总表

| 编号 | 事项 | 裁决 |
|---|---|---|
| A1 | 属性表 13 项、0x66 = GameType、非存档格式版本 | CONFIRMED |
| A2 | 0x6812d0/0x6812c0 是 +0x3f0 唯一 getter/setter | PARTIAL（方法对唯一成立；字段另有 2 处经 dest 指针的隐式写） |
| A3 | A 报告结论 L2（LOADING GAME 只清零不恢复） | REJECTED（L2 被推翻） |
| A4 | mode 值集 {0..5} 与 GameType 取值域自洽 | CONFIRMED（自洽但不充分） |
| A5 | 0x67e440 严格边界 0x67e440..0x67e72c，4 个 ret，0x67e4bd 为失败退出 | CONFIRMED |
| A6 | 0x67fd84 是第二条载入路径且不写 mode | CONFIRMED |
| B1 | 0x5ef4e0..0x5efed5 共 707 条，0x5ef6ac 只是汇合点 | PARTIAL（707 条与汇合点正确；0x5efed6 不是 ret，失败 stub 被漏出函数体） |
| B2 | 0xa8db30 只有 4 个写点，0x52e1c9/0x52e1e1 是 cmp 读 | CONFIRMED |
| B3 | 0x5f0690 只有 1 个 call 调用者，0x5f014f 不存在 | REJECTED（0x5f014f 存在且为 jmp 尾调用） |
| B4 | 三分支常量 A=1 / B=2 / C=1+0 | CONFIRMED（值全对；edi=0 的论证理由错误） |
| B5 | 0xa8db30 语义为「启动分支阶段」 | CONFIRMED（阶段标记成立；「2=单人战役」标签未证） |
| B6 | 0x43e174 以 0 作「无」判据，支持 GameType 假设 | PARTIAL（判据成立；但该点是另一套对象布局，非 0x680ff0 类） |
| 附加 | m10 / m11 复算 | 23/0 与 15/0 均复现；m11 有 2 条空断言需订正 |

## 2 · A1 属性表与 0x66 名字

独立复算（表基址 0x83d658，13 项，项长 8）：

    0083d658  id=0x2   ptr=0x0083d7f8  'Scenario Description'
    0083d660  id=0x3   ptr=0x0083d7dc  'Player House'
    0083d668  id=0x9   ptr=0x0083d7cc  'Version'
    0083d670  id=0x10  ptr=0x0083d7a8  'Internal Version'
    0083d678  id=0xc   ptr=0x0083d790  'Start Time'
    0083d680  id=0xd   ptr=0x0083d770  'Last Save Time'
    0083d688  id=0xa   ptr=0x0083d75c  'Play Time'
    0083d690  id=0x12  ptr=0x0083d73c  'Executable Name'
    0083d698  id=0x4   ptr=0x0083d724  'Player Name'
    0083d6a0  id=0x8   ptr=0x0083d708  'Player Name2'
    0083d6a8  id=0x64  ptr=0x0083d6e8  'Scenario Number'
    0083d6b0  id=0x65  ptr=0x0083d6d4  'Campaign'
    0083d6b8  id=0x66  ptr=0x0083d6c0  'GameType'

0x83d658 + 8*13 = 0x83d6c0，正是字符串区起点，且首字节为 47 00 61 00 6d 00 65 00（G a m e T y p e 的 UTF-16LE）。表尾判定成立。

查找器 0x683000（每项 +8，止于 0x83d6c0）：

    00683000  xor  edx, edx
    00683002  mov  eax, 0x83d658
    00683007  cmp  dword ptr [eax], ecx
    00683009  je   0x683019
    0068300b  add  eax, 8
    0068300e  inc  edx
    0068300f  cmp  eax, 0x83d6c0
    00683014  jl   0x683007
    00683016  xor  eax, eax
    00683018  ret
    00683019  mov  eax, dword ptr [edx*8 + 0x83d65c]
    00683020  ret

「非存档格式版本」有三重旁证：
1. 版本类语义已由 id 0x9 Version 与 id 0x10 Internal Version 占满，命名上 0x66 名 GameType 无版本含义。
2. 0x66 的落点是对象 +0x3f0，构造器 0x680ff0 把它作为结构体最高 dword 清零（0x3e8 / 0x3ec / 0x3f0 依次递增，0x3f0 最后），序列化器 0x6812e0 以 32 位整型往返（0x68158d / 0x6817fb 取值，0x681598 / 0x681804 以 id 0x66 写出）。
3. 该 32 位值最终落到全局 0xa8b238，其比较域闭合于 {1,2,3,4,5}，写域含立即数 {0,3,4,5}，是小枚举而非版本号。

裁决：CONFIRMED（名字与「非版本字段」两项成立）。枚举标签未被证明，属 A4 范畴。

最小复算：python3 -c 读 0x83d658 起 13 组 little-endian (I,I)，或 grep -c 0x83d6c0；表尾地址 = 0x83d658+0x68。

## 3 · A2 getter/setter 唯一性

+0x3f0 位移编码引用全语料 17 条（注意 insn.tsv 操作数格式带空格，正则须为 '+' 0x3f0]）：

    0043e174  mov  eax, dword ptr [ebp + 0x3f0]      读
    0051ecc4  call dword ptr [edx + 0x3f0]           虚调用
    0051ecd3  call dword ptr [eax + 0x3f0]           虚调用
    0051f74d  call dword ptr [eax + 0x3f0]           虚调用
    006812c4  mov  dword ptr [ecx + 0x3f0], eax      写（本类 setter）
    006812d0  mov  eax, dword ptr [ecx + 0x3f0]      读（本类 getter）
    0068158d  mov  edx, dword ptr [esi + 0x3f0]      读（序列化）
    006817fb  mov  edx, dword ptr [esi + 0x3f0]      读（序列化）
    00681b70  lea  edx, [ebx + 0x3f0]                取址（载入，id 0x66）
    00682103  lea  edx, [ebx + 0x3f0]                取址（载入，id 0x66）
    006f2f7f  mov  dword ptr [esi + 0x3f0], ebx      写（他类）
    006f4393  mov  dword ptr [esi + 0x3f0], ebx      写（他类）
    006f767a  call dword ptr [edx + 0x3f0]           虚调用
    006ff0f8  mov  dword ptr [esi + 0x3f0], ecx      写（他类）
    0070dd52  call dword ptr [eax + 0x3f0]           虚调用
    00711df8  mov  dword ptr [esi + 0x3f0], ebx      写（他类）
    0073c9bc  mov  eax, dword ptr [ebp + 0x3f0]      读（他类）

位移编码写点恰 5 个，与主会话一致。后 4 处是否属别的类——给三条独立判据：

(a) 配套字段集不同。序列化器 0x6812e0 全函数从不引用 +0x3f4 / +0x3f8 / +0x3fc / +0x400 / +0x404 / +0x40c / +0x410（本审计对 0x6812e0..0x681840 全窗口逐条过滤，命中 0）。构造器 0x680ff0 也不初始化这些偏移。而 0x6f2f7f 的宿主同时写 +0x3f8 / +0x3fc / +0x400 / +0x404 / +0x40c / +0x410，0x6f4393 的宿主写 +0x3f8 / +0x3fc / +0x400 / +0x404 / +0x40c。字段集不一致 = 不同对象布局。

(b) +0x3f4 在全语料的页面分布为 {0x4f:2, 0x66:2, 0x6f:9, 0x70:12, 0x71:1, 0x73:2}，0x68xxxx 页段命中 0。若 +0x3f0 与 +0x3f4 属同一对象，本类不可能只碰前一个。

(c) 无调用链连通。0x67e440 函数体内 call 目标集合为 {0x4068e0, 0x680ff0, [0x7e11c4], [0x7e15e4], 0x67fdd0, 0x681840, 0x6812d0, 0x6cf230, 0x7dc720, 0x67fde0, [0x7e15fc], [0x7e1600], 0x680f70, 0x642a60, 0x67e730, 0x685120, 0x6d03a0, 0x6d04f0, 0x6abd30, 0x722d00, 0x722240, 0x657ce0, 0x6842f0, 0x72def0}，不含 0x6f2b40 / 0x6f4300 / 0x6ff031 / 0x711ae0 任何一个；这 4 个宿主也都不调用 0x6812c0 或 0x6812d0。

但「唯一写点」这一表述作为可达性判断不完备：

    0068258a  mov  dword ptr [edi], 0        （0x682570 初始化 dest）
    00682621  mov  dword ptr [edi], edx      （0x682570 把 Read 值写进 dest）
    006824c4  mov  dword ptr [edi], 0        （0x6824b0 初始化 dest）
    00682530  push 4  /  00682533 push edi / 00682534 call [edx+0xc]   （0x6824b0 直接让 Read 落盘到 dest）

且 0x681b70 / 0x682103 的 lea edx,[ebx+0x3f0] 把 +0x3f0 作为 dest 传入。所以 +0x3f0 的真实写点 = 5 个位移编码写 + 2 条指针路径（各含一次清零与一次赋值）。

裁决：PARTIAL。0x6812c0 / 0x6812d0 作为该类唯一的具名 setter/getter 成立（0x6812c0 调用者集合 = {0x67d006}，共 1；0x6812d0 调用者集合 = {0x559f9f, 0x67e4e3}，共 2）；但字段并非只由这两者写。

最小复算：
    grep -E "	dword ptr \[[a-z]+ \+ 0x3f0\], " _r281_lead/insn.tsv | wc -l      -> 5
    grep -E "	call	0x6812c0$" _r281_lead/insn.tsv                       -> 仅 67d006

## 4 · A3 L2 是否成立 —— REJECTED

0x67e440 内的执行顺序（窗口 0x67e45a..0x67e4e8 的 call 表）：

    0067e461  call 0x680ff0     构造函数（清零）
    0067e4ca  call 0x681840     载入器（写回）
    0067e4e3  call 0x6812d0     getter
    0067e4e8  mov  dword ptr [0xa8b238], eax

载入器把 0x66 的目标定为 +0x3f0，两条路径都在 0x681840 函数体内：

    00681b70  lea  edx, [ebx + 0x3f0]
    00681b76  push edx
    00681b77  push 0x66
    00681b79  push eax
    00681b7a  mov  ecx, ebx
    00681b7c  call 0x682570            <- 路径 1
    00682103  lea  edx, [ebx + 0x3f0]
    0068210b  push edx
    0068210c  push 0x66
    0068210e  push ebp
    0068210f  call 0x6824b0            <- 路径 2（4 字节直读）
    00681b85  jge  0x682132            <- 路径 1 成功后跳进路径 2

0x682570 确实通过 edi 间接写目标（objdump 定点核验）：

    682579:  8b 7c 24 2c        mov  edi, DWORD PTR [esp+0x2c]   <- 第 3 参数 = dest
    68258a:  89 3f              mov  DWORD PTR [edi], 0          <- 先清零
    6825f4:  ff 51 0c           call DWORD PTR [ecx+0xc]         <- IPropertyStorage::Read
    682615:  66 83 7c 24 10 03  cmp  WORD PTR [esp+0x10], 0x3   <- 类型门
    68261b:  75 06              jne  682623
    682621:  89 17              mov  DWORD PTR [edi], edx        <- 把读到的值写回 dest

0x6824b0 更直接：0x6824c4 先把 [edi] 清 0，0x68252e/0x682530 push 0 与 4、0x682532 push edi，0x682534 call [edx+0xc]，让 Read 直接把 4 字节写进 dest，无类型门。

因此 0x67e4e8 写入 0xa8b238 的 eax，是 0x6812d0 读回的 +0x3f0，而 +0x3f0 在 0x67e461 清零之后已被 0x67e4ca 载入器用存档中的 id 0x66 值覆盖。L2 的「只清零不恢复」被推翻。

A 报告错在哪，可精确定位：A 第 3 节自己声明扫描窗口为 0x6823d0..0x6829a0，而 0x682570 与该 [edi] 两个写点（0x68258a、0x682621）都在此窗口内；A 只匹配了带位移的形式（+0x3f0]）与「mov [ecx+edx],eax / mov [reg+reg*4+disp],eax」形状，漏掉了 opcode 89 17 这种「mov [edi],edx」寄存器间址形式，得出「不存在写」的错误结论。A 报告第 22-24 行的「LOADING GAME 路径不调用 setter 0x6812c0」本身为真，但与结论无关——隐式写不需要经过 setter。

裁决：REJECTED（L2 不成立）。

最小复算：
    grep -nE "^(68258a|682621|6824c4|82530)	" _r281_lead/insn.tsv
    grep -nE "^(681b70|682103)	" _r281_lead/insn.tsv

## 5 · A4 mode 值集与 GameType 取值域

独立统计（全语料，mov dword ptr [0xa8b238], X）：

    写点 30 个；立即数集合 = {0, 3, 4, 5}；寄存器来源 = {eax, ebx, ebp, edi, esi}
    cmp dword ptr [0xa8b238], X 共 130 条；立即数集合 = {1, 2, 3, 4, 5}

合起来观测域恰为 {0,1,2,3,4,5}，无越界写、无越界比较。0x52e1bf..0x52e1e8 是一处显式的 1 / 2 二选一：

    0052e1bf  mov eax, dword ptr [0xa8b238]
    0052e1c4  cmp eax, 2
    0052e1c7  jne 0x52e1dc
    0052e1dc  cmp eax, 1
    0052e1df  jne 0x52e1d1

即 1 与 2 在初始化相位机里是可区分语义，与 0..5 的枚举域自洽。

两条保留意见（不影响「自洽」结论，但影响权重）：
1. 自洽是必要条件而非充分条件；本审计没有任何静态证据把具体数字映射到具体模式标签。
2. 分布极不对称：cmp 立即数中 4 出现 117/130，写点中值为 4 的占绝大多数（0x77xxxx / 0x64xxxx / 0x5exxxx 段密集出现）。若 GameType 是「战役选择器」，4 不可能是最常写值；因此更可能的读法是「当前所处游戏模式」而非「所选战役类型」。这与 A1 的字段名不冲突（名是 GameType，值是运行态模式），但会影响后续 R292 的语义标注。

裁决：CONFIRMED（自洽成立），附上述两点保留。

最小复算：
    grep -E "	mov	dword ptr \[0xa8b238\], [0-9]+$" _r281_lead/insn.tsv | sed 's/.*, //' | sort -un   -> 0 3 4 5
    grep -cE "	cmp	dword ptr \[0xa8b238\], [0-9]+$" _r281_lead/insn.tsv                              -> 130

## 6 · A5 0x67e440 严格边界

    0067e43a  ret         <- 前函数结束
    0067e43b..0067e43f  nop  (5 条)
    0067e440  sub esp, 0x508     <- 本函数入口
    ...
    0067e72c  c3  ret            <- 主返回
    0067e72d..0067e72f  nop  (3 条)
    0067e730  sub esp, 0x4c      <- 下一函数入口

区间 [0x67e440, 0x67e72c] 内指令数 = 255（独立计数）。4 个 ret：

    0067e4bd  c3  ret
    0067e546  c3  ret
    0067e5a1  c3  ret
    0067e72c  c3  ret

0x67e4bd 是失败退出而非函数尾，证据链完整：

    0067e4a4  test eax, eax
    0067e4a6  jge  0x67e4be        <- 成功才继续
    0067e4a8  lea  ecx, [esp + 0x10]
    0067e4ac  call 0x67fdd0
    0067e4b1  xor  al, al          <- 返回 0
    0067e4b3  pop edi / 0067e4b4 pop esi / 0067e4b5 pop ebp / 0067e4b6 pop ebx
    0067e4b7  add  esp, 0x508
    0067e4bd  ret
    0067e4be  mov  eax, dword ptr [esp + 0x10]   <- 落入本函数后续

0x67e4be 是 0x67e4a6 的 jge 目标，同属本函数，所以 0x67e4bd 只是 StgOpenStorage 失败分支的 ret。区间内 jcc 目标落在区间内的共 18 条（0x67e4a6 / 0x67e4d5 / 0x67e52f / 0x67e551 / 0x67e577 / 0x67e57f / 0x67e58d / 0x67e5c9 / 0x67e5d8 / 0x67e5fd / 0x67e620 / 0x67e632 / 0x67e639 / 0x67e664 / 0x67e6ee / 0x67e6fc / 0x67e70a / 0x67e718），与 A 报告一致。

裁决：CONFIRMED。

最小复算：
    awk -F'\t' '$1>="67e440" && $1<="67e72c"' _r281_lead/insn.tsv | wc -l      -> 255
    grep -nE "^(67e4bd|67e546|67e5a1|67e72c)	" _r281_lead/insn.tsv

## 7 · A6 0x67fd84 第二条载入路径

    0067fd20  sub  esp, 0x84                 <- 真入口（0x67fd60 只是体内一条 push 0x12）
    0067fd7d  mov  edx, dword ptr [esp + 4]
    0067fd81  mov  ecx, esi
    0067fd83  push edx
    0067fd84  call 0x681840                  <- 第二条载入
    0067fd89  test eax, eax
    0067fd8f  jge  0x67fda5
    0067fda4  ret
    0067fdb8  ret

该函数 [0x67fd20, 0x67fdc0] 内对 0xa8b238 与 +0x3f0 的引用数 = 0。唯一调用者是 0x559f22（call 0x67fd20，无其它）。调用者随后的用法：

    00559f13  lea  ecx, [esp + 0xc]
    00559f17  call 0x680ff0          <- 构造一个栈上临时对象
    00559f20  mov  ecx, edi
    00559f22  call 0x67fd20          <- 载入到该临时对象
    00559f9f  call 0x6812d0          <- 取 GameType
    00559fa4  mov  dword ptr [ebp + 0x1b8], eax   <- 存进场景描述结构，不写全局

裁决：CONFIRMED。0x67e4ca 与 0x67fd84 是 0x681840 的全部调用者（集合大小 2），前者写全局 mode，后者只填临时对象。

最小复算：
    grep -E "	call	0x681840$" _r281_lead/insn.tsv      -> 67e4ca, 67fd84

## 8 · B1 宿主边界 —— PARTIAL

    005ef4d9  ret                 <- 前一函数结束（B 的这句正确）
    005ef4da..005ef4df  nop
    005ef4e0  sub esp, 0x898      <- 真入口
    005ef6ac  mov ecx, dword ptr [0xa8db68]   <- 汇合点，非入口
    005efed5  c3 ret              <- 成功返回
    005efed6..005efee0  pop esi / xor eax,eax / pop ebx / add esp,0x898 / ret   <- 失败 stub
    005efee1  lea ecx,[ecx+0]
    005efee4  跳转表数据 4 项 = {0x5efe6e, 0x5ef5e4, 0x5ef7b0, 0x5ef8c5}

区间 [0x5ef4e0, 0x5efed5] 指令数独立计数 = 707，与 B 完全一致。
0x5ef6ac 不是函数起点，三条证据：
1. 全语料 call/jmp 目标为 0x5ef6ac 的集合 = {}（0 个）。
2. 唯一入边是 0x5ef685 jne 0x5ef6ac；且 0x5ef6ac 前一条是 0x5ef6aa 无条件 jmp 0x5ef6c1（objdump: 5ef6aa eb 15 jmp 0x5ef6c1），是典型的 jcc+jmp 汇合结构。
3. 函数内 10 处 push 0x831e84 全部解析为 D:\ra2mdpost\NullDlg.CPP，源码归属自洽。

B 的两处不准确：
1. B 写「含 2 个 ret（0x5efed5 成功路径、0x5efed6 失败 stub）」——0x5efed6 是 pop esi 不是 ret，stub 的 ret 在 0x5efee0。
2. B 把区间上界写成 0x5efed5，把失败 stub 0x5efed6..0x5efee0 漏在函数体外。而该 stub 有明确入边 0x5ef50c je 0x5efed6（在函数体内），因此严格函数体应为 [0x5ef4e0, 0x5efee0]，712 条，2 个 ret。

另需登记一条未决项（不改变 B1 结论，但影响「宿主完整」的措辞）：0x5ef4e0 在全语料既无直接 call/jmp 入边，也在整个 exe 里搜不到指向它的 4 字节小端地址常量（vtable / 表项），说明它只经运行期构造的间接调用到达。B 报告「真宿主」成立，但「谁调用这个宿主」这层仍空缺。

裁决：PARTIAL。

最小复算：
    awk -F'\t' '$1>="5ef4e0" && $1<="5efed5"' _r281_lead/insn.tsv | wc -l              -> 707
    awk -F'\t' '$1>="5ef4e0" && $1<="5efed5" && $3 ~ /^ret/' _r281_lead/insn.tsv      -> 仅 5efed5
    grep -E "0x5ef6ac" _r281_lead/insn.tsv                                            -> 1 条（5ef685 jne）

## 9 · B2 0xa8db30 写点 —— CONFIRMED

全语料 0xa8db30 引用 22 条，构成：

    写 4 条：
      5ef716  c70530dba80002000000  mov dword ptr [0xa8db30], 2
      5ef838  c70530dba80003000000  mov dword ptr [0xa8db30], 3
      5efda1  c70530dba80001000000  mov dword ptr [0xa8db30], 1
      5efddd  893530dba800          mov dword ptr [0xa8db30], esi     （esi 于 5efdcf xor esi,esi -> 0）
    cmp 2 条：
      52e1c9  391d30dba800          cmp dword ptr [0xa8db30], ebx
      52e1e1  833d30dba80002        cmp dword ptr [0xa8db30], 2
    dword 读 7 条：48d02e 48d11c 5b6097 5b7033 5ba0d9 5bac03 5f0120
    byte 读 9 条：5b5fc8 5b6d37 5b6f47 5ba008 5ba757 5bab17 5baf27 68ece5 69b0ba
    合计 4+2+7+9 = 22，闭合。

卡片第 19 行自称「写点 5 处」，随后又把 0x52e1c9 / 0x52e1e1 标注为 cmp 读，自相矛盾；B 的订正（4 写点、两处 cmp 为读）属实。

裁决：CONFIRMED。

最小复算：
    grep -cE "	mov	dword ptr \[0xa8db30\], " _r281_lead/insn.tsv      -> 4
    grep -cE "0xa8db30" _r281_lead/insn.tsv                            -> 22

## 10 · B3 0x5f0690 调用者 —— REJECTED

0x5f0690 的入边集合 = {0x5ef701 call, 0x5f014f jmp}，共 2 条。

objdump 定点核验 0x5f014f：

    5f0147:  8b 0d 34 12 ac 00  mov  ecx, DWORD PTR ds:0xac1234
    5f014d:  b2 01              mov  dl, 0x1
    5f014f:  e9 3c 05 00 00     jmp  0x5f0690
    5f0154:  b9 70 ...          mov  ecx, 0xa8ea70

0x5f014f 确实存在，且是尾跳转。它所在的分派器：

    005f0120  mov  ecx, dword ptr [0xa8db30]
    005f0126  xor  al, al
    005f0128  cmp  ecx, 3
    005f012b  ja   0x5f016f
    005f012d  jmp  dword ptr [ecx*4 + 0x5f0170]
    跳转表 0x5f0170 四项 = {0x5f0142, 0x5f0142, 0x5f0134, 0x5f0154}
    005f0134  mov ecx, 0xa8ea70 / call 0x5f3450 / test al,0x80 / je 0x5f0147 -> 0x5f014f jmp 0x5f0690
    005f0154  mov ecx, 0xa8ea70 / call 0x5f3450 / test al,0x80 / jne 0x5f0142 -> 0x5f016a call 0x5f0d60

所以 B 报告第 20 行与第 212 行「0x5f014f 不存在 / 实测 callers 只有 0x5ef701 / 已复算推翻」是事实错误，且推翻的方向反了：卡片「0x5ef701 与 0x5f014f」是对的。

正确表述应为：唯一 call 直调 = 0x5ef701；另有一处尾跳转 jmp 0x5f014f。这个区别有实质意义——它不是「同一函数被两处顺序调用」，而是「0xa8db30 分派器的 case 2 直接跳进 0x5f0690 并复用其栈帧返回」，属于同一启动分支的续跑，不是第二个调用者。

裁决：REJECTED（B 的表述需订正）。

最小复算：
    grep -nE "	(call|jmp)	0x5f0690$" _r281_lead/insn.tsv      -> 5ef701 call, 5f014f jmp
    i686-w64-mingw32-objdump -D --start-address=0x5f0140 --stop-address=0x5f0156 -M intel ra2bench/gamemd.exe

## 11 · B4 三分支常量归类 —— CONFIRMED（理由需修正）

写点值与最后一次寄存器定义：

    5ef720  mov [0xa8b238], esi   esi 最后定义 5ef70a be01000000 mov esi,1        -> 1
    5ef73a  mov [0xa8b238], eax   eax 于 5ef738 xor eax,eax                           -> 0
    5ef842  mov [0xa8b238], esi   esi 最后定义 5ef802 be01000000 mov esi,1（5ef802 之后到 5ef844 之间 esi 无其它定义）-> 1
    5ef85a  mov [0xa8b238], edi   edi 在 case 2 路径上恒为 0                             -> 0
    5efdab  mov [0xa8b238], esi   esi 于 5efd95 be02000000 mov esi,2                    -> 2
    5efdc3  mov [0xa8b238], 0                                                          -> 0
    5efde3  mov [0xa8b238], edi   edi 于 5efdd1 bf02000000 mov edi,2                    -> 2
    5efdf6  mov [0xa8b238], esi   esi 于 5efdcf 33f6 xor esi,esi                        -> 0

八个写点全部落在「成功写目标值 / 失败改写 0」的成对结构里，与 B 的 A=1 / B=2 / C=1+0 归类一致。5efddd 写 [0xa8db30],esi 时 esi=0 也成立。

但 B 对 0x5ef85a 的论证是错的：「edi 在 0x5ef597 被 xor edi,edi 清零后，直到 0x5ef85a 之间没有任何 mov/xor edi，已全窗口扫描确认」——该断言为假。0x5ef597 与 0x5ef6f0 之间实际存在 8 条 edi 写：

    005ef687  lea edi, [ebp + 0x20]
    005ef693  sub edi, ecx
    005ef699  mov edi, 0xac11e8
    005ef6cf  mov edi, dword ptr [edx + eax*4]
    005ef6d4  add edi, 0x9a
    005ef6de  sub edi, ecx
    005ef6e4  mov edi, 0xac11e8
    005ef6f0  dec edi

正确论证应当是路径敏感的：0x5ef7b0 是跳转表 0x5efee4 的 case 2 直接入口，从 0x5ef5dd jmp [eax*4+0x5efee4] 一跃进入，绕过上面那段 edi 修改块；在该路径上 edi 仍为 0x5ef597 / 0x5ef5ab 两条 xor edi,edi 的初值，且 0x5ef7b0..0x5ef860 内对 edi 只有 0x5ef7b0 push edi 与 0x5ef80a push edi（无写），故 0x5ef85a 写 0 成立。

裁决：CONFIRMED（值全对），但论证段落必须按上述改写，否则是一条站不住的断言。

最小复算：
    awk -F'\t' '$1>="5ef802" && $1<="5ef844"' _r281_lead/insn.tsv | grep -E "	esi,"     -> 仅 5ef802
    awk -F'\t' '$1>="5ef7b0" && $1<="5ef860"' _r281_lead/insn.tsv | grep -E "	edi,"     -> 仅两条 push

## 12 · B5 0xa8db30 语义 —— CONFIRMED（阶段标记），标签保留

读者集合独立复算与卡片、B 报告三方一致：

    byte 读（9）：5b5fc8 5b6d37 5b6f47 5ba008 5ba757 5bab17 5baf27 68ece5 69b0ba
    dword 读（7）：48d02e 48d11c 5b6097 5b7033 5ba0d9 5bac03 5f0120
    写（4）：5ef716=2 5ef838=3 5efda1=1 5efddd=0
    cmp（2）：52e1c9 52e1e1

「启动分支阶段」的最强正向证据是分派器 0x5f0120 的 4 项跳转表（见第 10 节）：取值 0..3 被 cmp ecx,3 / ja 上界保护后分派，0 与 1 同去 0x5f0142，2 去 0x5f0690，3 去 0x5f0d60。这与写点分布严格对应：

    写 2 的分支 A（5ef716）随后 5ef726 call 0x5b77e0，且前置 5ef701 call 0x5f0690
    写 3 的分支 C（5ef838）前置 5ef828 call 0x5f0d60
    写 1 的分支 B（5efda1）走 5b49b0 / 5b77e0 另一组

同时 .data 静态初值为 0（0xa8db30 处原始 4 字节 = 00 00 00 68，首字节 0），支持「0 = 未进入任何分支」。「不是启动子类型单一等价物、而是阶段标记」的定性成立：同一 mode 值可对应不同阶段值（A: mode=1/阶段=2；B: mode=2/阶段=1；C: mode=1/阶段=3）。

保留意见：B 报告第 13 行「真正的单人战役前置是 0xa8db30=2」属于标签重排，本审计只能确认「阶段 2 对应 0x5f0690 返回真那条分支」，无法确认该分支就是单人战役。0x5f0690 的判据是 0x5f3450 返回的配置位掩码 bits 0x10/0x20/0x40/0x80 与 0xa8dab8 bit0 置位，与「单人战役」无直接绑定。

裁决：CONFIRMED（阶段语义与 4 值域、0 初值、分派表对应关系全部成立）；「2=单人战役」应降级为待证假设，不建议据此重判 R292。

最小复算：
    grep -cE "byte ptr \[0xa8db30\]" _r281_lead/insn.tsv     -> 9
    grep -cE "	cmp	.*\[0xa8db30\]" _r281_lead/insn.tsv        -> 2

## 13 · B6 0x43e174 的 0 判据 —— PARTIAL

判据本身成立，objdump 级别清楚：

    0043e174  8b 85 f0 03 00 00   mov  eax, dword ptr [ebp + 0x3f0]
    0043e17a  85 c0               test eax, eax
    0043e17c  74 18               je   0x43e196
    0043e17e  d9 ad ec 03 00 00   fld  dword ptr [ebp + 0x3ec]

同型结构在 0x73c9bc 复现：

    0073c9bc  mov eax, dword ptr [ebp + 0x3f0]
    0073c9c2  test eax, eax
    0073c9c4  je   0x73c9de
    0073c9c6  fld  dword ptr [ebp + 0x3ec]

即 +0x3f0 非 0 时才读 +0x3ec 那个 float，与构造器 0x681009 清 +0x3f0、0x68104a 清 +0x3ec 的相邻布局呼应。就「该点以 0 作无值判据」这一点，成立。

但把这条直接外推到 0x680ff0 那个类，证据不足，理由三条：

1. 0x43e174 的宿主 0x43e000 同时读 +0x410 与 +0x40c（0x43e196 / 0x43e1a0），而 0x680ff0 从不初始化 +0x40c / +0x410，序列化器 0x6812e0 也从不出这两字段。字段集不交叠。
2. +0x3f8 / +0x3fc / +0x400 / +0x404 / +0x40c / +0x410 的写入集中在 0x6f2b40 / 0x6f4300 系，与 0x6f2f7f / 0x6f4393 同族；+0x3f4 在 0x68xxxx 页段零引用。说明存在第二套对象布局，恰好在 +0x3ec / +0x3f0 处与属性类重合。
3. 属性类自己的序列化器对 id 0x66 是无条件写出（0x68158d -> 0x681598、0x6817fb -> 0x681804），没有「有值才写」的分支。因此 0 是一个合法存储值，而不是「缺席」标记；0x43e174 那个 je 是该消费者的局部判断，不是字段定义。

结论：就「该处 0 表示无」成立；就「因此 mode=0 与 +0x3f0=0 语义一致、进而支持 GameType 假设」只算弱支持——因为判据所在的类并非 0x680ff0 那个类。

裁决：PARTIAL。

最小复算：
    grep -nE "^(43e174|73c9bc)	" _r281_lead/insn.tsv
    grep -cE "\+ 0x3f4\]" _r281_lead/insn.tsv    -> 28，其中 0x68xxxx 页段 0
    awk -F'\t' '$1>="680000" && $1<="69ffff"' _r281_lead/insn.tsv | grep -cE "\+ 0x3f4\]"   -> 0

## 14 · 对 m10 / m11 复算脚本的审计

两脚本均在 1313 MB 可用内存下 30 秒内跑完，结论复现：

    m10_recalc.py     -> TOTAL PASS=23 FAIL=0
    m11_adjudicate.py -> TOTAL PASS=15 FAIL=0

实质断言全部可独立复算，抽查通过：

| 断言 | 独立复核 |
|---|---|
| T1b id 0x66 名 GameType | 通过 |
| T3a 0x682570 有 [edi],0 与 [edi],edx | 通过（68258a / 682621） |
| T5a 30 个 mode 写点 | 通过（grep -c = 30） |
| T5g 0x6812c0 调用者 1 | 通过（集合 = {0x67d006}） |
| T6b 0x681840 调用者 2 | 通过（{0x67e4ca, 0x67fd84}） |
| A3b 0x6824b0 为 4 字节读 | 通过（682530 push 4） |
| A5a 序列化器两处读 +0x3f0 | 通过（68158d / 6817fb） |

两处必须订正：

1. m11_adjudicate.py 第 69-72 行两条是空断言：

       70:    True, 'see A2b + A3a + A5a')
       72:    True, 'ctor zero at 0x681009 happens at 0x67e461, before loader at 0x67e4ca')

   chk 的第二参数被写成字面量 True，A6a / A6b 不检验任何数据。m11 的真实断言数为 13，不是 15。建议改成可执行条件，例如 A6b 断言 0x67e461 < 0x67e4ca 且 0x67e4ca 处调用的 0x681840 体内存在 lea [ebx+0x3f0]。

2. m10 / m11 都只统计位移编码的 +0x3f0 写点（5 个），未把两条指针路径（0x68258a / 0x682621、0x6824c4 / 0x682533）纳入计数。这是 A 报告 L2 出错的同一个盲区，建议在 m10 的 T2d / m11 的 A3 增加一条：断言 0x682570 与 0x6824b0 体内存在 [edi] 写，且 0x681b70 / 0x682103 的 lea 目标是 +0x3f0。

## 15 · 需回写上游的三条订正

1. B_REPORT.md 第 20 行与第 212 行：删除「0x5f014f 不存在」，改为「唯一 call 直调 0x5ef701 + 一处尾跳转 0x5f014f（0x5f0120 分派器 case 2）」。
2. B_REPORT.md 第 5 行与第 168 行：0x5efed6 是 pop esi 不是 ret；失败 stub 为 0x5efed6..0x5efee0，严格函数体是 [0x5ef4e0, 0x5efee0] 712 条、2 个 ret。707 条仅适用于 [0x5ef4e0, 0x5efed5]。
3. B_REPORT.md 第 168 行「直到 0x5ef85a 之间没有任何 mov/xor edi」为假，须改为第 11 节给出的路径敏感论证。

A_REPORT.md 的 L2 结论整条撤回（见第 4 节），其第 22-24 行与第 430-431 行的「不存在写」表述需连同 [edi] 盲区一起修订。

## 16 · 未决项（本轮证据不足，留给后续）

1. 0x5ef4e0 的无直接入边问题：全语料无 call/jmp 指向它，exe 内也搜不到其 4 字节小端地址常量，宿主由谁登记仍是空白。这不影响 B1 的「宿主边界」结论，但影响「完整性」措辞。
2. 0x682570 的 0x682615 类型门（cmp word [esp+0x10],3）在存档缺该属性、或该属性类型不是 VT_I4 时，[edi] 保持 0x68258a 写入的 0。这意味着「存档里没有 id 0x66」与「id 0x66 = 0」在 mode 上不可区分。若后续要区分「未选择」与「选择了 0」，必须另找证据。
3. 0x67fd20 那条路径把 GameType 写进场景描述结构的 +0x1b8，该字段的消费点未追（本轮只确认 0x559fa4 写入）。

## 17 · 复算命令汇总（最小集）

    # 语料
    sha256sum _r281_lead/insn.tsv
    # A1 属性表 13 项 / 表尾
    python3 -c "import struct;d=open('ra2bench/gamemd.exe','rb').read();o=0x43d658;print([(hex(struct.unpack_from('<I',d,o+8*k)[0]),d[struct.unpack_from('<I',d,o+8*k+4)[0]-0x400000:][:32].decode('utf-16le','ignore').split(chr(0))[0]) for k in range(13)])"
    # A2 +0x3f0 位移写点 5 个；getter/setter 调用者
    grep -E "	dword ptr \[[a-z]+ \+ 0x3f0\], " _r281_lead/insn.tsv
    grep -E "	call	0x6812(c0|d0)$" _r281_lead/insn.tsv
    # A3 隐式写
    grep -nE "^(68258a|682621|6824c4)	" _r281_lead/insn.tsv
    grep -nE "^(681b70|682103)	" _r281_lead/insn.tsv
    # A4 mode 域
    grep -E "	mov	dword ptr \[0xa8b238\], [0-9]+$" _r281_lead/insn.tsv | sed 's/.*, //' | sort -un
    grep -E "	cmp	dword ptr \[0xa8b238\], [0-9]+$" _r281_lead/insn.tsv | sed 's/.*, //' | sort -un
    # A5 边界与 ret
    awk -F'\t' '$1>="67e440" && $1<="67e72c"' _r281_lead/insn.tsv | wc -l
    grep -nE "^(67e4bd|67e546|67e5a1|67e72c)	" _r281_lead/insn.tsv
    # A6 两调用者
    grep -E "	call	0x681840$" _r281_lead/insn.tsv
    # B1 宿主
    awk -F'\t' '$1>="5ef4e0" && $1<="5efed5"' _r281_lead/insn.tsv | wc -l
    awk -F'\t' '$1>="5ef4e0" && $1<="5efee0"' _r281_lead/insn.tsv | wc -l
    # B2 / B5 伴随量
    grep -cE "	mov	dword ptr \[0xa8db30\], " _r281_lead/insn.tsv
    grep -cE "0xa8db30" _r281_lead/insn.tsv
    # B3 调用者（含尾跳转）
    grep -nE "	(call|jmp)	0x5f0690$" _r281_lead/insn.tsv
    # B4 寄存器最后定义
    awk -F'\t' '$1>="5ef802" && $1<="5ef844"' _r281_lead/insn.tsv | grep -E "	esi,"
    # B6 0 判据
    grep -nE "^(43e174|73c9bc)	" _r281_lead/insn.tsv
    # 脚本复现
    python3 _r293/m10_recalc.py | tail -1
    python3 _r293/m11_adjudicate.py | tail -1

报告结束。
