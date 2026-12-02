# R268 执行卡 B 静态取证报告

角色：exec / hy4 / work/cn:hy4flash-free。全部结论来自 t628 本机纯静态取证，未启动 gamemd.exe，未使用 GUI。

## 0. 输入与取证方法（可复现）

- 样本：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360。
- 反汇编文本：/tmp/r268_text.dis，sha256 8ab7fe4ec2248c8f756d877104c11d13175a73ef9d52a14bbeeb274de6fd8194，1392528 行、1392516 条指令。文本行号记作 Lxxxxx。
- PE：ImageBase 0x400000；.text RVA 0x1000 / VA 0x401000 / VS 0x3df38d / raw 0x1000；.rdata VA 0x7e1000 / raw 0x3e1000；.data VA 0x812000 / raw 0x412000。注意 0x87e89c、0x87e734/0x87e738 落在 .data 的 **BSS 尾部**（.data raw 只到文件偏移 0x47e000，对应 VA 0x87e000；这些地址 va2off=None），因此下面只给静态代码证据，运行时值不可从文件字节读取。
- 工具链：pefile 解析节表与 IAT；objdump 文本解析引用与上下文；capstone 仅对 0x5b4630 单函数 1024 字节做 detail=False 线性反汇编。未对整段 .text 开 detail=True。
- 证据脚本：/tmp/r268_workB_probe.py、/tmp/r268_workB_focus.py、/tmp/r268_workB_final_focus.py；原始输出：/tmp/r268_workB_evidence.txt（1572 行，sha256 e9b6fd2fe23c0b0f948f2304e96ddac7fb1410cc523a5e6d52a2fe82db050659）、/tmp/r268_workB_focus.txt（169 行）、/tmp/r268_workB_final_focus.txt（217 行）。

## 1. 问题 1：0x87e89c 全局指针

### 1.1 引用点（实测 7 个，与线索一致）

| 地址 | objdump 行 | 指令 |
|---|---|---|
| 0x409488 | L12863 | push $0x87e89c |
| 0x4094a5 | L12873 | mov 0x87e89c,%eax |
| 0x409fff | L13796 | movl $0x0,0x87e89c |
| 0x40a12a | L13881 | mov 0x87e89c,%eax |
| 0x40a1bb | L13923 | mov 0x87e89c,%eax |
| 0x40a570 | L14222 | mov 0x87e89c,%eax |
| 0x40a7a0 | L14479 | mov 0x87e89c,%eax |

### 1.2 创建它的 callee

创建调用形态（L12855..L12879）：

asm
00409470  sub    $0x400,%esp
00409476  push   %esi
00409477  push   %edi
00409478  mov    %ecx,%edi
0040947a  push   $0x87e880          ; 临界区地址
0040947f  call   *0x7e11f4          ; KERNEL32!InitializeCriticalSection
00409485  xor    %esi,%esi
00409487  push   %esi               ; arg3 = 0
00409488  push   $0x87e89c          ; arg2 = 出参地址
0040948d  push   %esi               ; arg1 = 0
0040948e  call   0x7c89da           ; <-- 创建对象并写 *0x87e89c 的 callee
00409493  test   %eax,%eax
00409495  je     0x4094a5           ; 成功才使用对象
...
004094a5  mov    0x87e89c,%eax
004094b3  mov    (%eax),%ecx        ; 取 vptr
004094b6  call   *0x18(%ecx)        ; 调用虚槽 +0x18


**callee 入口：0x7c89da。** 判据：紧邻 push $0x87e89c 的 call 0x7c89da（0x40948e），三个参数依次入栈（0, &0x87e89c, 0）；返回后 test %eax,%eax 且读取 0x87e89c 才继续，符合“工厂/初始化函数写出参指针”的调用形态。

该 callee 本身是 IAT 跳转桩：0x7c89da: jmp *0x7e1050（L1357273）；0x7e1050 由 pefile 解析为 **DSOUND.dll!ord1**（DirectSoundCreate8 的常见 ordinal 桩形态，但本样本为 ordinal 导入，报告只写可验证的 DSOUND.dll!ord1，不把函数名当结论）。因此 0x87e89c 指向的是 **DirectSound API 创建出来的 COM 接口对象**。这是静态可证的最强类型判断；具体 C++ 类名不能从静态证据确定。

### 1.3 读后经虚槽访问的偏移集合

只统计“读取 0x87e89c 后 24 条指令内、且以该读取得到的 %eax 取 vptr（mov (%eax),%ecx）再经 %ecx 调用”的槽：

| 读取点 | 取 vptr | 虚调用槽 | 证据 |
|---|---|---|---|
| 0x4094a5 | 0x4094b3 mov (%eax),%ecx | **+0x18** | 0x4094b6 call *0x18(%ecx) |
| 0x40a12a | 0x40a164 mov (%eax),%ecx | **+0x0c** | 0x40a16d call *0xc(%ecx) |
| 0x40a1bb | 0x40a1ca mov (%eax),%ecx | **+0x10** | 0x40a1cc call *0x10(%ecx) |
| 0x40a570 | 0x40a57c mov (%eax),%ecx | **+0x0c** | 0x40a587 call *0xc(%ecx) |
| 0x40a7a0 | 无 | 无 | 该函数体只有 mov 0x87e8a0,%eax; ret（0x40a7b0/0x40a7b5），对 0x87e89c 的引用位于不可达尾部/数据区边界，未见虚调用 |

**虚槽偏移集合 = {0x0c, 0x10, 0x18}**（三次直接证据，全部为 call *0xNN(%ecx)；未见 mov 0xNN(%reg),%reg 形式的虚表读取）。另外 0x409e36 函数内对另一个全局 0x87e8a0 调用了 +0x48（0x40a23c）与 +0x08（0x40a247），那是同函数的另一对象，**不计入** 0x87e89c 的槽集合。

### 1.4 释放侧与临界区 IAT

0x409fff 的清零点位于 0x409c40 起始的大函数（其下一个入口点是 0x40a6d0；0x40a12a/0x40a1bb/0x40a570 均在同一函数内，0x40a7a0 是独立函数）。清零之后的释放尾巴（L13957..L13973）：

asm
0040a210  push   $0x87e880
0040a215  call   *0x7e11e8          ; KERNEL32!EnterCriticalSection
0040a21b  movl   $0x0,0x87e870
0040a225  push   $0x87e880
0040a22a  call   *0x7e11ec          ; KERNEL32!LeaveCriticalSection
0040a230  mov    0x87e8a0,%eax
0040a239  mov    (%eax),%ecx
0040a23c  call   *0x48(%ecx)        ; 另一个对象 0x87e8a0 的虚槽
0040a245  mov    (%eax),%edx
0040a247  call   *0x8(%edx)         ; 同上
0040a24a  movl   $0x0,0x87e8a0
0040a254  ret


- **进入临界区 IAT 调用地址：0x40a215，目标槽 0x7e11e8 = KERNEL32!EnterCriticalSection。**
- **离开临界区 IAT 调用地址：0x40a22a，目标槽 0x7e11ec = KERNEL32!LeaveCriticalSection。**
- 同一释放函数还有 0x40a05b call *0x7e11dc（WaitForSingleObject）、0x40a068 call *0x7e11e0（CloseHandle）、0x40a07d call *0x7e11e4（DeleteCriticalSection），以及创建侧 0x40947f call *0x7e11f4（InitializeCriticalSection）。临界区对象地址为 0x87e880。
- 说明：0x409fff 是 movl $0x0,0x87e89c，即释放指针；0x87e89c 对象自身的 COM Release 虚调用在静态文本中**未直接观察到紧跟清零点**——清零点附近只有 0x409ffc call *0x8(%ecx)（属于前面 mov (%eax),%ecx 的另一对象/路径）。不能把 0x40a23c/0x40a247 误记为 0x87e89c 的析构。

## 2. 问题 2：0x7edf50 是否为单槽虚表

### 2.1 逐 dword（12 项）

0x7edf50 文件偏移 0x3edf50；原始 48 字节：
30465b00000000000000000000004e40399d52a246df913f0000000000004e40399d52a246df913f0000000000004e40

| 项 | 地址 | 值 | 是否 .text 内代码地址 |
|---|---|---|---|
| 0 | 0x7edf50 | 0x005b4630 | 是（objdump 实指令） |
| 1 | 0x7edf54 | 0x00000000 | **否 ← 从这一项开始不再是代码地址** |
| 2 | 0x7edf58 | 0x00000000 | 否 |
| 3 | 0x7edf5c | 0x404e0000 | 否（浮点 50.0 的位型） |
| 4 | 0x7edf60 | 0xa2529d39 | 否 |
| 5 | 0x7edf64 | 0x3f91df46 | 否 |
| 6 | 0x7edf68 | 0x00000000 | 否 |
| 7 | 0x7edf6c | 0x404e0000 | 否 |
| 8 | 0x7edf70 | 0xa2529d39 | 否 |
| 9 | 0x7edf74 | 0x3f91df46 | 否 |
| 10 | 0x7edf78 | 0x00000000 | 否 |
| 11 | 0x7edf7c | 0x404e0000 | 否 |

**结论：是单槽虚表，槽数 = 1，表长 4 字节（0x7edf50..0x7edf54）。** 第 1 项即为 0。

### 2.2 前面最近的一张虚表

以“代码指针连续段 + 其后紧跟非代码数据”为规则，从 0x7edf50 往前扫描 0x7ed900..0x7edf54，得到的最近连续段依次是：


start=0x7edf38 end=0x7edf38 slots=1 next=0x7edf3c val=0x805e30 (data)
start=0x7edf40 end=0x7edf48 slots=3 next=0x7edf4c val=0x805de0 (data)
start=0x7edf50 end=0x7edf50 slots=1 next=0x7edf54 val=0x00000000 (data)


按“多槽虚表”口径（连续段内至少 2 项），0x7edf50 前面最近的一张虚表是 **0x7edf40，3 槽**：


0x7edf40 -> 0x005b45c0
0x7edf44 -> 0x006c9890
0x7edf48 -> 0x00438210
0x7edf4c -> 0x00805de0   ; 非代码，终止


若把单槽表也算入，则紧邻前一张是 0x7edf38（-> 0x005b46e0; 0x7edf3c = 0x00805e30 终止）。这两个口径都列出，避免歧义；0x7edf30 -> 0x005b2fc0 后接 0x00805d78，也是单槽段。

### 2.3 0x7edf38 与 0x7edf50 是否重叠

- 两者差值：0x7edf50 - 0x7edf38 = 0x18（24 字节 = 6 个 dword）。
- 若两个对象都长 0x28，则范围 [0x7edf38,0x7edf60) 与 [0x7edf50,0x7edf78) **重叠 0x10 字节**（0x7edf50..0x7edf60）。
- 这正解释了为什么从 0x7edf50 读出的第 3..5 项是浮点常量：它们是前一个 0x28 对象尾部的字段/相邻数据，而不是第二个对象的虚槽。

### 2.4 slot0 0x5b4630 完整函数体与类型判定

Capstone 线性反汇编到第一条 ret 共 **66 条指令**，完整如下（地址 字节 助记符 操作数）：

asm
005b4630  53                push   ebx
005b4631  56                push   esi
005b4632  8bf1              mov    esi, ecx
005b4634  33db              xor    ebx, ebx
005b4636  8b460c            mov    eax, dword ptr [esi + 0xc]
005b4639  c70650df7e00      mov    dword ptr [esi], 0x7edf50
005b463f  3bc3              cmp    eax, ebx
005b4641  7409              je     0x5b464c
005b4643  50                push   eax
005b4644  e89f4d2100        call   0x7c93e8
005b4649  83c404            add    esp, 4
005b464c  8b4624            mov    eax, dword ptr [esi + 0x24]
005b464f  3bc3              cmp    eax, ebx
005b4651  7411              je     0x5b4664
005b4653  385e12            cmp    byte ptr [esi + 0x12], bl
005b4656  740c              je     0x5b4664
005b4658  50                push   eax
005b4659  e8df442100        call   0x7c8b3d
005b465e  83c404            add    esp, 4
005b4661  885e12            mov    byte ptr [esi + 0x12], bl
005b4664  8b4620            mov    eax, dword ptr [esi + 0x20]
005b4667  895e24            mov    dword ptr [esi + 0x24], ebx
005b466a  3bc3              cmp    eax, ebx
005b466c  740c              je     0x5b467a
005b466e  50                push   eax
005b466f  e8c9442100        call   0x7c8b3d
005b4674  83c404            add    esp, 4
005b4677  895e20            mov    dword ptr [esi + 0x20], ebx
005b467a  3bf3              cmp    esi, ebx
005b467c  7420              je     0x5b469e
005b467e  8b4e04            mov    ecx, dword ptr [esi + 4]
005b4681  3bcb              cmp    ecx, ebx
005b4683  7419              je     0x5b469e
005b4685  8b4608            mov    eax, dword ptr [esi + 8]
005b4688  3bc3              cmp    eax, ebx
005b468a  7412              je     0x5b469e
005b468c  894804            mov    dword ptr [eax + 4], ecx
005b468f  8b4604            mov    eax, dword ptr [esi + 4]
005b4692  8b4e08            mov    ecx, dword ptr [esi + 8]
005b4695  894808            mov    dword ptr [eax + 8], ecx
005b4698  895e08            mov    dword ptr [esi + 8], ebx
005b469b  895e04            mov    dword ptr [esi + 4], ebx
005b469e  3bf3              cmp    esi, ebx
005b46a0  c7060c1b7e00      mov    dword ptr [esi], 0x7e1b0c
005b46a6  7420              je     0x5b46c8
005b46a8  8b4e04            mov    ecx, dword ptr [esi + 4]
005b46ab  3bcb              cmp    ecx, ebx
005b46ad  7419              je     0x5b46c8
005b46af  8b4608            mov    eax, dword ptr [esi + 8]
005b46b2  3bc3              cmp    eax, ebx
005b46b4  7412              je     0x5b46c8
005b46b6  894804            mov    dword ptr [eax + 4], ecx
005b46b9  8b5604            mov    edx, dword ptr [esi + 4]
005b46bc  8b4608            mov    eax, dword ptr [esi + 8]
005b46bf  894208            mov    dword ptr [edx + 8], eax
005b46c2  895e08            mov    dword ptr [esi + 8], ebx
005b46c5  895e04            mov    dword ptr [esi + 4], ebx
005b46c8  f644240c01        test   byte ptr [esp + 0xc], 1
005b46cd  7409              je     0x5b46d8
005b46cf  56                push   esi
005b46d0  e868442100        call   0x7c8b3d
005b46d5  83c404            add    esp, 4
005b46d8  8bc6              mov    eax, esi
005b46da  5e                pop    esi
005b46db  5b                pop    ebx
005b46dc  c20400            ret    4


**判定：析构器（带 this 参数的标量删除析构器，D0 类）。** 判据（逐条可核）：

1. 0x5b4639 在入口附近把 vptr 改写为 0x7edf50，0x5b46a0 又改写为 0x7e1b0c（另一张表）——这是 MSVC 析构链中“逐层树立当前类 vptr”的典型模式；构造器 0x5b3c20 只写一次 0x7edf50（0x5b3c52），不写成 0x7e1b0c。
2. 对 +0x0c、+0x24、+0x20、+0x12、+0x04/+0x08 做“先判空再调用 0x7c93e8（operator delete）/ 0x7c8b3d（另一个释放器），随后把字段清零”——这是释放所持有的子对象，不是构造初始化。
3. 0x5b46c8 test byte ptr [esp+0xc],1 + 条件 call 0x7c8b3d 是 MSVC 标量删除析构器的 delete this 标志位；ret 4 表示 this 由调用者以 push 传入（__thiscall 析构器的标准形态）。普通方法通常 ret（无立即数）且不会连续改写 vptr；构造器则 ret 并返回 this 给 call 0x5b3c20 后的 mov %eax,0x87e734。
4. 该地址同时被 0x5b3c20 构造器用作 vptr=0x7edf50，析构器首条有效指令就恢复同一 vptr，构成同一类的 ctor/dt 配对。

补充：0x7edf38 -> 0x005b46e0 也是一个析构器形态（0x5b46e0 与 0x5b4630 相邻，同属删除析构器族）；这解释了为何两个 0x28 对象的 vptr 区会在 0x7edf38..0x7edf50 附近紧邻。

### 2.5 两个 0x28 对象中除 +0x00 vptr 外的读写偏移

构造器 0x5b3c20 先把 this+0x04..+0x24 全部清零，再填值。原始行（L610967..L610977、L610996、L611026..L611097、L611144..L611150）：

asm
005b3c31  mov    %ebx,0x4(%esi)     ; +0x04 = 0
005b3c34  mov    %ebx,0x8(%esi)     ; +0x08 = 0
005b3c37  mov    %ebx,0xc(%esi)     ; +0x0c = 0
005b3c3a  mov    %bl,0x10(%esi)     ; +0x10 = 0 (byte)
005b3c3d  mov    %bl,0x11(%esi)     ; +0x11 = 0 (byte)
005b3c40  mov    %bl,0x12(%esi)     ; +0x12 = 0 (byte)
005b3c43  mov    %ebx,0x14(%esi)    ; +0x14 = 0
005b3c46  mov    %ebx,0x18(%esi)    ; +0x18 = 0
005b3c49  mov    %ebx,0x1c(%esi)    ; +0x1c = 0
005b3c4c  mov    %ebx,0x20(%esi)    ; +0x20 = 0
005b3c4f  mov    %ebx,0x24(%esi)    ; +0x24 = 0
005b3c52  movl   $0x7edf50,(%esi)   ; +0x00 vptr
005b3c9d  mov    %eax,0xc(%esi)     ; +0x0c = 某子对象指针
005b3d0b  mov    %cl,0x10(%esi)     ; +0x10
005b3d0e  mov    %al,0x11(%esi)     ; +0x11
005b3d7e  mov    %eax,0x14(%esi)    ; +0x14
005b3d84  mov    %ecx,0x18(%esi)    ; +0x18
005b3d95  mov    %eax,0x20(%esi)    ; +0x20
005b3db9  mov    0x14(%esi),%ecx    ; 读 +0x14
005b3ddf  mov    %eax,0x1c(%esi)    ; +0x1c
005b3df0  mov    %edi,0x8(%esi)     ; +0x08
005b3df3  mov    %edx,0x4(%esi)     ; +0x04
005b3ea8  mov    0x4(%esi),%eax     ; 读 +0x04
005b3eb3  mov    0x8(%esi),%eax     ; 读 +0x08
005b3ebe  mov    0xc(%esi),%edx     ; 读 +0x0c


**除 +0x00 外的写集 = {0x04,0x08,0x0c,0x10,0x11,0x12,0x14,0x18,0x1c,0x20,0x24}（11 个偏移，覆盖 0x28 对象的全部非 vptr 字节区）；读集至少 = {0x04,0x08,0x0c,0x14}（0x5b3db9/0x5b3ea8/0x5b3eb3/0x5b3ebe）。** 析构器 0x5b4630 额外读/写 +0x04,+0x08,+0x0c,+0x12,+0x20,+0x24。

全局对象引用（静态可见）：

- 0x87e734 共 5 个引用：0x406cb0/0x406cd4 由 call 0x5b3c20 后写回指针；0x406cdb 写 0；0x406d8a 读取后 mov (%ecx),%eax; call *(%eax) 调槽 0（即析构器）；0x406d9a 清零。
- 0x87e738 共 11 个引用，形态相同：0x406da0/0x406db0 读取后调槽 0（call *(%edx)）、清零；0x479267/0x47927e/0x479291 等处读取 0xc(%eax)（0x479270 mov 0xc(%eax),%eax，该偏移的子对象字段被外读）与槽 0 析构；0x4793xx、0x530cxx 一带还有 call *0xc(%edx)/call *0x10(%eax)/call *0x14(%edx) 等调用，但这些调用点所属的 edx/eax 来自别的 vptr 链，不能都归给这两个对象（见“我没能确定的”）。
- 两对象均通过 0x5b3c20 构造：call 0x5b3c20 出现在 0x406cab/0x406ccf（写 0x87e734）以及 0x4793b8/0x479415/...、0x530055/...（大量其他实例）。

## 3. 我没能确定的

1. 0x7c89da 是 DSOUND.dll!ord1 的 IAT 桩；静态无法把 ordinal 映射到确定函数名，也无法确定 0x87e89c 指向的 COM 接口的具体 C++ 类。只能确定其 vtable 槽 +0x0c/+0x10/+0x18 被使用。
2. 0x87e89c 对象自身的 Release（析构）虚调用未在同函数清零点附近直接观察到。0x409ffc call *0x8(%ecx) 的 ecx 来自更早的 mov (%eax),%ecx，归属未完全追踪；不能据此断言 +0x08 是 0x87e89c 的 Release 槽。
3. 0x40a7a0 处对 0x87e89c 的“引用”位于 mov 0x87e8a0,%eax; ret 之后的尾部，静态看不是可执行路径上的读取；无法排除它是 objdump 对数据/对齐字节的误解码。
4. 0x7edf50 之前“最近一张虚表”的口径有歧义：多槽口径为 0x7edf40（3 槽），含单槽口径为 0x7edf38。两者都给出，未替调度卡做选择。
5. 0x87e734/0x87e738 是否真的各自占用完整 0x28 字节（以及它们在 BSS 中是否连续）无法从文件字节验证，因为落在 .data 的未初始化区；0x28 来自调度卡输入与构造器清零范围（+0x04..+0x24）的吻合，而非运行时布局实测。
6. 0x4793xx/0x530cxx 中出现的 call *0xc/%edx、call *0x10/%eax、call *0x14/%edx 等虚调用，其 edx/eax 的 vptr 来源未逐一做数据流回溯，不能全部归给 0x87e734/0x87e738 这两个对象。
