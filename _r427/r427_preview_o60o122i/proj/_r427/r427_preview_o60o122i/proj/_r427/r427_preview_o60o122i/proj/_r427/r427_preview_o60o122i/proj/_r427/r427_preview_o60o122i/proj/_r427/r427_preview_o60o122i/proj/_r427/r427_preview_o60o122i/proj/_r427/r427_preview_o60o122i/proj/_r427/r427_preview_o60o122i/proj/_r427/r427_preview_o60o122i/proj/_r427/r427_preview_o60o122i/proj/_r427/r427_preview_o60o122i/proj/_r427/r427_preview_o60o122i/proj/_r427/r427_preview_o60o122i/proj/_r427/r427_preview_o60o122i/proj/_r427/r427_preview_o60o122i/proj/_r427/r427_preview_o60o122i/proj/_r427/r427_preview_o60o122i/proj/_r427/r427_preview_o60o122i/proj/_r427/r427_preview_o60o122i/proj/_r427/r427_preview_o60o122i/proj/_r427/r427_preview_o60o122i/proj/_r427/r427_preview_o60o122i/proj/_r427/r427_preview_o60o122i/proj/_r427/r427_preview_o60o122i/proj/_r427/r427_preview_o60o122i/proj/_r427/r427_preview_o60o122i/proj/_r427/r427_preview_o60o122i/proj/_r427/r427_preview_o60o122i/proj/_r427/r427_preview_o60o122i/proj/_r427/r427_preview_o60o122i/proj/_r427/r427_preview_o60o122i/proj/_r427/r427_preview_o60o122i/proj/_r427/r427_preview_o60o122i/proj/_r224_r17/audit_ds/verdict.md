R224 AUDIT · deepseek · 只读复核（镜像 sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，已校验）

脚本：_r224_r17/audit_ds/r224_audit_ds.py / _v2 / _v3 / _v4
输出：_r224_r17/audit_ds/out_run2.txt / out_v2.txt / out_v3.txt / out_v4.txt
全部命令 timeout 300；无 detail=True 全段 disasm；归因按逐地址解码与流式字节扫描。

================================================================================
判定表
================================================================================

C1 = TRUE | 0x7daf28 insns=123 span=[0x7daf28,0x7db060) bytes=312 CFG-ret 唯一点=0x7dafd4（span 线性扫描同样只有 0x7dafd4，覆盖率 312/312，gap=0）| `python3 _r224_r17/audit_ds/r224_audit_ds.py`（[C1]段）

C2 = PARTIAL | 两函数的 insns/bytes/唯一 ret 全部命中（0x7dc5dc=101/286/0x7dc6f9；0x7dc4c9=98/275/0x7dc5db）。但"体内各另有一处 SEH 尾 pop eax;ret"这一句在结构上不成立：该 `push 1;pop eax;ret`（0x7dc69b / 0x7dc582）落在函数 span 内、CFG 覆盖之外（两函数覆盖率均 275/286、264/275，gap=11）。它属 SEH handler 段：0x7dc699 jmp 0x7dc6a6 / 0x7dc580 jmp 0x7dc58d 均从它之后继续（handler 段 [0x7dc69f,0x7dc6a6) 与 [0x7dc586,0x7dc58d) 无任何跳转目标进入，是 CC 对齐后的死字节，仅由 SEH 表的 handler 指针触发）。故"不计入 CFG 唯一 ret"正确，但"SEH 尾里的 pop eax;ret"应改成"CFG 外的 SEH filter（未由 CFG 覆盖），且 handler 主体 0x7dc586/0x7dc69f 亦在 CFG 之外" | `python3 _r224_r17/audit_ds/r224_audit_ds_v3.py`（[C2]段）+ 覆盖率复核命令（见文末 R1）

C3 = TRUE | 朴素 E8 扫描 → 0x7daf28 恰 62 个；→ 0x7daf29 恰 0 个。且 62 个站点在 [0x7d5f00,0x7d6c00) 线性解码中全部是真实指令起点（0 个错位），opcode 字节全为 0xE8，线性扫描里 `call 0x7daf28` 恰 62 条 | `python3 _r224_r17/audit_ds/r224_audit_ds.py`（[C3]段）

C4 = TRUE | 宿主分布实测 {0x7d6146:43, 0x7d6624:3, 0x7d68fb:15, 0x7d6aa2:1}，合计 62；"CFG 包含判定"与"线性前一个 ret 边界判定"两种独立方法给出完全相同的映射（True）。四宿主 span 分别为 [0x7d6146,0x7d6494)/[0x7d6624,0x7d67f9)/[0x7d68fb,0x7d6a1d)/[0x7d6aa2,0x7d6ce7)，互不重叠、无交错 | `python3 _r224_r17/audit_ds/r224_audit_ds_v4.py`（[C4]段）

C5 = TRUE | 62 站点 62 个 distinct LCType，集合与断言逐项相等（expected 62 == measured 62，extra=[] absent=[]）。注意：必须用 push/pop/esp 调整的栈模拟（v2 的 [S1]），单纯取"后 4 条 push"只能还原 57/62，会漏 0xe,0xf,0x10,0x31,0x37 | `python3 _r224_r17/audit_ds/r224_audit_ds_v2.py`（[S2][S4]段）

C6 = FALSE | 字面口径不成立："取值只出现 0 与 1"在 62 个站点里按立即数看是 {literal 0:8, literal 1:7, 寄存器:47}；47 个站点的第 1 实参是寄存器（ebx 44 / ebp 3）。按寄存器来源解析后值是 {1: 53, 0: 9}，不是"取 0 的恰 8 个"。值=0 的 9 个站点 LCType = {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57,0x1004}——多出的正是 0x7d6aa2 的 0x1004（该宿主 0x7d6aa9 `xor ebx,ebx`，且 0x7d6ac7..0x7d6ada 区间内无其他 ebx 定义、无跳转目标，故恒 0）。若把断言降级为"只看立即数站点"，则 8/8 精确成立且集合恰为 {0x19,0x1a,0x52..0x57} | `python3 _r224_r17/audit_ds/r224_audit_ds_v2.py`（[S3][S5]）+ `_v4.py`（[C6] 段）

C7 = TRUE | 槽 0x7e1200 → KERNEL32.dll!GetLastError 确认；紧随 `cmp eax,0x7a` @0x7daf6a、`jne 0x7dafcd` @0x7daf6d（即"ERROR_INSUFFICIENT_BUFFER 时改走第二次 GetLocaleInfoW 并带栈上缓冲"）。体内对 0x7dc5dc 的 E8 恰 3 个且地址完全一致（0x7daf56/0x7daf78/0x7dafa3），对 0x7dc4c9 恰 1 个（0x7db004）。体内间接调用总数=1。补充：对 0x7dc5dc/0x7dc4c9 的调用点前均压 5 个实参（0x7daf56: ebx/0x80/buf/arg2/arg1；0x7daf78: ebx×3/arg2/arg1；0x7dafa3: ebx/esi/edi/arg2/arg1；0x7db004: 0/4/0xb7858c/arg2/arg1），与 wrapper 的 5 参帧一致；而 0x7daf28 自身只收 4 参 | `python3 _r224_r17/audit_ds/r224_audit_ds_v4.py`（[C7] 全文 123 条）

C8 = TRUE（措辞需订正 1 处）| 首个 call 分别为 0x7dc612 → [0x7e1338]=GetLocaleInfoW、0x7dc4ff → [0x7e1338]=GetLocaleInfoW。订正：C8 说 0x7dc4c9 首个槽是 0x7e130c(GetLocaleInfoA) 不成立，两者首个槽都是 0x7e1338。状态字全局 0xb7859c / 0xb78598 静态值均 0、sec=.data、全镜像 dword 引用各 2 处（0x7dc603+0x7dc637 / 0x7dc4f0+0x7dc524）；角色实为 0x7dc602/0x7dc4ef = **读**，0x7dc636/0x7dc523 = **写**，即"断言里的写/读各 1 站点"顺序应改为"前一站读、后一站写" | `python3 _r224_r17/audit_ds/r224_audit_ds.py`（[C8]段）

C9 = FALSE | 结论正确、但归属写反了。实测两函数均已内联成**状态机**（非双分支）：
  0x7dc5dc: state==2 → GetLocaleInfoA @0x7dc64c；state==1 → GetLocaleInfoW 探测→分配→W2A；
  ANSI 转换调用是 0x7dc6de → [0x7e124c]=WideCharToMultiByte（在 state==1 的宽字取数之后，把宽字符转回 A）。
  0x7dc4c9: state==1 → GetLocaleInfoW @0x7dc539；state==2 → GetLocaleInfoA 探测→分配→A2W；
  ANSI 转换调用是 0x7dc5c0 → [0x7e11c4]=MultiByteToWideChar。
  即 0x7dc5dc 的主路径是"宽→ANSI"（W2A 在 0x7dc6de），0x7dc4c9 的主路径是"ANSI→宽"（A2W 在 0x7dc5c0）；"宽字臂直接返回"不成立（宽字臂也要做一次 GetLocaleInfoW + 转换）。两函数各自 6 个间接调用，地址与我实测逐条一致 | `python3 _r224_r17/audit_ds/r224_audit_ds_v3.py`（[C9] 两函数完整 101/98 条清单）

C10 = PARTIAL | 两个表的 8+4 个 dword 与断言逐项相等（tbl1 全 8 个 == 期望序列，tbl2 全 4 个 == 期望序列），且全在 .text。但"对应 0/1/2/3 字节尾拷贝后统一 mov eax,[ebp+8]…"中的"统一"不成立：实测 4 条尾是**各自独立复制**，0x7d0b78/0x7d0b80/0x7d0b8c/0x7d0ba0 各带自己的 `leave;ret`（0x7d0b7d/0x7d0b89/0x7d0b9b/0x7d0bb5），既不是共享尾，字节拷贝条数分别为 0/1/2/3（`mov al,[esi];mov [edi],al` 逐字节展开，非 rep movs）。另：三个 `jmp dword ptr [edx*4+0x7d0b68]` 站点在 0x7d0ad8/0x7d0af2/0x7d0b5f，`jmp dword ptr [ecx*4+0x7d0afc]` 仅在 0x7d0a7c | `python3 _r224_r17/audit_ds/r224_audit_ds_v3.py`（[C10]段）

C11 = TRUE | [0x87c590]=0x87c59a 确认，作表基（0x7db030 `mov ecx,[0x87c590]` → 0x7db039 `mov al,[ecx+eax*2]` → 0x7db03c `and eax,4`）；0x87c79c 静态值=1，方向确为 0x7db016 `cmp dword ptr [0x87c79c],1` + 0x7db01f `jle 0x7db030`。注：`and eax,4` 测试的是"该字符是否数字"（C 库 _ctype 位），`cmp [0x87c79c],1 / jle` 才是选择分支（≤1 走表查，>1 走 0x7d1311）| `python3 _r224_r17/audit_ds/r224_audit_ds.py`（[C11]段）

C12 = TRUE | E8 → 0x7d461e 全 .text 仅 2 处：0x7cbc50、0x7daa28；两处均不在 0x7daf28 体内。0x7d461e span=[0x7d461e,0x7d468c)，与 62 站点区间 [0x7d617c,0x7d6ada] 无重叠。反向：E8 → 0x7daf28 的 62 站点无一落入 0x7d461e 体内。0x7daf28 体内对 0x7d461e 的调用=0 | `python3 _r224_r17/audit_ds/r224_audit_ds.py`（[C12]段）

C13 = TRUE | insns=[264,275,259]、rets=[[0x7cfb12],[0x7cfe1b],[0x7d02bd]] 全部命中。跨三函数体（含 CFG 未覆盖部分补扫）间接寄存器型 `call dword ptr [slot]` 恰 1 处：0x7cfaac → slot 0x7e127c = KERNEL32.dll!HeapFree。三函数其余调用：0x7cf7e8 有 2 处 `call edi`（寄存器间接，0x7cfa3f/0x7cfa9a）+ 1 处 rel32（0x7cfad6→0x7ca090）；0x7cfb13 有 2 处 rel32（0x7cfbdf→0x7cfe1c、0x7cfbee→0x7cfecd）；0x7cffc8 的 span 内 0 个 call。附带更正：0x7cfe1c 是一个**独立函数入口**（0x7ca650 之外的另一个 by-entropy 独立体，insns=53/bytes=177/ret=0x7cfecc），被 0x7cfb13 在 0x7cfbdf 以 rel32 调用 | `python3 _r224_r17/audit_ds/r224_audit_ds_v2.py`（[C13]段）+ `_v4.py`（[C13] 探针段）

C14 = TRUE | 按"4 字节对齐 dword 引用"口径实测：0x7cf7e8 体内 20 个、0x7cfb13 体内 7 个、0x7cffc8 体内 0 个，合计 27。CFG 覆盖数与 span 线性扫描数完全一致（811/811、777/777、758/758，gap=0），故此三函数上 CFG 法无遗漏。槽位分布：0x7cf7e8 命中 0xb78b88/8c/90/94/98/9c 六槽（0xb78b90 独占 10 处）；0x7cfb13 命中 0xb78b88/8c/90/94/98 五槽 | `python3 _r224_r17/audit_ds/r224_audit_ds_v4.py`（[C14]段）

================================================================================
主会话可能漏掉的增量（3 条）
================================================================================
I1. 两个"状态字"是**状态机分派器的缓存**，不是布尔标志：0xb7859c / 0xb78598 只在 0/1/2 之间流转（0x7dc602→0x7dc636 和 0x7dc4ef→0x7dc523），state==0 时才做 GetLocaleInfoW→GetLocaleInfoA 双探测并把 2/1 写回；state==1/2 各走一条已确定的转换路径。把 C9 读成"宽臂直接返回 / ANSI 臂转换"会直接丢掉这条三态结构，并掩盖"首个 IAT 槽两函数都是 GetLocaleInfoW"这一事实。

I2. 62 个站点里有 47 个的第 1 实参是**寄存器**（ebx 44 / ebp 3），其中 0x7d6624 把 ebp 复用成常量 1 用了三次：0x7d6645 `push 1; pop ebp` 之后 0x7d6647 存的是函数帧基址寄存器，整段没有一处 `[ebp-…]` 帧访问（实测该函数体内 `[ebp` 命中=0）。任何"后 4 条 push 取立即数"的抽取脚本都会在这 5 个站点（0x7d6649/0x7d6659/0x7d6669 + 0x7d617c/0x7d61e2）上静默给出错误实参，必须先做栈模拟。

I3. 0x7daf28 是**4 参**函数（帧引用只到 [ebp+0x14]，无 [ebp+0x18]），且第 4 参是被写出的指针：0x7dafba `mov ecx,[ebp+0x14]` → 0x7dafbd `mov [ecx],eax`；0x7db010 `mov edi,[ebp+0x14]` → 0x7db013 `and byte ptr [edi],0` 清零。调用点的栈清理量可交叉验证 4 参：0x7d6146 每批 4 个站点后 `add esp,0x40`（64/4 = 16 B = 4 参）共 10 批，末批 3 站点 `add esp,0x30`（48/3 = 16 B）；0x7d68fb 同样 0x40/4 与 0x30/3；0x7d6aa2 单站点 `add esp,0x10` = 16 B。若把它记成 5 参，调用点栈平衡会全部错位。而它转调的两个 wrapper 确为 5 参（帧引用到 [ebp+0x18]），多出的 3 个实参由 0x7daf28 自己补（缓冲区、长度、wide 标志）。

================================================================================
最可能被误读的口径（3 条）
================================================================================
M1. "唯一 ret"必须区分**CFG 唯一 ret** 与 **span 线性唯一 ret**。0x7dc5dc / 0x7dc4c9 的 span 内各有 2 个 ret（CFG 外那个是 SEH filter 位 `push 1;pop eax;ret`），而 0x7daf28 的 span 内只有 1 个。同一个数字"1 ret"在两处是不同口径得出的，混用会让 C2 与 C1 看起来同构，实则不同。

M2. "体内有 N 处 SEH 尾"里的"体内"要按**字节 span** 还是**CFG 覆盖**定义。按 span，handler filter 与 handler 主体（0x7dc69f/0x7dc586 起的 6 条指令）都在"体内"，但它们没有分支目标、只有 SEH 表指针（0x7fa47c=0x7dc582、0x7fa48c=0x7dc69b）能进入，属编译器对齐产物。按 CFG 则全部在外。两种口径差 11 字节 / 6 条指令，恰好就是 C2 里争议的那一段。

M3. "dword 引用数"必须说明是**操作数位移**还是**原始字节命中**。0xb78b80..0xb78bb0 区间若用裸字节搜索，全 .text 有 182 处 4 字节对齐命中和 162 处非对齐命中（这些是立即数/其他数据巧合，绝大多数不是该槽的访问）；按反汇编操作数位移计，三函数体内合计 27、全镜像口径完全不同。C14 的 20/7/0 只有在"操作数位移 + 4 字节对齐"口径下可复现，裸字节扫描会给出数量级不同的答案。

================================================================================
最小复现命令（每条独立可跑）
================================================================================
R0 镜像校验      : sha256sum ra2bench/gamemd.exe
R1 C1/C2/C3/C7/C8/C11/C12 : timeout 300 python3 _r224_r17/audit_ds/r224_audit_ds.py
R2 C5/C6/C9/C13 : timeout 300 python3 _r224_r17/audit_ds/r224_audit_ds_v2.py
R3 C2/C6/C9/C10 : timeout 300 python3 _r224_r17/audit_ds/r224_audit_ds_v3.py
R4 C4/C6/C7/C13/C14/X : timeout 300 python3 _r224_r17/audit_ds/r224_audit_ds_v4.py
R5 CFG/span 覆盖率（C1/C2/C14 的判定核心）:
   timeout 120 python3 -c "import sys;sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17');import lib_r220 as L
for e in (0x7daf28,0x7dc5dc,0x7dc4c9):
 ins=L.cfg(e);end=max(i.address+i.size for i in ins);cov=sum(i.size for i in ins)
 print('%#x insns=%d span=%d covered=%d gap=%d'%(e,len(ins),end-e,cov,end-e-cov))"

================================================================================
建议（不改任何主文档）
================================================================================
S1. C6 请拆成两条断言：C6a「立即数站点 8 个值 0 / 7 个值 1」= TRUE；C6b「全部 62 站点第 1 实参 ∈ {0,1}」需先解析寄存器来源，解析后为 53/9（不是 8）——按现文字 C6 应记为 FALSE 或改写。
S2. C9 请改写为按状态机描述（state 0/1/2 + 首个 IAT 槽统一 GetLocaleInfoW），否则"哪条臂直接返回"会持续引发返工。
S3. C10 的"统一尾"改为"4 份独立复制的尾 + 共享 dst 参数 mov eax,[ebp+8]"，并补记 0x7d0a7c 的 [ecx*4+0x7d0afc] 分派点。
S4. C8 订正 0x7dc4c9 的首槽为 0x7e1338，并把写/读位次写清（前读后写）。
S5. C2 的括号说明改为"CFG 外 SEH filter 与 handler 主体，共 11 字节/6 条指令"，避免"体内"歧义。
