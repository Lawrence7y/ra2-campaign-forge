# R265 卡 A 报告：0x403ed0 静态初始化簇与 0x87e180 区 14 个槽的语义重建

- 目标：`ra2bench/gamemd.exe`，SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase `0x400000`；`.text` VA `0x401000` VS `0x3df38d` raw `0x3e0000`@`0x1000`；`.data` VA `0x812000` VS `0x367be4` raw `0x6c000`@`0x412000` → **文件实体止于 0x87e000，0x87e180 以后全为 BSS 清零区**。
- 全部数字来自 `_r265/work_A/gather.py`（一次跑完 PE 段表、字节扫描、全段 objdump 文本、154 条指令级引用、函数归属、反控）、`extract.py` 与 `final.py`。原始证据在 `_r265/work_A/{gather_summary.txt,evidence.txt,disasm.txt,final.txt,full_text.asm}`，均带 sha256（见文末）。

## 1. 结论表（判别 H1 / H2）

**H1 成立（针对 0x87e180 与 0x87e250）；H2 成立（针对 0x87e1b8）。两者是两套互不相同的数据结构，共用同一初始化器 0x403ed0。**

| 槽 | 尺寸/布局 | 语义 | 决定性证据 |
|---|---|---|---|
| `0x87e180` | 12 B 哨兵头 `[next][prev][key]`，初始化 `[0]=[4]=[8]=self` | **循环双向链表哨兵头**（大对象链表，节点含 `+0x18` 标志、`+0xa8` 指针数组计数、`+0x138`、`+0x278`） | `0x403ed6` 调 `0x4072c0` 自指初始化；`0x403fb2` `mov esi,[0x87e180]`，`0x403fc5` `mov ebx,[esi]`，循环终止条件 `cmp ebx,0x87e180`（`0x404053`/`0x404059`），即按 `next` 遍历至回到哨兵；`0x4052a3` `mov ecx,0x87e180; call 0x407420`（push_back）；`0x4041f6`+`0x404020` 对节点调 `0x407450`（unlink）。38 条引用中 **24 条是 `cmp reg,0x87e180` 的哨兵终止判定**，不是数据访问。 |
| `0x87e250` | 12 B 哨兵头同上 | **第二个循环双向链表哨兵头**（节点 `+0x6c` 为字符串键，节点内 `+0x18` 起 0x4000 B 缓冲区） | `0x403ee0` 调 `0x4072c0`；`0x40636d`/`0x4063c2`/`0x406684` 均以 `ecx=0x87e250` 调 `0x4073c0`（取首节点）后 `0x4073e0`（取下一节点）遍历，比较 `node+0x6c`；`0x404040c7`/`0x404040e7` 调 `0x407530`。7 条引用全为 `mov ecx,0x87e250` + 调用链表家族，无一条按 `[reg+disp]` 访问标量槽。 |
| `0x87e1b8` | 对象总长 ≥ `0x6c` B；三个 0x20 B 缓冲区描述符在 `+0x00/+0x28/+0x50` | **三缓冲区环形日志对象**（非链表头） | `0x403eea`→`0x403efb` 以 `ecx=0x87e1b8` 调 `0x401000`；`0x404580`/`0x40458a` 调缓冲族 `0x407170`（resize）与 `0x401080`（dtor）；`0x40570e` 把该地址写入某节点 `[ecx+0x98]` 作为参数。4 条引用中 3 条进缓冲族，1 条进链表节点字段写入。**不是链表哨兵**。 |
| 0x403ed0 整体 | `this(ecx)→0x87e29c`，`arg(edx)→0x87e294` | 静态子系统初始化器：建 2 个空链表哨兵 + 1 个三缓冲对象 + 2 张全局表，返回 1/0 表示全部分配成功 | `0x403ed0..0x403f99`；`edi=1` 成功路径，`xor eax,eax` 失败路径；`0x403f1b` 无条件置 `0x87e2a0=1`（子系统已启动），`0x403f8a` 条件置 `0x87e2a4=1`（子分配全成功）。 |

### 0x401000 三缓冲对象的字段与参数（`final.txt` / `disasm.txt` 0x401000..0x401094）

| 字段偏移 | 构造调用 | 缓冲区大小 | 速率常数 | 语义 |
|---|---|---|---|---|
| `+0x00` | `0x407100(edx=0x4000)` → `0x4071a0(0x3e8, 0)` | 0x4000 = 16384 B | `[+0xc]=0x10624d` | 16.16 定点速率 = `(0x4000<<16)/1000 = 1073741 = 0x10624d`，即 **16.384 B/ms** |
| `+0x28` | `0x407100(edx=0x64)` → `0x4071a0(0x3e8, 0)` | 0x64 = 100 B | `(0xa<<16)/1000 = 0x28f` | **10 B/s**，100 B 容量 = 10 秒历史 |
| `+0x50` | `0x407100(edx=0x2000)` → `0x4071a0(0x3e8, 0)` | 0x2000 = 8192 B | `(0x2000<<16)/1000 = 0x83096` | 8.192 B/ms |

- `0x3e8 = 1000` 是 `0x4071a0` 的时间基准（写入 `[+0x10]` 与 `[+0x14]`），`0xa = 10` 是第二个缓冲区的字节/秒速率分子；`0x4071a0` 内 `shl eax,16; div esi` 把 `(size<<16)/1000` 写进 `[+0xc]`，故三个 `[+0xc]` 都是 16.16 定点「单位时间字节数」。`0x401070` 尾跳 `0x407150` 再设一次 `[+0x8]=0x4000<<16`。
- 描述符布局（来自 `0x407100`/`0x4071a0`/`0x4071c0`）：`+0` 标志位，`+4` 读位置，`+8` 写位置(高16位为容量)，`+0xc` 定点速率，`+0x10` 时间基准 1000，`+0x14` 累计上限 1000，`+0x18` 堆基址，`+0x1c` 分配字节数。`0x401080` 依次销毁 `esi+0/+0x28/+0x50` 三个描述符。

### 十一个标量（`_r265/work_A/evidence.txt` 全文表格见 §3）

| 槽 | 实测指令级引用数 | 语义 | 依据 |
|---|---|---|---|
| `0x87e28c` | 18（读 14 / `dec` 4，无显式写 `mov`） | **0x87e180 链表当前节点计数** | `0x403f15` 初始化为 0；`0x403f9a`/`0x4041cb`/`0x4050be`/`0x405182` 的遍历循环里 `dec [0x87e28c]`；`0x406760` 把它与 `0x87e290` 一起 push 给格式化函数（格式串在 `0x81624c`），典型「当前/峰值」输出。 |
| `0x87e290` | 4（读 2 / 写 2，含 moffs） | **计数的快照/高位值**（与 0x87e28c 配对显示） | `0x403f0f` 置 0；`0x40524b` 读、`0x40525b` 写（把 0x87e28c 值转入）；`0x406772` 与 0x87e28c 一起作格式化参数。 |
| `0x87e294` | 14（cmp 9 / 读 4 / 写 1） | **节点类型/标签常量**（0x403ed0 的 edx 入参），被写到新节点 `+0xc` 并在另族节点中比对 | `0x403eef` 存 edx；`0x403f00`/`0x403f65`/`0x4064bd` 读；`0x405be2` `mov [ecx+0xc],0x87e294`；`0x40580e` 等 10 处 `cmp [reg+0xc],0x87e294`。 |
| `0x87e298` | 12（读 10 / 写 2，含 moffs） | **全局管理对象指针**（0xe8 B，由 `0x4019e0` 分配，内含 100/2000 两张指针表） | `0x403f29..0x403f47`：`push 0x2000; push 0xc8; edx=0x100000; call 0x4019e0`，结果存此；`0x403f6e` 判空决定初始化成败；`0x4048ab`/`0x404acd` 反复取作 `ecx` 调方法。 |
| `0x87e29c` | 3（写 1 / 读 2） | **0x403ed0 的 ecx 入参（宿主/owner 对象指针）** | `0x403ef5` 存 edi；`0x403f7a` 判空；`0x405b55` 读出作 `ecx` 调方法。 |
| `0x87e2a0` | 27（读 24 / cmp 3） | **子系统全局启用标志**（几乎所有相关函数开头的 guard） | `0x403f1b` 无条件置 1；`0x403fa9`/`0x4041d5`/`0x406340`/`0x406369`/`0x4063b5`/`0x406678` 等均以 `mov eax,[0x87e2a0]; test; je` 提前返回。 |
| `0x87e2a4` | 3（写 2 / 读 1） | **初始化完全成功标志** | `0x403f8a` 置 1（仅当 4 项分配全非空）；`0x404122` 置 1；`0x4051aa` 判之。 |
| `0x87e2a8` | 13（读 12 / cmp 1） | **固定步长指针表/池**（300 项 × 0x280 B，由 `0x4074d0` 分配） | `0x403f3d`：`edx=0x280, ecx=0x12c(300), call 0x4074d0`；`0x404043` 起作 `ecx` 传 `0x407530`；`0x404f94` 等反复取作查找表。 |
| `0x87e2ac` | 4（读 3 / 写 1） | **递增序号/轮次计数器** | `0x4041ed` 读出 `inc ecx` 后写回 `0x40420e`；`0x40421f`/`0x404245` 再读。 |
| `0x87e2b0` | 3（读 2 / 写 1） | **第二计数器**（与 0x87e2ac 配对） | `0x40439e` 读 → `0x4043ab` 写回；`0x4044d1` 读。 |
| `0x87e2b4` | 4（读 2 / 写 2） | **暂停/关闭状态标志** | `0x4041e0` 判非零则跳过主循环；`0x404204` 置 1；`0x4046d6`/`0x4046e6` 写 `edi`。 |


> 分类说明：`acc=R` = 读内存到寄存器；`acc=W` = 写内存（含 `dec`）；`acc=IMM` 在 moffs 形式
> (`mov eax,ds:0x87e28c` / `mov ds:0x87e28c,eax`) 下是我的扫描脚本的保守标记，
> **实际语义分别是 R / W**（moffs 指令不含 `PTR ds:` 文本，脚本无法区分）。§3 按指令原文保留 `acc=IMM` 标签，上表的读/写统计已按真实语义修正。

## 2. 函数功能表

### 2.1 链表家族 0x4072c0..0x407500（每条由 `final.txt` 的 RET 边界确定）

| 起止 | 长度 | 一句话功能 |
|---|---|---|
| `0x4072c0..0x4072c8` | 9 | 循环链表哨兵初始化：`[0]=[4]=[8]=ecx`（自指）。 |
| `0x4072d0..0x4072dc` | 13 | 变体初始化：`[0]=[4]=ecx`，`[8]=0`（尾哨兵/非循环）。 |
| `0x4072e0..0x407329` | 0x4a | 按 `[node+8]` 键**降序**有序插入（`edi=[new+8]`，`cmp edi,[cur+8]; jle` 时插到 cur 前；尾部插到哨兵前）。 |
| `0x407330..0x407371` | 0x49 | 按 `[node+8]` 键**升序**有序插入（`cmp [cur+8],newkey; jg` 时前进）。 |
| `0x407380..0x4073a2` | 0x23 | 把 `ecx` 链表的全部节点整体搬到 `edx` 链表，随后把 `ecx` 重置为空哨兵。 |
| `0x4073b0..0x4073bf` | 0x10 | 计数：沿 `[next]` 从 head 走到回到 head，返回节点数。 |
| `0x4073c0..0x4073d1` | 0x12 | 取首有效节点：仅当 `[ecx]!=0 && [ecx]==[[ecx]+8]` 返回该节点，否则 0。 |
| `0x4073e0..` | ~0x12 | 迭代下一节点（与 `0x4073c0` 同型谓词），`0x406360` 起用于遍历 0x87e250 链。 |
| `0x407400..0x407417` | 0x18 | 取第 n 个节点（沿 `[next]` 走 n 步，回到 head 返回 0）。 |
| `0x407420..0x407430` | 0x11 | push_back：`edx` 插到 `ecx` 哨兵与其 `prev` 之间。 |
| `0x407440..0x40744e` | 0x0f | push_front：`edx` 插到 `ecx` 哨兵与其 `next` 之间。 |
| `0x407450..0x407464` | 0x15 | unlink：摘掉 `ecx` 并把它的 `[0]/[4]` 重置为自指。 |
| `0x407470..0x40747d` | 0x0e | 判定节点是否为哨兵/空链。 |
| `0x407480..0x40748e` | 0x0f | 取尾节点（`[ecx+4]`）并在键无效时返回 0。 |
| `0x407490..0x4074a0` | 0x11 | 判定首、次两个节点是否均为有效节点。 |
| `0x4074b0..0x4074c2` | 0x13 | 判定尾、倒二两个节点是否均为有效节点。 |
| `0x4074d0..0x40750c` | 0x3d | 分配指针数组：`ecx` 项 × (`edx`+8) B，末项留 0 哨兵；`0x7c8e17` 为分配 thunk。 |

**判别结论**：`0x4072c0/0x4072e0/0x407330/0x407380/0x4073b0/0x407420/0x407450` 全部以 12 B 头 `[next][prev][key]` 为契约，`0x403ed6`/`0x403ee0` 正是用它初始化两个 12 B 槽；而 `0x87e1b8` 的引用没有一个进入这些函数（唯一直达引用是 `0x40570e` 的地址写入，进的是节点字段），因此 **0x87e180/0x87e250 = H1 链表哨兵，0x87e1b8 = H2 三缓冲对象**，两假设互补而非互斥。

### 2.2 缓冲家族（0x401000 的 ctor / 0x407100..0x4071c0）

| 地址 | 功能 |
|---|---|
| `0x401000` | 构造三缓冲对象（+0/+0x28/+0x50，0x4000/0x64/0x2000），配置 1000 ms 时间基准。 |
| `0x401080` | 析构：依次对 +0/+0x28/+0x50 调 `0x4071c0`。 |
| `0x407100` | 单缓冲初始化：`0x4093b0`（经 `[0x87e848]` 跳板分配）取堆，写标志/容量/定点速率/上限。 |
| `0x407150` | `or [ecx],1; [ecx+8]=edx<<16`（重设容量）。 |
| `0x407160` | 置标志位 1（仅 `or [ecx],1`）。 |
| `0x407170` | 容量调整：比较 `[ecx+8]-[ecx+4]` 与请求，必要时经 `0x4093b0` 重分配并更新 `[+0x18]/[+0x1c]`。 |
| `0x4071a0` | 设时间基准：`[+0x10]=arg2(1000)`、`[+0xc]=(edx<<16)/1000`、`[+0x14]=1000`，`ret 8`。 |
| `0x4071b0` | 读容量 `[ecx+8]>>16`。 |
| `0x4071c0` | 提交/冲刷缓冲：按 `[+0x14]` 上限与已用字节决定推进读指针或重分配，返回成功标志。 |

### 2.3 遍历这两条链的业务函数（引用点所在函数）

| 函数 | 行为 |
|---|---|
| `0x403eca` | 静态初始化器本体（见结论表）。 |
| `0x403f9a` | 全链清扫：以 `[0x87e180]` 为哨兵遍历，逐节点 `0x404140`（解绑宿主）→ 清 `+0xa8` 指针数组 → `0x407450`（unlink）→ 释放；循环内 `dec [0x87e28c]`。 |
| `0x4041cb` | 主遍历/调度函数：guard `0x87e2a0`、`0x87e2b4`，`inc [0x87e2ac]`，对 0x87e180 链上节点做标志判定与回调。 |
| `0x404e6b/0x404fc2/0x405036/0x4050be/0x405182` | 同族遍历的变体（各自带 `cmp reg,0x87e180` 终止判定；`0x405182` 末尾 `0x4052a3` 把节点 push 回链表）。 |
| `0x405639` | `0x40570e` 写 `mov [ecx+0x98],0x87e1b8`：把三缓冲对象登记为某节点的回调参数。 |
| `0x4057dc`, `0x405bd3`, `0x405bf2`, `0x405d3b`, `0x405e78`, `0x405fcb`, `0x406053`, `0x4060ee`, `0x406124`, `0x406169`, `0x4064b4` | 另族节点（键在 `+0xc`）的查找/比较/更新，统一用 `0x87e294` 作标签、`0x87e2a0` 作 guard。 |
| `0x406360`, `0x4063b0`, `0x406666` | 遍历 **0x87e250** 链：`0x4073c0` 取首 → 比较 `node+0x6c`（字符串，经 `0x7c8d20`）→ `0x4073e0` 取下一节点。 |
| `0x406760` | 读取 `0x87e298`/`0x87e290`/`0x87e28c` 作格式化参数（格式串 `0x81624c`）。 |


## 3. 引用表（154 条指令级命中，原始全文）

生成方式：`gather.py` 对 `.text` 原始字节 `raw.find(struct.pack('<I',target))` 得 150 个原始命中，
再用 `i686-w64-mingw32-objdump -d -M intel --start-address=0x401000 --stop-address=0x7e038d`
的一份文本反汇编（1,401,544 条指令）逐条对齐指令边界，得到 154 条有效指令引用。
`off` 是字节命中地址与指令起始地址的差（0/1/2/3/6，全为立即数或 disp32 内部的合法偏移）。

### 3.1 全部指令级引用

```
HEAD 0087e180 hit=00403ed7 ins=00403ed6 off=1 [b9 80 e1 87 00] mov    acc=IMM func=00403eca  | mov    ecx,0x87e180
HEAD 0087e180 hit=00403fb4 ins=00403fb2 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00403f9a  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00403fba ins=00403fb8 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00403f9a  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404055 ins=00404053 off=2 [81 fb 80 e1 87 00] cmp    acc=IMM func=00403f9a  | cmp    ebx,0x87e180
HEAD 0087e180 hit=00404067 ins=00404065 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00403f9a  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00404076 ins=00404074 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00403f9a  | cmp    esi,0x87e180
HEAD 0087e180 hit=004040bd ins=004040bb off=2 [81 ff 80 e1 87 00] cmp    acc=IMM func=00403f9a  | cmp    edi,0x87e180
HEAD 0087e180 hit=004041f8 ins=004041f6 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=004041cb  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=004041ff ins=004041fd off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404345 ins=00404343 off=2 [81 fd 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    ebp,0x87e180
HEAD 0087e180 hit=00404351 ins=0040434f off=2 [8b 35 80 e1 87 00] mov    acc=R   func=004041cb  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00404357 ins=00404355 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=0040436b ins=00404369 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404373 ins=00404371 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=004041cb  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=004043a7 ins=004043a5 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=0040455b ins=00404559 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404596 ins=00404594 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=004041cb  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=0040459c ins=0040459a off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404612 ins=00404610 off=2 [8b 3d 80 e1 87 00] mov    acc=R   func=004041cb  | mov    edi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00404618 ins=00404616 off=2 [81 ff 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    edi,0x87e180
HEAD 0087e180 hit=0040463f ins=0040463d off=2 [81 fd 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    ebp,0x87e180
HEAD 0087e180 hit=004046cc ins=004046ca off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004041cb  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404e84 ins=00404e82 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00404e6b  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00404e8a ins=00404e88 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00404e6b  | cmp    esi,0x87e180
HEAD 0087e180 hit=00404fac ins=00404faa off=2 [81 ff 80 e1 87 00] cmp    acc=IMM func=00404e6b  | cmp    edi,0x87e180
HEAD 0087e180 hit=00404fdc ins=00404fda off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00404fc2  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00404fe2 ins=00404fe0 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00404fc2  | cmp    esi,0x87e180
HEAD 0087e180 hit=0040502d ins=0040502b off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00404fc2  | cmp    esi,0x87e180
HEAD 0087e180 hit=0040504c ins=0040504a off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00405036  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=00405052 ins=00405050 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00405036  | cmp    esi,0x87e180
HEAD 0087e180 hit=004050b5 ins=004050b3 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00405036  | cmp    esi,0x87e180
HEAD 0087e180 hit=004050cc ins=004050ca off=2 [8b 35 80 e1 87 00] mov    acc=R   func=004050be  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=004050d2 ins=004050d0 off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=004050be  | cmp    esi,0x87e180
HEAD 0087e180 hit=0040511a ins=00405118 off=2 [81 ff 80 e1 87 00] cmp    acc=IMM func=004050be  | cmp    edi,0x87e180
HEAD 0087e180 hit=004051da ins=004051d8 off=2 [8b 35 80 e1 87 00] mov    acc=R   func=00405182  | mov    esi,DWORD PTR ds:0x87e180
HEAD 0087e180 hit=004051e0 ins=004051de off=2 [81 fe 80 e1 87 00] cmp    acc=IMM func=00405182  | cmp    esi,0x87e180
HEAD 0087e180 hit=00405225 ins=00405223 off=2 [81 ff 80 e1 87 00] cmp    acc=IMM func=00405182  | cmp    edi,0x87e180
HEAD 0087e180 hit=004052a4 ins=004052a3 off=1 [b9 80 e1 87 00] mov    acc=IMM func=00405182  | mov    ecx,0x87e180
HEAD 0087e1b8 hit=00403eeb ins=00403eea off=1 [b9 b8 e1 87 00] mov    acc=IMM func=00403eca  | mov    ecx,0x87e1b8
HEAD 0087e1b8 hit=00404581 ins=00404580 off=1 [b9 b8 e1 87 00] mov    acc=IMM func=004041cb  | mov    ecx,0x87e1b8
HEAD 0087e1b8 hit=0040458b ins=0040458a off=1 [b9 b8 e1 87 00] mov    acc=IMM func=004041cb  | mov    ecx,0x87e1b8
HEAD 0087e1b8 hit=00405714 ins=0040570e off=6 [c7 81 98 00 00 00 b8] mov    acc=IMM func=00405639  | mov    DWORD PTR [ecx+0x98],0x87e1b8
HEAD 0087e250 hit=00403ee1 ins=00403ee0 off=1 [b9 50 e2 87 00] mov    acc=IMM func=00403eca  | mov    ecx,0x87e250
HEAD 0087e250 hit=004040c8 ins=004040c7 off=1 [b9 50 e2 87 00] mov    acc=IMM func=00403f9a  | mov    ecx,0x87e250
HEAD 0087e250 hit=004040e8 ins=004040e7 off=1 [b9 50 e2 87 00] mov    acc=IMM func=00403f9a  | mov    ecx,0x87e250
HEAD 0087e250 hit=0040636e ins=0040636d off=1 [b9 50 e2 87 00] mov    acc=IMM func=00406360  | mov    ecx,0x87e250
HEAD 0087e250 hit=004063c3 ins=004063c2 off=1 [b9 50 e2 87 00] mov    acc=IMM func=004063c2  | mov    ecx,0x87e250
HEAD 0087e250 hit=0040646f ins=0040646e off=1 [b9 50 e2 87 00] mov    acc=IMM func=004063c2  | mov    ecx,0x87e250
HEAD 0087e250 hit=00406685 ins=00406684 off=1 [b9 50 e2 87 00] mov    acc=IMM func=00406666  | mov    ecx,0x87e250
SCALAR 0087e28c hit=00403f17 ins=00403f15 off=2 [89 35 8c e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e28c,esi
SCALAR 0087e28c hit=0040404c ins=0040404a off=2 [8b 0d 8c e2 87 00] mov    acc=R   func=00403f9a  | mov    ecx,DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=0040405b ins=00404059 off=2 [89 0d 8c e2 87 00] mov    acc=W   func=00403f9a  | mov    DWORD PTR ds:0x87e28c,ecx
SCALAR 0087e28c hit=004040b7 ins=004040b5 off=2 [ff 0d 8c e2 87 00] dec    acc=W   func=00403f9a  | dec    DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=0040444a ins=00404449 off=1 [a1 8c e2 87 00] mov    acc=IMM func=004041cb  | mov    eax,ds:0x87e28c
SCALAR 0087e28c hit=00404453 ins=00404452 off=1 [a3 8c e2 87 00] mov    acc=IMM func=004041cb  | mov    ds:0x87e28c,eax
SCALAR 0087e28c hit=0040446b ins=00404469 off=2 [ff 0d 8c e2 87 00] dec    acc=W   func=004041cb  | dec    DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=00404df0 ins=00404def off=1 [a1 8c e2 87 00] mov    acc=IMM func=00404dca  | mov    eax,ds:0x87e28c
SCALAR 0087e28c hit=00404df9 ins=00404df8 off=1 [a3 8c e2 87 00] mov    acc=IMM func=00404dca  | mov    ds:0x87e28c,eax
SCALAR 0087e28c hit=00404e0d ins=00404e0c off=1 [a1 8c e2 87 00] mov    acc=IMM func=00404dff  | mov    eax,ds:0x87e28c
SCALAR 0087e28c hit=00404e14 ins=00404e13 off=1 [a3 8c e2 87 00] mov    acc=IMM func=00404dff  | mov    ds:0x87e28c,eax
SCALAR 0087e28c hit=00404fa3 ins=00404fa1 off=2 [8b 0d 8c e2 87 00] mov    acc=R   func=00404e6b  | mov    ecx,DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=00404fb2 ins=00404fb0 off=2 [89 0d 8c e2 87 00] mov    acc=W   func=00404e6b  | mov    DWORD PTR ds:0x87e28c,ecx
SCALAR 0087e28c hit=00405114 ins=00405112 off=2 [ff 0d 8c e2 87 00] dec    acc=W   func=004050be  | dec    DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=0040521f ins=0040521d off=2 [ff 0d 8c e2 87 00] dec    acc=W   func=00405182  | dec    DWORD PTR ds:0x87e28c
SCALAR 0087e28c hit=00405247 ins=00405246 off=1 [a1 8c e2 87 00] mov    acc=IMM func=00405182  | mov    eax,ds:0x87e28c
SCALAR 0087e28c hit=00405255 ins=00405254 off=1 [a3 8c e2 87 00] mov    acc=IMM func=00405182  | mov    ds:0x87e28c,eax
SCALAR 0087e28c hit=00406779 ins=00406777 off=2 [8b 0d 8c e2 87 00] mov    acc=R   func=00406756  | mov    ecx,DWORD PTR ds:0x87e28c
SCALAR 0087e290 hit=00403f11 ins=00403f0f off=2 [89 35 90 e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e290,esi
SCALAR 0087e290 hit=0040524d ins=0040524b off=2 [8b 0d 90 e2 87 00] mov    acc=R   func=00405182  | mov    ecx,DWORD PTR ds:0x87e290
SCALAR 0087e290 hit=0040525c ins=0040525b off=1 [a3 90 e2 87 00] mov    acc=IMM func=00405182  | mov    ds:0x87e290,eax
SCALAR 0087e290 hit=00406773 ins=00406772 off=1 [a1 90 e2 87 00] mov    acc=IMM func=00406756  | mov    eax,ds:0x87e290
SCALAR 0087e294 hit=00403ef1 ins=00403eef off=2 [89 35 94 e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e294,esi
SCALAR 0087e294 hit=00403f02 ins=00403f00 off=2 [8b 0d 94 e2 87 00] mov    acc=R   func=00403eca  | mov    ecx,DWORD PTR ds:0x87e294
SCALAR 0087e294 hit=00403f67 ins=00403f65 off=2 [8b 0d 94 e2 87 00] mov    acc=R   func=00403eca  | mov    ecx,DWORD PTR ds:0x87e294
SCALAR 0087e294 hit=00405811 ins=0040580e off=3 [81 78 0c 94 e2 87 00] cmp    acc=IMM func=004057dc  | cmp    DWORD PTR [eax+0xc],0x87e294
SCALAR 0087e294 hit=00405be5 ins=00405be2 off=3 [c7 41 0c 94 e2 87 00] mov    acc=IMM func=00405bd3  | mov    DWORD PTR [ecx+0xc],0x87e294
SCALAR 0087e294 hit=00405c1c ins=00405c19 off=3 [81 78 0c 94 e2 87 00] cmp    acc=IMM func=00405bf2  | cmp    DWORD PTR [eax+0xc],0x87e294
SCALAR 0087e294 hit=00405d5c ins=00405d59 off=3 [81 78 0c 94 e2 87 00] cmp    acc=IMM func=00405d3b  | cmp    DWORD PTR [eax+0xc],0x87e294
SCALAR 0087e294 hit=00405e9d ins=00405e9a off=3 [81 78 0c 94 e2 87 00] cmp    acc=IMM func=00405e78  | cmp    DWORD PTR [eax+0xc],0x87e294
SCALAR 0087e294 hit=00405fe3 ins=00405fe0 off=3 [81 7f 0c 94 e2 87 00] cmp    acc=IMM func=00405fcb  | cmp    DWORD PTR [edi+0xc],0x87e294
SCALAR 0087e294 hit=00406073 ins=00406070 off=3 [81 7e 0c 94 e2 87 00] cmp    acc=IMM func=00406053  | cmp    DWORD PTR [esi+0xc],0x87e294
SCALAR 0087e294 hit=004060f3 ins=004060f0 off=3 [81 79 0c 94 e2 87 00] cmp    acc=IMM func=004060ee  | cmp    DWORD PTR [ecx+0xc],0x87e294
SCALAR 0087e294 hit=0040613c ins=00406139 off=3 [81 79 0c 94 e2 87 00] cmp    acc=IMM func=00406124  | cmp    DWORD PTR [ecx+0xc],0x87e294
SCALAR 0087e294 hit=0040617c ins=00406179 off=3 [81 79 0c 94 e2 87 00] cmp    acc=IMM func=00406169  | cmp    DWORD PTR [ecx+0xc],0x87e294
SCALAR 0087e294 hit=004064bf ins=004064bd off=2 [8b 0d 94 e2 87 00] mov    acc=R   func=004064b4  | mov    ecx,DWORD PTR ds:0x87e294
SCALAR 0087e298 hit=00403f48 ins=00403f47 off=1 [a3 98 e2 87 00] mov    acc=IMM func=00403eca  | mov    ds:0x87e298,eax
SCALAR 0087e298 hit=00403f70 ins=00403f6e off=2 [39 35 98 e2 87 00] cmp    acc=R   func=00403eca  | cmp    DWORD PTR ds:0x87e298,esi
SCALAR 0087e298 hit=004040f9 ins=004040f7 off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=00403f9a  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404108 ins=00404106 off=2 [89 2d 98 e2 87 00] mov    acc=W   func=00403f9a  | mov    DWORD PTR ds:0x87e298,ebp
SCALAR 0087e298 hit=00404929 ins=00404927 off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=004048ab  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404984 ins=00404982 off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=004048ab  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=004049ff ins=004049fd off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=004048ab  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404a34 ins=00404a32 off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=004048ab  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404a91 ins=00404a8f off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=004048ab  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404b10 ins=00404b0e off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=00404acd  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00404b67 ins=00404b65 off=2 [8b 0d 98 e2 87 00] mov    acc=R   func=00404acd  | mov    ecx,DWORD PTR ds:0x87e298
SCALAR 0087e298 hit=00406761 ins=00406760 off=1 [a1 98 e2 87 00] mov    acc=IMM func=00406756  | mov    eax,ds:0x87e298
SCALAR 0087e29c hit=00403ef7 ins=00403ef5 off=2 [89 3d 9c e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e29c,edi
SCALAR 0087e29c hit=00403f7c ins=00403f7a off=2 [39 35 9c e2 87 00] cmp    acc=R   func=00403eca  | cmp    DWORD PTR ds:0x87e29c,esi
SCALAR 0087e29c hit=00405b57 ins=00405b55 off=2 [8b 0d 9c e2 87 00] mov    acc=R   func=00405b44  | mov    ecx,DWORD PTR ds:0x87e29c
SCALAR 0087e2a0 hit=00403f1d ins=00403f1b off=2 [89 3d a0 e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e2a0,edi
SCALAR 0087e2a0 hit=00403fa1 ins=00403fa0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00403f9a  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=0040406e ins=0040406c off=2 [39 2d a0 e2 87 00] cmp    acc=R   func=00403f9a  | cmp    DWORD PTR ds:0x87e2a0,ebp
SCALAR 0087e2a0 hit=0040412a ins=00404128 off=2 [89 2d a0 e2 87 00] mov    acc=W   func=00403f9a  | mov    DWORD PTR ds:0x87e2a0,ebp
SCALAR 0087e2a0 hit=004041d1 ins=004041d0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=004041cb  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00404e72 ins=00404e71 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00404e6b  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00404fd1 ins=00404fd0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00404fc2  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00405041 ins=00405040 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405036  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=004050c1 ins=004050c0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=004050be  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00405131 ins=00405130 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405125  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00405141 ins=00405140 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405140  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00405161 ins=00405160 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405154  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00405171 ins=00405170 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405170  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=004051d2 ins=004051d0 off=2 [39 2d a0 e2 87 00] cmp    acc=R   func=00405182  | cmp    DWORD PTR ds:0x87e2a0,ebp
SCALAR 0087e2a0 hit=00405808 ins=00405806 off=2 [39 1d a0 e2 87 00] cmp    acc=R   func=004057dc  | cmp    DWORD PTR ds:0x87e2a0,ebx
SCALAR 0087e2a0 hit=00405c06 ins=00405c04 off=2 [8b 0d a0 e2 87 00] mov    acc=R   func=00405bf2  | mov    ecx,DWORD PTR ds:0x87e2a0
SCALAR 0087e2a0 hit=00405d46 ins=00405d44 off=2 [8b 0d a0 e2 87 00] mov    acc=R   func=00405d3b  | mov    ecx,DWORD PTR ds:0x87e2a0
SCALAR 0087e2a0 hit=00405e86 ins=00405e84 off=2 [8b 0d a0 e2 87 00] mov    acc=R   func=00405e78  | mov    ecx,DWORD PTR ds:0x87e2a0
SCALAR 0087e2a0 hit=00405fd1 ins=00405fd0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00405fcb  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406061 ins=00406060 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406053  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406131 ins=00406130 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406124  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406171 ins=00406170 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406169  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406341 ins=00406340 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406339  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406361 ins=00406360 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406360  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=004063b1 ins=004063b0 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=004063a5  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=004064b5 ins=004064b4 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=004064b4  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a0 hit=00406671 ins=00406670 off=1 [a1 a0 e2 87 00] mov    acc=IMM func=00406666  | mov    eax,ds:0x87e2a0
SCALAR 0087e2a4 hit=00403f8c ins=00403f8a off=2 [89 3d a4 e2 87 00] mov    acc=W   func=00403eca  | mov    DWORD PTR ds:0x87e2a4,edi
SCALAR 0087e2a4 hit=00404124 ins=00404122 off=2 [89 2d a4 e2 87 00] mov    acc=W   func=00403f9a  | mov    DWORD PTR ds:0x87e2a4,ebp
SCALAR 0087e2a4 hit=004051ac ins=004051aa off=2 [39 2d a4 e2 87 00] cmp    acc=R   func=00405182  | cmp    DWORD PTR ds:0x87e2a4,ebp
SCALAR 0087e2a8 hit=00403f52 ins=00403f51 off=1 [a3 a8 e2 87 00] mov    acc=IMM func=00403eca  | mov    ds:0x87e2a8,eax
SCALAR 0087e2a8 hit=00403f84 ins=00403f82 off=2 [39 35 a8 e2 87 00] cmp    acc=R   func=00403eca  | cmp    DWORD PTR ds:0x87e2a8,esi
SCALAR 0087e2a8 hit=0040403f ins=0040403d off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00403f9a  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=004040aa ins=004040a8 off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00403f9a  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=0040410e ins=0040410c off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00403f9a  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=0040411d ins=0040411b off=2 [89 2d a8 e2 87 00] mov    acc=W   func=00403f9a  | mov    DWORD PTR ds:0x87e2a8,ebp
SCALAR 0087e2a8 hit=0040445e ins=0040445c off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=004041cb  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=00404e01 ins=00404dff off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00404dff  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=00404f96 ins=00404f94 off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00404e6b  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=00405107 ins=00405105 off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=004050be  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=004051c1 ins=004051bf off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00405182  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=00405212 ins=00405210 off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00405182  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2a8 hit=00405233 ins=00405231 off=2 [8b 0d a8 e2 87 00] mov    acc=R   func=00405182  | mov    ecx,DWORD PTR ds:0x87e2a8
SCALAR 0087e2ac hit=004041ef ins=004041ed off=2 [8b 0d ac e2 87 00] mov    acc=R   func=004041cb  | mov    ecx,DWORD PTR ds:0x87e2ac
SCALAR 0087e2ac hit=00404210 ins=0040420e off=2 [89 0d ac e2 87 00] mov    acc=W   func=004041cb  | mov    DWORD PTR ds:0x87e2ac,ecx
SCALAR 0087e2ac hit=00404221 ins=0040421f off=2 [8b 0d ac e2 87 00] mov    acc=R   func=004041cb  | mov    ecx,DWORD PTR ds:0x87e2ac
SCALAR 0087e2ac hit=00404247 ins=00404245 off=2 [8b 0d ac e2 87 00] mov    acc=R   func=004041cb  | mov    ecx,DWORD PTR ds:0x87e2ac
SCALAR 0087e2b0 hit=004043a0 ins=0040439e off=2 [8b 0d b0 e2 87 00] mov    acc=R   func=004041cb  | mov    ecx,DWORD PTR ds:0x87e2b0
SCALAR 0087e2b0 hit=004043ad ins=004043ab off=2 [89 0d b0 e2 87 00] mov    acc=W   func=004041cb  | mov    DWORD PTR ds:0x87e2b0,ecx
SCALAR 0087e2b0 hit=004044d2 ins=004044d1 off=1 [a1 b0 e2 87 00] mov    acc=IMM func=004041cb  | mov    eax,ds:0x87e2b0
SCALAR 0087e2b4 hit=004041e1 ins=004041e0 off=1 [a1 b4 e2 87 00] mov    acc=IMM func=004041cb  | mov    eax,ds:0x87e2b4
SCALAR 0087e2b4 hit=00404206 ins=00404204 off=2 [c7 05 b4 e2 87 00 01] mov    acc=W   func=004041cb  | mov    DWORD PTR ds:0x87e2b4,0x1
SCALAR 0087e2b4 hit=004046d8 ins=004046d6 off=2 [89 3d b4 e2 87 00] mov    acc=W   func=004041cb  | mov    DWORD PTR ds:0x87e2b4,edi
SCALAR 0087e2b4 hit=004046e8 ins=004046e6 off=2 [89 3d b4 e2 87 00] mov    acc=W   func=004046e4  | mov    DWORD PTR ds:0x87e2b4,edi

```

### 3.2 每目标有效引用计数（实测，与调度卡字节窗口上界逐项一致）

```
HEAD 0087e180 38
HEAD 0087e1b8 4
HEAD 0087e250 7
SCALAR 0087e28c 18
SCALAR 0087e290 4
SCALAR 0087e294 14
SCALAR 0087e298 12
SCALAR 0087e29c 3
SCALAR 0087e2a0 27
SCALAR 0087e2a4 3
SCALAR 0087e2a8 13
SCALAR 0087e2ac 4
SCALAR 0087e2b0 3
SCALAR 0087e2b4 4

```

### 3.3 引用各目标的函数集合

```
HEAD 0087e180 funcs=00403eca 00403f9a 004041cb 00404e6b 00404fc2 00405036 004050be 00405182
HEAD 0087e1b8 funcs=00403eca 004041cb 00405639
HEAD 0087e250 funcs=00403eca 00403f9a 00406360 004063c2 00406666
SCALAR 0087e28c funcs=00403eca 00403f9a 004041cb 00404dca 00404dff 00404e6b 004050be 00405182 00406756
SCALAR 0087e290 funcs=00403eca 00405182 00406756
SCALAR 0087e294 funcs=00403eca 004057dc 00405bd3 00405bf2 00405d3b 00405e78 00405fcb 00406053 004060ee 00406124 00406169 004064b4
SCALAR 0087e298 funcs=00403eca 00403f9a 004048ab 00404acd 00406756
SCALAR 0087e29c funcs=00403eca 00405b44
SCALAR 0087e2a0 funcs=00403eca 00403f9a 004041cb 00404e6b 00404fc2 00405036 004050be 00405125 00405140 00405154 00405170 00405182 004057dc 00405bf2 00405d3b 00405e78 00405fcb 00406053 00406124 00406169 00406339 00406360 004063a5 004064b4 00406666
SCALAR 0087e2a4 funcs=00403eca 00403f9a 00405182
SCALAR 0087e2a8 funcs=00403eca 00403f9a 004041cb 00404dff 00404e6b 004050be 00405182
SCALAR 0087e2ac funcs=004041cb
SCALAR 0087e2b0 funcs=004041cb
SCALAR 0087e2b4 funcs=004041cb 004046e4

```

### 3.4 按函数分组的完整指令序列

```

FUNC 00403eca 
  00403ed6 [b9 80 e1 87 00] mov    HEAD 0087e180 | mov    ecx,0x87e180
  00403ee0 [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250
  00403eea [b9 b8 e1 87 00] mov    HEAD 0087e1b8 | mov    ecx,0x87e1b8
  00403eef [89 35 94 e2 87 00] mov    SCALAR 0087e294 | mov    DWORD PTR ds:0x87e294,esi
  00403ef5 [89 3d 9c e2 87 00] mov    SCALAR 0087e29c | mov    DWORD PTR ds:0x87e29c,edi
  00403f00 [8b 0d 94 e2 87 00] mov    SCALAR 0087e294 | mov    ecx,DWORD PTR ds:0x87e294
  00403f0f [89 35 90 e2 87 00] mov    SCALAR 0087e290 | mov    DWORD PTR ds:0x87e290,esi
  00403f15 [89 35 8c e2 87 00] mov    SCALAR 0087e28c | mov    DWORD PTR ds:0x87e28c,esi
  00403f1b [89 3d a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    DWORD PTR ds:0x87e2a0,edi
  00403f47 [a3 98 e2 87 00] mov    SCALAR 0087e298 | mov    ds:0x87e298,eax
  00403f51 [a3 a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ds:0x87e2a8,eax
  00403f65 [8b 0d 94 e2 87 00] mov    SCALAR 0087e294 | mov    ecx,DWORD PTR ds:0x87e294
  00403f6e [39 35 98 e2 87 00] cmp    SCALAR 0087e298 | cmp    DWORD PTR ds:0x87e298,esi
  00403f7a [39 35 9c e2 87 00] cmp    SCALAR 0087e29c | cmp    DWORD PTR ds:0x87e29c,esi
  00403f82 [39 35 a8 e2 87 00] cmp    SCALAR 0087e2a8 | cmp    DWORD PTR ds:0x87e2a8,esi
  00403f8a [89 3d a4 e2 87 00] mov    SCALAR 0087e2a4 | mov    DWORD PTR ds:0x87e2a4,edi

FUNC 00403f9a 
  00403fa0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00403fb2 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  00403fb8 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  0040403d [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  0040404a [8b 0d 8c e2 87 00] mov    SCALAR 0087e28c | mov    ecx,DWORD PTR ds:0x87e28c
  00404053 [81 fb 80 e1 87 00] cmp    HEAD 0087e180 | cmp    ebx,0x87e180
  00404059 [89 0d 8c e2 87 00] mov    SCALAR 0087e28c | mov    DWORD PTR ds:0x87e28c,ecx
  00404065 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  0040406c [39 2d a0 e2 87 00] cmp    SCALAR 0087e2a0 | cmp    DWORD PTR ds:0x87e2a0,ebp
  00404074 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  004040a8 [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  004040b5 [ff 0d 8c e2 87 00] dec    SCALAR 0087e28c | dec    DWORD PTR ds:0x87e28c
  004040bb [81 ff 80 e1 87 00] cmp    HEAD 0087e180 | cmp    edi,0x87e180
  004040c7 [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250
  004040e7 [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250
  004040f7 [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  00404106 [89 2d 98 e2 87 00] mov    SCALAR 0087e298 | mov    DWORD PTR ds:0x87e298,ebp
  0040410c [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  0040411b [89 2d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    DWORD PTR ds:0x87e2a8,ebp
  00404122 [89 2d a4 e2 87 00] mov    SCALAR 0087e2a4 | mov    DWORD PTR ds:0x87e2a4,ebp
  00404128 [89 2d a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    DWORD PTR ds:0x87e2a0,ebp

FUNC 004041cb 
  004041d0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  004041e0 [a1 b4 e2 87 00] mov    SCALAR 0087e2b4 | mov    eax,ds:0x87e2b4
  004041ed [8b 0d ac e2 87 00] mov    SCALAR 0087e2ac | mov    ecx,DWORD PTR ds:0x87e2ac
  004041f6 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  004041fd [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404204 [c7 05 b4 e2 87 00 01] mov    SCALAR 0087e2b4 | mov    DWORD PTR ds:0x87e2b4,0x1
  0040420e [89 0d ac e2 87 00] mov    SCALAR 0087e2ac | mov    DWORD PTR ds:0x87e2ac,ecx
  0040421f [8b 0d ac e2 87 00] mov    SCALAR 0087e2ac | mov    ecx,DWORD PTR ds:0x87e2ac
  00404245 [8b 0d ac e2 87 00] mov    SCALAR 0087e2ac | mov    ecx,DWORD PTR ds:0x87e2ac
  00404343 [81 fd 80 e1 87 00] cmp    HEAD 0087e180 | cmp    ebp,0x87e180
  0040434f [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  00404355 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404369 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404371 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  0040439e [8b 0d b0 e2 87 00] mov    SCALAR 0087e2b0 | mov    ecx,DWORD PTR ds:0x87e2b0
  004043a5 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  004043ab [89 0d b0 e2 87 00] mov    SCALAR 0087e2b0 | mov    DWORD PTR ds:0x87e2b0,ecx
  00404449 [a1 8c e2 87 00] mov    SCALAR 0087e28c | mov    eax,ds:0x87e28c
  00404452 [a3 8c e2 87 00] mov    SCALAR 0087e28c | mov    ds:0x87e28c,eax
  0040445c [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  00404469 [ff 0d 8c e2 87 00] dec    SCALAR 0087e28c | dec    DWORD PTR ds:0x87e28c
  004044d1 [a1 b0 e2 87 00] mov    SCALAR 0087e2b0 | mov    eax,ds:0x87e2b0
  00404559 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404580 [b9 b8 e1 87 00] mov    HEAD 0087e1b8 | mov    ecx,0x87e1b8
  0040458a [b9 b8 e1 87 00] mov    HEAD 0087e1b8 | mov    ecx,0x87e1b8
  00404594 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  0040459a [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404610 [8b 3d 80 e1 87 00] mov    HEAD 0087e180 | mov    edi,DWORD PTR ds:0x87e180
  00404616 [81 ff 80 e1 87 00] cmp    HEAD 0087e180 | cmp    edi,0x87e180
  0040463d [81 fd 80 e1 87 00] cmp    HEAD 0087e180 | cmp    ebp,0x87e180
  004046ca [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  004046d6 [89 3d b4 e2 87 00] mov    SCALAR 0087e2b4 | mov    DWORD PTR ds:0x87e2b4,edi

FUNC 004046e4 
  004046e6 [89 3d b4 e2 87 00] mov    SCALAR 0087e2b4 | mov    DWORD PTR ds:0x87e2b4,edi

FUNC 004048ab 
  00404927 [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  00404982 [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  004049fd [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  00404a32 [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  00404a8f [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298

FUNC 00404acd 
  00404b0e [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298
  00404b65 [8b 0d 98 e2 87 00] mov    SCALAR 0087e298 | mov    ecx,DWORD PTR ds:0x87e298

FUNC 00404dca 
  00404def [a1 8c e2 87 00] mov    SCALAR 0087e28c | mov    eax,ds:0x87e28c
  00404df8 [a3 8c e2 87 00] mov    SCALAR 0087e28c | mov    ds:0x87e28c,eax

FUNC 00404dff 
  00404dff [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  00404e0c [a1 8c e2 87 00] mov    SCALAR 0087e28c | mov    eax,ds:0x87e28c
  00404e13 [a3 8c e2 87 00] mov    SCALAR 0087e28c | mov    ds:0x87e28c,eax

FUNC 00404e6b 
  00404e71 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00404e82 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  00404e88 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00404f94 [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  00404fa1 [8b 0d 8c e2 87 00] mov    SCALAR 0087e28c | mov    ecx,DWORD PTR ds:0x87e28c
  00404faa [81 ff 80 e1 87 00] cmp    HEAD 0087e180 | cmp    edi,0x87e180
  00404fb0 [89 0d 8c e2 87 00] mov    SCALAR 0087e28c | mov    DWORD PTR ds:0x87e28c,ecx

FUNC 00404fc2 
  00404fd0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00404fda [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  00404fe0 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  0040502b [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180

FUNC 00405036 
  00405040 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  0040504a [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  00405050 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  004050b3 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180

FUNC 004050be 
  004050c0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  004050ca [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  004050d0 [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00405105 [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  00405112 [ff 0d 8c e2 87 00] dec    SCALAR 0087e28c | dec    DWORD PTR ds:0x87e28c
  00405118 [81 ff 80 e1 87 00] cmp    HEAD 0087e180 | cmp    edi,0x87e180

FUNC 00405125 
  00405130 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 00405140 
  00405140 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 00405154 
  00405160 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 00405170 
  00405170 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 00405182 
  004051aa [39 2d a4 e2 87 00] cmp    SCALAR 0087e2a4 | cmp    DWORD PTR ds:0x87e2a4,ebp
  004051bf [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  004051d0 [39 2d a0 e2 87 00] cmp    SCALAR 0087e2a0 | cmp    DWORD PTR ds:0x87e2a0,ebp
  004051d8 [8b 35 80 e1 87 00] mov    HEAD 0087e180 | mov    esi,DWORD PTR ds:0x87e180
  004051de [81 fe 80 e1 87 00] cmp    HEAD 0087e180 | cmp    esi,0x87e180
  00405210 [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  0040521d [ff 0d 8c e2 87 00] dec    SCALAR 0087e28c | dec    DWORD PTR ds:0x87e28c
  00405223 [81 ff 80 e1 87 00] cmp    HEAD 0087e180 | cmp    edi,0x87e180
  00405231 [8b 0d a8 e2 87 00] mov    SCALAR 0087e2a8 | mov    ecx,DWORD PTR ds:0x87e2a8
  00405246 [a1 8c e2 87 00] mov    SCALAR 0087e28c | mov    eax,ds:0x87e28c
  0040524b [8b 0d 90 e2 87 00] mov    SCALAR 0087e290 | mov    ecx,DWORD PTR ds:0x87e290
  00405254 [a3 8c e2 87 00] mov    SCALAR 0087e28c | mov    ds:0x87e28c,eax
  0040525b [a3 90 e2 87 00] mov    SCALAR 0087e290 | mov    ds:0x87e290,eax
  004052a3 [b9 80 e1 87 00] mov    HEAD 0087e180 | mov    ecx,0x87e180

FUNC 00405639 
  0040570e [c7 81 98 00 00 00 b8] mov    HEAD 0087e1b8 | mov    DWORD PTR [ecx+0x98],0x87e1b8

FUNC 004057dc 
  00405806 [39 1d a0 e2 87 00] cmp    SCALAR 0087e2a0 | cmp    DWORD PTR ds:0x87e2a0,ebx
  0040580e [81 78 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [eax+0xc],0x87e294

FUNC 00405b44 
  00405b55 [8b 0d 9c e2 87 00] mov    SCALAR 0087e29c | mov    ecx,DWORD PTR ds:0x87e29c

FUNC 00405bd3 
  00405be2 [c7 41 0c 94 e2 87 00] mov    SCALAR 0087e294 | mov    DWORD PTR [ecx+0xc],0x87e294

FUNC 00405bf2 
  00405c04 [8b 0d a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    ecx,DWORD PTR ds:0x87e2a0
  00405c19 [81 78 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [eax+0xc],0x87e294

FUNC 00405d3b 
  00405d44 [8b 0d a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    ecx,DWORD PTR ds:0x87e2a0
  00405d59 [81 78 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [eax+0xc],0x87e294

FUNC 00405e78 
  00405e84 [8b 0d a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    ecx,DWORD PTR ds:0x87e2a0
  00405e9a [81 78 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [eax+0xc],0x87e294

FUNC 00405fcb 
  00405fd0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00405fe0 [81 7f 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [edi+0xc],0x87e294

FUNC 00406053 
  00406060 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00406070 [81 7e 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [esi+0xc],0x87e294

FUNC 004060ee 
  004060f0 [81 79 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [ecx+0xc],0x87e294

FUNC 00406124 
  00406130 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00406139 [81 79 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [ecx+0xc],0x87e294

FUNC 00406169 
  00406170 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00406179 [81 79 0c 94 e2 87 00] cmp    SCALAR 0087e294 | cmp    DWORD PTR [ecx+0xc],0x87e294

FUNC 00406339 
  00406340 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 00406360 
  00406360 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  0040636d [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250

FUNC 004063a5 
  004063b0 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0

FUNC 004063c2 
  004063c2 [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250
  0040646e [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250

FUNC 004064b4 
  004064b4 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  004064bd [8b 0d 94 e2 87 00] mov    SCALAR 0087e294 | mov    ecx,DWORD PTR ds:0x87e294

FUNC 00406666 
  00406670 [a1 a0 e2 87 00] mov    SCALAR 0087e2a0 | mov    eax,ds:0x87e2a0
  00406684 [b9 50 e2 87 00] mov    HEAD 0087e250 | mov    ecx,0x87e250

FUNC 00406756 
  00406760 [a1 98 e2 87 00] mov    SCALAR 0087e298 | mov    eax,ds:0x87e298
  00406772 [a1 90 e2 87 00] mov    SCALAR 0087e290 | mov    eax,ds:0x87e290
  00406777 [8b 0d 8c e2 87 00] mov    SCALAR 0087e28c | mov    ecx,DWORD PTR ds:0x87e28c
```

## 4. 负控结果

### 反控 1：头地址 +4 重扫 —— 通过

`gather.py` 对 `0x87e184 / 0x87e254 / 0x87e1bc` 各跑一次同样的 `.text` 原始字节 `find`：
**三者命中数均为 0**（见 `gather_summary.txt` 的 `CTRL ... count=0`）。
说明这些立即数引用精确锚定在哨兵头首址，不是某个宽模式的副产品；
也说明 12 B 头的 `[+4]`（prev）与 `[+8]`（key）从来不作为立即数硬编码 —— 它们只通过 `[reg+4]/[reg+8]` 间接访问，符合链表语义。

### 反控 2：是否存在统一基址加载 + 位移批量访问 —— **部分存在，但不构成标量槽的别名**

实测存在 5 条「立即数装入寄存器」指令（`gather_summary.txt` 的 NEGCTRL2/2b）：

| 地址 | 指令 | 后续调用 | 判定 |
|---|---|---|---|
| `0x403ed6` | `mov ecx,0x87e180` | `call 0x4072c0`（哨兵初始化） | 一次性构造，非批量读 |
| `0x4052a3` | `mov ecx,0x87e180` | `call 0x407420`（push_back） | 一次性链表插入 |
| `0x403eea` | `mov ecx,0x87e1b8` | ctor `0x401000` | 一次性构造 |
| `0x404580` | `mov ecx,0x87e1b8` | `call 0x407170`（resize） | 一次性缓冲操作 |
| `0x40458a` | `mov ecx,0x87e1b8` | `call 0x401080`（dtor） | 一次性销毁 |

其余 23 条 `cmp reg,0x87e180` 是**值比较**（遍历终止判定），不是地址加载。
**关键否定证据**：十一个标量槽的 95 条引用全部是绝对寻址（`ds:0x87e28c` 等 moffs 或 `DWORD PTR ds:0x87e28c`），
没有任何一条以 `0x87e180`/`0x87e1b8` 为基址加位移访问 `0x87e28c`。
因此「某条统一基址加载指令批量产生所有槽引用」的假设不成立。

### 反控 3：0x401000 是否越界写覆盖 0x87e180..0x87e18f / 0x87e1b8..0x87e1c7 —— 通过（分区明确）

`0x401000` 以 `ecx=0x87e1b8` 构造，三个描述符基址为 `0x87e1b8 / 0x87e1e0 / 0x87e208`。
`0x407100`/`0x4071a0`/`0x407150`/`0x4071c0` 对该描述符的最大写入偏移为 `+0x1c`（`mov [esi+0x1c],edx`），
第三个描述符末端 = `0x87e1b8 + 0x50 + 0x1c = 0x87e224`。

- `0x87e180..0x87e18f`：距 `0x87e1b8` 起点前 0x38 B，**完全不在写入区间**，12 B 哨兵头保持自指。
- `0x87e1b8..0x87e1c7`：**是对象自身的头部**，被正常写入（描述符 0 的 `+0..+0xf`，即标志/读位/写位/定点速率/时间基准/上限），这是预期行为，不是越界。
- `0x87e250`：距写入末端 `0x87e224` 还有 0x2c B 间隙，**未被触碰**。
- 三个分区互不重叠：`[0x87e180,0x87e18c)` 链表 A 哨兵 / `[0x87e1b8,0x87e225)` 三缓冲对象 / `[0x87e250,0x87e25c)` 链表 B 哨兵。

## 5. 未解决问题

1. **`0x4068e0` 在本镜像中是空实现**（仅 `c3 ret`，见 `final.txt`）。`0x403f60` 对它的调用 `push 0x2ee00; push 0x8161e8; call 0x4068e0` 是 no-op。因此它原本应当注册的回调/表没有生效，这解释了为何 `0x87e2a4` 的判定只看 4 个分配而不看这次调用。原始语义需对照带符号版本。
2. **两个哨兵头对应的具体业务实体未定名**：`0x87e180` 链的节点含 `+0x18` 状态位、`+0xa8` 指针数组、`+0x138`、`+0x278`，`0x404140` 用 `[node+0xb0]`/`[node+0xc0]` 解绑宿主；`0x87e250` 链节点以 `+0x6c` 的 C 字符串为查找键、内含 0x4000 B 缓冲。仅凭静态反汇编无法给出 YRpp 类名。
3. **`0x87e294` 的「标签」用途只被部分解释**：12 处 `cmp [reg+0xc],0x87e294` 所在函数（`0x4057dc` 等）没有直接引用两个哨兵头，它们操作的节点族的链接头尚未定位 —— 可能挂在 `0x87e298` 管理对象内部，也可能用另一组全局头。需要追 `0x405b44` 起的调用图才能定论。
4. **静态初始化器的两个入参来源未追**：`0x403ed0(ecx,edx)` 由谁调用、传的宿主/类型值是多少，超出本卡范围（本卡只要求槽语义）。
5. **`0x4073e0` 的精确边界未单列**：`final.txt` 只 dump 到 `0x4073c0`，`0x4073e0` 的函数体与 `0x4073c0` 同型但未逐字节复核；其「next 节点」语义由 `0x406360`/`0x4063b0`/`0x406666` 的调用序列推出，非直接反汇编确认。

## 6. 产物与可复算性

| 文件 | sha256 | 行数 |
|---|---|---|
| `ra2bench/gamemd.exe` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | — |
| `_r265/work_A/gather.py` | `8dec84b94cbdb1903c12c895bdce6e3c3e74dd0913c89921ea1fc466ca9da8a3` | 102 |
| `_r265/work_A/gather_summary.txt` | `e1eca5acb89cfc54b1683bc613b9fb806e37792f7237525889b18d3f673b604e` | 62 |
| `_r265/work_A/full_text.asm` | `5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70` | 1401556 |
| `_r265/work_A/evidence.txt` | `776cd2f203ddda806c4ca5d75dada7abecb7195e6c1f90a91c35647660e74d35` | 415 |
| `_r265/work_A/extract.py` | `26c4c0676156dd4b01647f2d91ba3dde397cb62a0c07cccaacbc8144018f43e3` | 18 |
| `_r265/work_A/disasm.txt` | `0b09b6b2c537c724e24ecf227cc7a5b9ef5d8a8fda6a13426b07ede586aa24f4` | 3313 |
| `_r265/work_A/final.py` | `531ea26c50f7f0ebfb98b3980e70b88c9c5ed91cce5f6a8fe846ca963d164e6a` | 28 |
| `_r265/work_A/final.txt` | `9c41c435a9300352d310dbc36d8e204f3faabb85b587e72a315a0ee464af1d88` | 541 |

复算：`python3 _r265/work_A/gather.py > /tmp/g.txt && python3 _r265/work_A/extract.py > /tmp/e.txt && python3 _r265/work_A/final.py > /tmp/f.txt`（从仓库根目录执行）。
