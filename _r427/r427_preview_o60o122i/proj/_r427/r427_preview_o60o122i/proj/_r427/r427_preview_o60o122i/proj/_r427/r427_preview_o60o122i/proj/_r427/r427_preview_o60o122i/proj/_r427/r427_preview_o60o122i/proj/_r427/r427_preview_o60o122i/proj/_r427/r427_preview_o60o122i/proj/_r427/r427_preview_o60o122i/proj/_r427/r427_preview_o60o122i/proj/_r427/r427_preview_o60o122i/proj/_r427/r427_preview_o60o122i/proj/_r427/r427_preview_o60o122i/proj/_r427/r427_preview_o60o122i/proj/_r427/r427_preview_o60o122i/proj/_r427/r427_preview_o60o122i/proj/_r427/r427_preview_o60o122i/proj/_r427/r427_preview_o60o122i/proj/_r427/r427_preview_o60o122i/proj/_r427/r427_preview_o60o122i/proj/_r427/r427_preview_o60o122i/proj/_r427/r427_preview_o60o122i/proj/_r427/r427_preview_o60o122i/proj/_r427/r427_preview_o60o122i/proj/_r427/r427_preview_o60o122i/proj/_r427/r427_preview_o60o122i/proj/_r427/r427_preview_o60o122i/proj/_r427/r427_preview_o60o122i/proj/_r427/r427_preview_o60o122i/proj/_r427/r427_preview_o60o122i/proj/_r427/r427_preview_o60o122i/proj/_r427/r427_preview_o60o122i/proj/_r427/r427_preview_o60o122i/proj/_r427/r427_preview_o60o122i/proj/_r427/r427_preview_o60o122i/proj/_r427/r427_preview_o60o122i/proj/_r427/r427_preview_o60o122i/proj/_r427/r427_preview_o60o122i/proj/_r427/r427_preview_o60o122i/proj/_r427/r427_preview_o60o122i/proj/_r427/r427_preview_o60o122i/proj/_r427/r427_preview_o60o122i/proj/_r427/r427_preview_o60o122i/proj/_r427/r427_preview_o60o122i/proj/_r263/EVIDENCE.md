# R263 证据档 · 0xabefc0..0xabf018 静态簇逐槽语义与 GenericList 静态对象边界

二进制：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（4825360 B）
.text [0x401000,0x7e038d) 4060045 B；.rdata [0x7e1000,+0x30074)；.data [0x812000,+0x367be4)（BSS，文件内全 0）

## 0 本轮问题与判别观察

问题=R262 待办③：0xabefc0 / 0xabefc4 / 0xabefd0 / 0xabeff8 / 0xabeffc / 0xabf000 / 0xabf004 / 0xabf00c 这 8 个槽的字段语义，含 0xabf008 的守卫字节与 0x5b3b10 的清理函数。

判别观察（两条互斥解释）：
- H1「整窗一个对象」：0xabefc0..0xabf018 若同属一对象，则全部访问都应能被「基址 + 固定偏移」覆盖，槽连续无洞，宿主函数同族。
- H2「混装」：若混有不相关静态量，则部分槽只以**绝对地址操作数**出现（没有任何指令把该槽地址装入通用寄存器当基址），且宿主函数互不重叠。
区分证据：①`mov/lea reg,imm` 指向窗口的处数；②`mov ecx,<窗口槽>`（this 传递）处数；③零引用洞是否存在；④分组宿主的 e8/e9 调用者结构。

## 1 结论 H2 成立：窗口不是单一对象

三实现一致（执行卡 #871 `_r263/A_cluster/` 的 census.json；主会话 m7 文本流；m9 原始字节直搜）：

| 口径 | 结果 |
|---|---|
| 4 字节槽总数 | 23（0xabefc0..0xabf018 含端点） |
| 有引用槽 | 19 |
| 零引用洞 | 4：0xabefcc / 0xabefd4 / 0xabeff4 / 0xabf014 |
| 绝对形引用总条数 | 54（W 27 / R 27，见 §9 自抓错） |
| 把窗口地址装入通用寄存器 | 2 处，且都是对象内部哨兵：0x5b3b73 `mov eax,0xabefe8`、0x5b3bbe `mov eax,0xabefdc` |
| `mov ecx,<窗口槽>`（this 传递） | 0 处 |
| 窗口平移 +0x1000 后命中 | 0 槽（负控 a） |
| .data 4 字节槽基线被引用率 | 20156 / 892665 = 2.258%（负控 b，独立实现） |
| 窗口被引用率 | 19/23 = 82.6%；二项尾概率 P(X>=19 \| n=23,p=0.02258) = 4.3e-28（36.6 倍） |

⇒ 全窗**没有任何 this 指针 ABI**，与 R260/R261 里 177 个 `c7 05 <abs>,V` 槽「槽地址=对象基址、164/177 有 `mov ecx,<槽地址>`」的形状**相反**。窗口内的对象只以绝对操作数访问。

## 2 GenericList 静态对象：边界与布局（7 个绝对写全部落在 base..base+0x18）

ctor 0x5b3ac0（CRT 启动表项，m4 实测 True）执行序（字节直证，m13/m16）：

| 指令地址 | 形态 | 目标槽 | 相对 base=0xabefd8 | 值 |
|---|---|---|---|---|
| 0x5b3acc | `89 0d` mov [abs],ecx | 0xabefe4 | +0x0c | 0 |
| 0x5b3ad2 | `a3` mov ds:abs,eax | 0xabefdc | +0x04 | 0x7e1b0c（GenericNode） |
| 0x5b3ad7 | `a3` mov ds:abs,eax | 0xabefe8 | +0x10 | 0x7e1b0c（GenericNode） |
| 0x5b3adc | `89 0d` mov [abs],ecx | 0xabefec | +0x14 | 0 |
| 0x5b3ae2 | `c7 05` movl | 0xabeff0 | +0x18 | 0xabefdc（自环 next） |
| 0x5b3aec | `c7 05` movl | 0xabefe0 | +0x08 | 0xabefe8（自环 next） |
| 0x5b3af6 | `c7 05` movl | 0xabefd8 | +0x00 | 0x7edf38（List<MixFileClass*>） |

dtor 0x5b46e0 只触及 +0x04 / +0x08 / +0x0c / +0x10（`mov 0x8(%edi)`、`cmp 0x4(%eax)`、`lea 0x10(%edi)`），最大位移 +0x10 ⇒ 对象跨度 **>= 0x14**；ctor 最后写入 +0x18 ⇒ 跨度 **>= 0x1c**。相邻槽 0xabeff4（+0x1c）是零引用洞，0xabeff8 起由**另一个启动表项 0x5b3aa0** 一次清 4 个 dword ⇒ 对象右边界 = 0xabeff8。

节点结构与 ctor 立即数一致：+0x04 节点 {vptr@+0x04, next@+0x08, prev@+0x0c}；+0x10 节点 {vptr@+0x10, next@+0x14, prev@+0x18}；两节点 next 都指回对方所在节点的 self 地址（0xabeff0=0xabefdc、0xabeff0... 实测：+0x08 存 0xabefe8、+0x18 存 0xabefdc），即**空表两哨兵互指**。

## 3 0x5b3b10 = 该静态 List 的清理函数（_onexit 注册），不是启动表项

- 注册点：0x5b3ac7 `68 10 3b 5b 00` = `push 0x5b3b10`；0x5b3b00 `e8 85 5c 21 00` = `call 0x7c978a`；紧随 `pop ecx; ret` ⇒ 与 R261 对 0x5b3ac0 的「一次性构造 + 注册析构」形态一致。
- 0x5b3b10 本身：`in_startup = False`（m4/m12）、e8/e9 直接调用者 **0**、全 .text 内立即数 0x5b3b10 仅 **1** 处（0x5b3ac8，即上面那条 push）⇒ 唯一到达路径是 _onexit 链表。
- 守卫：0xabf008 是**字节**标志，`0x5b3b10 mov cl,[0xabf008]` / `test cl,1` / `jne 0x5b3bfa`（已清理则直接返回）/ `or cl,1` / `0x5b3b25 mov [0xabf008],cl`。⇒ 幂等清理。
- 首条实质动作 0x5b3b2b 把 base 的 vptr 由派生 0x7edf38 改回基类 **0x7e1b04（?AVGenericList@@）**，随后按 +0x08 / +0x10 两个哨兵拆链、逐个 `free`、末尾把 +0x04/+0x08/+0x0c/+0x10/+0x14/+0x18 全清零。
- 与 R262「0x5b3af6 装 0x7edf38 → 0x5b3b2b 改写 0x7e1b04」一致，且**方向明确**：先派生后基类 = 析构序（与 R259 的「纯函数 host_first = 析构」同侧）。R262 记录的是「同对象随后被改写」，本轮补出改写者是 _onexit 清理函数而非另一个 ctor。

## 4 0x5b46e0 与 GenericList 的标量删除析构 0x40e3e0 同源（COMDAT 折叠）

- 两函数前 **0xa6（166）字节逐字节相同**（m10 (d)）；两者都含 `8d 47 04`(lea +4) 与 `8d 47 10`(lea +0x10) 两组哨兵拆链。
- 0x5b46e0 在全 .text **零立即数引用**（m10/m14/m16 三口径 `text.find(struct.pack('<I',0x5b46e0))` = -1）。
- 唯一到达路径：List<MixFileClass*> 表 0x7edf38 的 slot0（连续 .text 指针长度 = **1**，下一 4 字节 0x7edf3c 是下一张表的 COL 指针 0x805e30）⇒ 静态 List 的销毁**只能经虚调用**，不存在直接 call 的静态销毁路径。

## 5 FPU 组（0xabefc0 / c4 / c8 / d0）= 角度/坡度换算标量，不是性能计时器

(d) 宿主全部是 CRT 启动表项（m4：0x5b2b90 / 0x5b2bc0 / 0x5b2be0 / 0x5b2c40 / 0x5b2c60 / 0x5b2ca0 / 0x5b2cd0 / 0x5b2d00 / 0x5b2d30 / 0x5b2d40 / 0x5b2d60 全部 True），且每段 e8/e9 直接调用者 = 0（只经启动表）。

(e) 实测链律（字节 + .rdata 常量实读）：
- `0x5b2bc0`：`fld 0xabef78`（毫秒/时间量）÷ `0x7edc80`（double **60.0**）→ `0xabefc8`。
- `0x5b2be0`：`0x7e1718`（double **1.0**）÷ `0xabefc8` → `0xabefb0`。
- `0x5b2c60`：`(0xabef58 − 0xabef80) → call 0x4cad50 → ×0xabef78 → ×0x7e1738(0.5) → call 0x7c5f00(ftol)` → `0xabefd0`。
- `0x5b2ca0`：`fildl 0xabefd0 × 0x7e1740(1/256) → call 0x4cade0` → `0xabef88`。
- `0x5b2d00`：`fildl(0xabefd0 × 4) + 0x7e1738(0.5) → ftol` → `0xabefc4`。
- `0x5b2d60`：`0xabefc0 ← 0`，同时 `mov eax,0x80` → `0xabefb8`、`0xabefbc`。

(f) **本轮新增：两个查表三角函数（此前未取得）**
- `0x4cad50` = 角度→tan：`fld double; fmull 0x7e8970`（实读 **651.8986469044033 = 4096/2π**）`; call 0x7c5f00(ftol); and 0x80000fff` 后按 `&0xfff` 索引 `flds 0x85d0a4(%eax*4)`。
- 表 0x85d0a4 实测 = **tan(2πi/4096)**：signed 匹配 **4094/4096**（仅 i=1024 与 3072 因 |tan|≈1.63e16 / 5.44e15 超出 float 精度），逐点抽样 0/256/512/768/1000/1280/1536/1792/2048/2304/2560 全对，sign-flipped 匹配 0。表长 4096，终点 0x8610a4。
- `0x4cade0` = 斜率→atan：`flds; fsts; fdivs 0x8650b8`（实读 **0.024413354694843292 ≈ 25/1024**）`; call 0x7c5f00; cltd/xor/sub` 取绝对值后按 `cmp 0x1001` 索引 `flds 0x8610b4(%eax*4)`，超界取 `0x7e897c`（**1.5707963705062866 = π/2**）并按符号 `fchs`。
- 表 0x8610b4 实测 = **atan(i × 25/1024)**：**4095/4095 全匹配**（阈值 2e-5）；表长 4097，终点 **0x8650b8**，与上面那个除数常量**同址**（表尾紧接常量）。
⇒ FPU 组是「时间/角度 → tan」与「斜率 → atan」的双向换算（配合 ×4、+0.5 取整、×1/256 定点缩放），**不是**性能计时器（B 卡「不能定为计时器」的判断成立，但其「更像屏幕/格子尺度」的猜测被表律证据替换为更具体的结论）。

## 6 0xabf00c 组 = 整数键值二叉搜索树根指针（全局共享注册表）

字节直证（m20 从 0x5b41b4 起）：
- `6a 10` push 0x10 → `e8` call **0x7c8e17**（operator new）→ `8b f0` mov esi,eax；`89 7e 08` mov [esi+8],edi（key）；`8b 15 0c f0 ab 00` mov edx,[0xabf00c]（根）。
- 根为空：`89 35 0c f0 ab 00` mov [0xabf00c],esi + `89 1e`/[esi+4] 清左右子。
- 否则：`39 7a 08` cmp [edx+8],edi → `7d 03` jge → `83 c2 04` add edx,4（取右子）→ `8b ce; e8 0e fe ff ff` call **0x5b3ff0**（插入/挂接）。
⇒ 节点 **0x10 字节**：left@+0 / right@+4 / key@+8 / value@+0xc；根全局 0xabf00c。
- 调用者结构（m10 raw e8/e9）：0x5b40b0 **116** 个直接调用者（0x41caf7 / 0x41cb08 / 0x4279da / 0x427a04 …）、0x5b4270 **5** 个（0x730421 / 0x73045a / 0x730493 …）、释放 0x5b4310 **1** 个（0x6be28f）⇒ 全局共享注册表，不是计时器。
- 同对象检验（对 0xabefd8 簇）：6 个宿主函数体内对 0xabefd8/dc/e0/e4/e8/ec/f0 的立即数命中 **0**、对 0x5b3b10/0x5b3e97/0x5b4357/0x5b44a1 的 call 命中 **0**；反控 3 个随机 .text 入口亦 0（判据非恒真）。

## 7 0xabf010 / 0xabf018 组 = 第二组角度标量

- `0x5b47a0`（启动表项）：`xor eax,eax` 后一次 `a3` 写 4 个 dword：0xabf018 / 0xabf01c / 0xabf020 / 0xabf024。
- `0x5b4870`（启动表项）：`fld 0x7edf60`（实读 **0.017453292519943295 = π/180**）`× 0x7e1730`（**90.0**）→ `fstp 0xabf010` ⇒ **0xabf010 = 90° 的弧度值**。
- `0x5b4890`（启动表项）：`fld 0xabf010; fsubl 0xabf038; call 0x4cad50`（即 tan 查表）`; fmull 0xabf030; ×0x7e1738(0.5); ftol` → 0xabf088。
⇒ 与 §5 同族（角度换算），且 0xabf010 的数值语义由两条常量直证给出（π/180 × 90）。

## 8 复算与负控（规则 D，主会话自写 m1–m21）

- 逐槽 site 集合三实现一致：A 卡 census.json（19 槽 / 54 条 / 每站点 rw）与 m17 归一化后 **diff = NONE**（counts、site 集合、逐站点 R/W 全同）；m9 原始字节直搜给出的槽命中次数逐槽与之一致（0xabefc0 1 / c4 1 / c8 2 / d0 4 / d8 2 / dc 4 / e0 8 / e4 4 / e8 4 / ec 4 / f0 5 / ff8 1 / ffc 1 / f000 1 / f004 1 / f008 2 / f00c 6 / f010 2 / f018 1）。
- 负控 a：窗口整体 +0x1000 → 0 槽命中。负控 b：.data 随机 200 个 4 字节对齐地址 → 命中 4 个（0xabef6c / 0x849f7c / 0x83194c / 0x8440b0），与 2.258% 基线相容（期望 4.52）⇒ 基线不是 0，窗口的 82.6% 是真成簇。
- 正控：0xabefd8 必须命中 2 条写（值 0x7edf38 / 0x7e1b04）→ 是；0xabf008 必须命中 byte 读、写各 1 → 是。

## 9 自抓错（登记，不掩盖）

1. **m7 的读写分类判据错**：用「按第一个逗号切 dst/src」，对 FPU 单操作数指令（`fdivl mem` / `fldl mem` / `fildl mem` 无逗号）整句落 dst 被判 W ⇒ 曾得 W=40 / R=14。m17 改用助记符表重判后 **W=27 / R=27**。影响面：只影响 R/W 标注，**site 集合不变**（与 A 卡逐站点比对仍 NONE）；A 卡的 kind 字段本身是数组 ['R','W']，未被污染。
2. **B 卡（#873）的 .rdata 常量读数部分错**：其 REPORT §3 写「0x7e1718={1.0,22.0,30.0,44.0}」等，把 dword 对当独立 float 读。主会话双精度实读为 0x7e1708=2.0、0x7e1710=256.0、0x7e1718=1.0、0x7e1730=90.0、0x7e1738=0.5、0x7e1740=1/256、0x7e1748=0.0、0x7edc80=60.0、0x7edc88=π/180、0x7edf58=60.0、0x7edf60=π/180 ⇒ B 卡该行读数**作废**，其余（函数边界、指令数、启动表归属、调用者计数、同对象 0 命中）复算成立。
3. B 卡交付路径偏离：产物落在 `lead/next_re_20261117_r14/_cards/_r263/B_groups/`（卡面要求 `_r263/B_groups/`）。内容可用，路径如实登记。

## 10 门禁复测（写四件套后、升级台账前的中途状态）

- check_disc exit 0（C19 ok / 0x…e733f4fa / 420759 / R17_R131_FACTINDEX_V628；C20 三路 ok；live checks 31）。
- facts_floors exit 0（D0–D10 全 PASS，D7 items 367 / uniq 257 / lost_items 43 未变）。
- gate_runner exit 0（G1/G2/G3 全 ok；G3e 由 296 节重算一致；G3c/G3d 与 V628 一致）。
- 新增 R14_COMMON §2.309 后按纪律重钉 C16_FLOORS（309 → **6180**，取实测 8241 B 的 75%），C16_FLOORS_SHA256 7d114846 → **10174cf2**；unpinned 归 0，min margin 0。
- 本节记录的是**升级台账之前**的状态（此时 C19/C20 仍指 V628）；收口期升级到 V629 后的终态见 §12。

## 11 未取得

- 0xabefc0 / 0xabefc4 的语义命名（只知道 0xabefc4 = ftol(0xabefd0×0.5+…) 类取整结果、0xabefc0 = 0x5b2d60 置 0 的门控）；0xabef58 / 0xabef80 / 0xabef78 的写入者与物理含义（0xabef78 由 `fld 256.0; fld 2.0; call 0x7c8fb0; fadd st,st; call 0x4cac40` 产生，helper 未定性）。
- 0x7c8fb0 未定性（x87 双精度 helper，参数 2.0 / 256.0 入栈）。
- 0xabf030 / 0xabf038 的写入者未定位（只知被 0x5b4890 读）。
- 0xabf00c 树的 key/value 语义（key 是 int，来自 `call 0x4a1de0` 的返回值；value 未观察写点）。

## 12 台账升级与门禁终态（本轮收口期实测，非预估）

| 对象 | 旧 | 新 |
|---|---|---|
| FACT_INDEX 版本目录 | R17_R131_FACTINDEX_V628 | **V629** |
| FACT_INDEX sha / 字节 / 行 | e733f4fa… / 420759 / 63 | **3620aead20fc9e76… / 426044 / 63（CR=0）** |
| F58 statement / limitations 字节 | 2208 / 469 | **17117 / 6742** |
| F58 证据列 字节 / 项数 | 260 / 10 | **1236 / 52** |
| FACT_INDEX_CURRENT sha / 字节 | 3639642ab502 / 12802 | **e29db4f87ffa / 13165** |
| facts_floors D7 items / uniq / lost / lost_uniq | 367 / 257 / 43 / 16 | **374 / 264 / 43 / 16** |
| facts_floors MASTER_SHA256 | 85c419bb… | **dc95f51317a39ee5…** |
| _r161/gate_runner.py LEDGER | V628 | **V629** |
| check_disc.py C16_FLOORS | 296 节（无 309） | **297 节（含 309:6180）**，C16_FLOORS_SHA256 7d114846 → **10174cf2** |

终态实测：`check_disc.py` exit **0**（C16 297 节全钉 / unpinned 0 / min margin 0；C19 ok(3620aead/426044/V629)；C20 三路 ok）；`facts_floors.py` exit **0**（D0–D10 全 PASS）；`_r161/gate_runner.py` exit **0**（G1/G2/G3 全 ok；G3c 3620aead、G3d 426044、G3e 10174cf2、G3f dc95f513）。

**中途失败如实登记**：先升台账与 facts_floors、未同步 gate_runner 时，`check_disc` 报 **C20 两条 FAIL**（runner 与 facts/指针 指不同版本）、`gate_runner` 报 G1 与 G3c/G3d FAIL；重钉 runner 的 LEDGER 后全部归 0。另有一次自抓错：D7 的 ITEMS/UNIQ 首版按「全 62 行」算成 441/325，与门禁口径（只统计 EVID 表列出的 fid）不符，实测 374/264 后收敛。

**看板归档**：本轮新增 R263 段后看板 261 行，按纪律把最早 2 段（R256、R257）移入 BOARD_ARCHIVE；归档 2116464 → **2132694 B**、CR **2952 未变**、LF 12296 → 12366；看板 261 → **192 行**（CR=0）。
