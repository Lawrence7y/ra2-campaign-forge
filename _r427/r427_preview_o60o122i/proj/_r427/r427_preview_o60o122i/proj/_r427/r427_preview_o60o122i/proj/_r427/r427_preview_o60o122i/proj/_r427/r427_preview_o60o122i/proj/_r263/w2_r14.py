import sys
sys.path.insert(0,'_r263')
from w1_append import append
SEC = """
## 2.309 R263（2026-11-30）· 0xabefc0..0xabf018 静态簇逐槽语义：GenericList 静态对象边界 0xabefd8..0xabeff4、_onexit 清理函数 0x5b3b10、FPU 组 = tan/atan 查表换算、0xabf00c = 整数键 BST 根

**问题与判别观察.** R262 待办③：0xabefc0 / 0xabefc4 / 0xabefd0 / 0xabeff8 / 0xabeffc / 0xabf000 / 0xabf004 / 0xabf00c 八个槽的字段语义（含 0xabf008 守卫字节与 0x5b3b10 清理函数）未定。H1「整窗一个对象」vs H2「混装」；区分证据：`mov/lea reg,imm` 指向窗口的处数、`mov ecx,<窗口槽>`（this 传递）处数、零引用洞、分组宿主的 e8/e9 调用者结构。

**结论 1：H2 成立，窗口不是单一对象.** 23 个 4 字节槽 / 19 个有引用 / **4 个零引用洞**（0xabefcc、0xabefd4、0xabeff4、0xabf014）；绝对形引用 **54 条**（W 27 / R 27）；把窗口地址装入通用寄存器的只有 **2 处**且都是对象内部哨兵（0x5b3b73 `mov eax,0xabefe8`、0x5b3bbe `mov eax,0xabefdc`）；`mov ecx,<窗口槽>` **0 处** ⇒ 全窗**无 this 指针 ABI**，与 R260/R261 的 177 个 `c7 05 <abs>,V` 槽（槽地址=对象基址、164/177 有 `mov ecx,<槽地址>`）形状相反。密度：.data 4 字节槽基线被引用率 **2.258%（20156/892665）**，窗口 **82.6%（19/23）**，二项尾概率 P(X>=19 | n=23,p=0.02258) = **4.3e-28**（36.6 倍）。负控：窗口整体 +0x1000 后命中 **0** 槽；.data 随机 200 槽命中 4（期望 4.52）⇒ 基线不为 0，窗口成簇是真的。

**结论 2：GenericList 静态对象边界与布局（7 个绝对写全在 base..base+0x18）.** ctor **0x5b3ac0**（启动表项）执行序：0x5b3acc `89 0d` → +0x0c（0）→ 0x5b3ad2 `a3` → +0x04（0x7e1b0c GenericNode）→ 0x5b3ad7 `a3` → +0x10（0x7e1b0c）→ 0x5b3adc `89 0d` → +0x14（0）→ 0x5b3ae2 `c7 05` → +0x18（0xabefdc 自环）→ 0x5b3aec `c7 05` → +0x08（0xabefe8 自环）→ 0x5b3af6 `c7 05` → +0x00（0x7edf38 List<MixFileClass*>）。dtor **0x5b46e0** 只触 +0x04/+0x08/+0x0c/+0x10（最大位移 +0x10），ctor 最后写 +0x18 ⇒ 对象跨度 **>= 0x1c**；右邻 0xabefd8+0x1c=0xabeff4 是零引用洞，0xabeff8 起由另一启动表项 **0x5b3aa0** 一次清 4 dword ⇒ 右边界 = 0xabeff8。两节点 next 互指对方的 self 地址（+0x08 = 0xabefe8、+0x18 = 0xabefdc）= 空表哨兵互指。

**结论 3：0x5b3b10 = 该静态 List 的 _onexit 清理函数.** 注册点 0x5b3ac7 `68 10 3b 5b 00`（push 0x5b3b10）+ 0x5b3b00 `e8 85 5c 21 00`（call **0x7c978a**=_onexit）+ `pop ecx; ret`。0x5b3b10 本身 `in_startup=False`、e8/e9 直接调用者 **0**、全 .text 内立即数 0x5b3b10 仅 **1** 处（0x5b3ac8）⇒ 唯一到达路径是 _onexit 链表。守卫 0xabf008 是**字节**标志（`mov cl,[0xabf008]` / `or cl,1` / `mov [0xabf008],cl`，已设则 `jne 0x5b3bfa` 直接返回）⇒ 幂等。首条实质动作 0x5b3b2b 把 vptr 由派生 0x7edf38 改回基类 **0x7e1b04（?AVGenericList@@）**，随后按 +0x08/+0x10 两哨兵拆链、逐个 free、末尾清零 +0x04..+0x18 ⇒ R262「同对象随后被改写」的改写者是**析构侧清理函数**（方向与 R259 的 host_first=析构同侧），不是另一个 ctor。

**结论 4：0x5b46e0 与 GenericList 标量删除析构 0x40e3e0 同源.** 前 **0xa6（166）字节逐字节相同**（COMDAT 折叠），两者都含 `lea +4` / `lea +0x10` 两组哨兵拆链。0x5b46e0 全 .text **零立即数引用**；唯一到达路径是 List<MixFileClass*> 表 **0x7edf38 的 slot0**（连续 .text 指针长度 = **1**，下一 4 字节 0x7edf3c 是下一张表的 COL 指针 0x805e30）⇒ 静态 List 销毁只能经虚调用。

**结论 5：FPU 组 = 角度/坡度双向查表换算（不是性能计时器）.** 宿主全部是启动表项且 e8/e9 直接调用者各 0：0x5b2bc0 `fld 0xabef78 / fdiv 0x7edc80(60.0) → 0xabefc8`；0x5b2be0 `1.0 / 0xabefc8 → 0xabefb0`；0x5b2c60 `(0xabef58−0xabef80) → 0x4cad50 → ×0xabef78 → ×0.5 → ftol → 0xabefd0`；0x5b2ca0 `fildl 0xabefd0 × 1/256 → 0x4cade0 → 0xabef88`；0x5b2d00 `fildl(0xabefd0×4)+0.5 → ftol → 0xabefc4`；0x5b2d60 `0xabefc0←0` 且 `mov eax,0x80 → 0xabefb8/0xabefbc`；0x5b2c20 `π/180 × 0x7e1728 → 0xabef80`；0x5b2c40 `π/180 × 90.0 → 0xabef58`。**本轮新增**：(a) **0x4cad50 = 角度→tan**：`fmull 0x7e8970`（实读 **651.8986469044033 = 4096/2π**）`→ ftol → and 0x80000fff → 索引 flds 0x85d0a4(,eax,4)`；表 0x85d0a4 实测 **= tan(2πi/4096)**，signed 匹配 **4094/4096**（仅 i=1024/3072 因 |tan|≈1.6e16 超 float 精度），抽样全对、sign-flipped 匹配 0，表长 4096、终点 0x8610a4。(b) **0x4cade0 = 斜率→atan**：`fdivs 0x8650b8`（实读 **0.024413354694843292 ≈ 25/1024**）`→ ftol → cltd/xor/sub 取绝对值 → cmp 0x1001 → flds 0x8610b4(,eax,4)`，超界取 0x7e897c（**π/2**）并按符号 `fchs`；表 0x8610b4 实测 **= atan(i×25/1024)**，**4095/4095 全匹配**（2e-5），表长 4097、终点 **0x8650b8**（与除数常量**同址**）。⇒ B 卡「不能定为计时器」成立，其「屏幕/格子尺度」猜测被表律替换为更具体的结论。

**结论 6：0xabf00c 组 = 整数键 BST 根指针（全局共享注册表）.** 字节直证：`6a 10` push 0x10 → call **0x7c8e17**(operator new) → `89 7e 08` mov [esi+8],edi（key）→ `8b 15 0c f0 ab 00` mov edx,[0xabf00c]（根）；根空则 `89 35 0c f0 ab 00` 写根 + 清左右子；否则 `39 7a 08` cmp [edx+8],edi / `7d 03` jge / `83 c2 04` add edx,4（取右子）/ `e8` call **0x5b3ff0**（挂接）。⇒ 节点 **0x10 B**：left@+0 / right@+4 / key@+8 / value@+0xc。调用者结构：0x5b40b0 **116** 直接调用者（0x41caf7/0x41cb08/0x4279da/0x427a04…）、0x5b4270 **5**、释放 0x5b4310 **1**（0x6be28f）。同对象检验（对 0xabefd8 簇）：6 个宿主函数体内链表槽立即数命中 **0**、对 0x5b3b10/0x5b3e97/0x5b4357/0x5b44a1 的 call 命中 **0**；反控 3 个随机 .text 入口亦 0。

**结论 7：0xabf010 / 0xabf018 组 = 第二组角度标量.** 0x5b47a0（启动表项）一次 `a3` 清 0xabf018/0xabf01c/0xabf020/0xabf024；0x5b4870（启动表项）`fld 0x7edf60`（实读 **π/180**）`× 0x7e1730(90.0) → 0xabf010` ⇒ **0xabf010 = 90° 的弧度值**（两常量直证）；0x5b4850 `π/180 × 0x7e1728 → 0xabf038`；0x5b4890 `fld 0xabf010; fsubl 0xabf038; call 0x4cad50(tan); fmull 0xabf030; ×0.5; ftol → 0xabf088`。

**复算与自抓错.** 三实现逐槽一致：执行卡 #871 census.json（19 槽/54 条/逐站点 rw）与主会话 m17 归一化后 **diff = NONE**；m9 原始字节直搜的槽命中次数逐槽同。**自抓错 2 条**：(a) m7 的 R/W 判据用「按第一个逗号切 dst/src」，对 FPU 单操作数指令（fdivl/fldl/fildl 无逗号）整句落 dst 被判 W ⇒ 曾得 W=40/R=14，m17 改用助记符表后 **W=27/R=27**（site 集合不变，A 卡未受污染）；(b) 执行卡 #873 报的 .rdata 常量读数（「0x7e1718={1.0,22.0,30.0,44.0}」等）是把 dword 对当 float 读，双精度实读为 2.0/256.0/1.0/90.0/0.5/1÷256/0.0/60.0/π÷180/60.0/π÷180 ⇒ 该行读数**作废**，其余（函数边界、指令数、启动表归属、调用者计数、同对象 0 命中）复算成立；其交付落在 `_cards/_r263/B_groups/`（卡面要求 `_r263/B_groups/`），路径如实登记。

**门禁.** check_disc exit 0（C19 ok e733f4fa / 420759 / V628；C20 三路 ok；live checks 31）；facts_floors exit 0（D0–D10 全 PASS，D7 items 367 / uniq 257 / lost 43 未变）；gate_runner exit 0（G1/G2/G3 ok；G3e 由 296 节重算一致）。新增本节后按纪律把 **309** 钉入 C16_FLOORS 并重算 C16_FLOORS_SHA256（unpinned 归 0）。

**未取得.** (1) 0xabefc0 / 0xabefc4 的语义命名（只知 0xabefc4 = ftol 取整结果、0xabefc0 = 0x5b2d60 置 0 的门控）；(2) 0xabef78 的产生式 `fld 256.0; fld 2.0; call 0x7c8fb0; fadd st,st; call 0x4cac40` 中 helper 0x7c8fb0 / 0x4cac40 未定性；(3) 0xabf030 的写入者（只知被 0x5b4890 读，写点 0x5b47e0 段未定位到函数入口）；(4) 0xabf00c 树的 key/value 语义（key 来自 `call 0x4a1de0` 返回值，value 未观察到写点）。
"""
old,new=append('lead/next_re_20261117_r14/R14_COMMON.md', SEC, 1081, 'r2309')
