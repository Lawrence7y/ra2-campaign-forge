import sys
sys.path.insert(0,'_r263')
from w1_append import append
before=open('lead/next_re_20261117_r14/STATUS_BOARD.md','rb').read()
print('lines before', before.count(b'\n'))
SEC = """
## R263（2026-11-30）· 0xabefc0..0xabf018 静态簇结案：窗口非单一对象 + GenericList 边界与 _onexit 清理者 + FPU 组 = tan/atan 查表 + 0xabf00c = 整数键 BST

**① 本轮问题.** R262 待办③：簇内 0xabefc0 / c4 / d0 / ff8 / ffc / abf000 / abf004 / abf00c 八个槽语义未定，含 0xabf008 守卫字节与 0x5b3b10 清理函数。判别观察 = 两条互斥解释：H1「整窗一个对象」要求槽连续且全部访问可被基址+偏移覆盖；H2「混装」要求部分槽只以绝对地址操作数出现（无任何指令把槽地址装入通用寄存器作基址）、分组宿主互不重叠、存在零引用洞。

**② 结论 H2 成立.** 23 个 4 字节槽、19 有引用、**4 洞**（0xabefcc / 0xabefd4 / 0xabeff4 / 0xabf014）；绝对形引用 54 条（W 27 / R 27）；把窗口地址装入通用寄存器仅 **2 处**且都是对象内部哨兵（0x5b3b73 → 0xabefe8、0x5b3bbe → 0xabefdc）；`mov ecx,<窗口槽>`（this 传递）**0 处** ⇒ 全窗**无 this 指针 ABI**，与 R260/R261 的 177 个 `c7 05 <abs>,V` 槽（164/177 有 this 直证）形状相反。密度：.data 4 字节槽基线 **2.258%（20156/892665）**、窗口 **82.6%（19/23）**、二项尾概率 P(X>=19 | n=23,p=0.02258) = **4.3e-28**（36.6 倍）。负控：窗口整体 +0x1000 → **0** 槽；.data 随机 200 槽 → 4 命中（期望 4.52）。

**③ GenericList 静态对象边界 0xabefd8..0xabeff4.** ctor **0x5b3ac0**（启动表项）7 条绝对写全在 +0x00..+0x18：+0x0c←0（0x5b3acc `89 0d`）、+0x04←0x7e1b0c（0x5b3ad2 `a3`）、+0x10←0x7e1b0c（0x5b3ad7 `a3`）、+0x14←0（0x5b3adc `89 0d`）、+0x18←0xabefdc（0x5b3ae2 `c7 05`）、+0x08←0xabefe8（0x5b3aec `c7 05`）、+0x00←0x7edf38（0x5b3af6 `c7 05`）。dtor **0x5b46e0** 最大位移 +0x10、ctor 末写 +0x18 ⇒ 跨度 **>= 0x1c**；右邻 +0x1c=0xabeff4 是零引用洞、0xabeff8 起由另一启动表项 **0x5b3aa0** 一次清 4 dword ⇒ 右边界 **0xabeff8**。两节点 next 互指对方 self（+0x08=0xabefe8、+0x18=0xabefdc）= 空表哨兵互指。

**④ 0x5b3b10 = _onexit 清理函数（方向订正 R262 的措辞）.** 注册：0x5b3ac7 `push 0x5b3b10` + 0x5b3b00 `call 0x7c978a`(_onexit) + `pop ecx; ret`。0x5b3b10 自身 `in_startup=False`、e8/e9 直接调用者 **0**、全 .text 立即数 0x5b3b10 仅 **1** 处（注册点）⇒ 唯一到达路径是 _onexit 链表。守卫 0xabf008 是**字节**标志（读-测-或-写，已设则 `jne 0x5b3bfa` 直接返回）⇒ 幂等。首条实质动作 0x5b3b2b 把 vptr 由派生 0x7edf38 降回基类 **0x7e1b04（?AVGenericList@@）**，随后按 +0x08/+0x10 两哨兵拆链、逐个 free、清零 +0x04..+0x18 ⇒ R262「同对象随后被改写」的改写者是**析构侧清理**（与 R259 host_first=析构同侧），不是另一个 ctor。

**⑤ COMDAT 折叠.** 0x5b46e0 与 GenericList 标量删除析构 **0x40e3e0** 前 **166 字节逐字节相同**；0x5b46e0 全 .text **零立即数引用**，唯一到达路径是 List<MixFileClass*> 表 **0x7edf38 的 slot0**（连续 .text 指针长度 = 1，下一 dword 0x7edf3c 已是下一表 COL 指针 0x805e30）⇒ 静态 List 销毁只能经虚调用。

**⑥ FPU 组 = 角度/坡度双向查表（本轮最重要的新增定性）.** 宿主全为启动表项、e8/e9 直接调用者各 0。链：0x5b2bc0 `fld 0xabef78 / fdiv 60.0 → 0xabefc8`；0x5b2be0 `1.0 / 0xabefc8 → 0xabefb0`；0x5b2c60 `(0xabef58−0xabef80) → 0x4cad50 → ×0xabef78 → ×0.5 → ftol → 0xabefd0`；0x5b2ca0 `fildl 0xabefd0 × 1/256 → 0x4cade0 → 0xabef88`；0x5b2d00 `fildl(0xabefd0×4)+0.5 → ftol → 0xabefc4`；0x5b2d60 `0xabefc0←0` 且 `mov eax,0x80 → 0xabefb8/0xabefbc`。**新增**：(a) **0x4cad50 = 角度→tan**：`fmull 0x7e8970`（实读 **651.8986469044033 = 4096/2π**）`→ ftol → and 0x80000fff → flds 0x85d0a4(,eax,4)`；表 **0x85d0a4 = tan(2πi/4096)**，signed **4094/4096**（仅 i=1024/3072 因 |tan|≈1.6e16 超 float 精度）、sign-flipped 匹配 0、表长 4096、终点 0x8610a4。(b) **0x4cade0 = 斜率→atan**：`fdivs 0x8650b8`（实读 **0.024413354694843292 ≈ 25/1024**）`→ ftol → abs → cmp 0x1001 → flds 0x8610b4(,eax,4)`，越界取 0x7e897c（**π/2**）并按符号 `fchs`；表 **0x8610b4 = atan(i×25/1024)**，**4095/4095 全匹配**（2e-5）、表长 4097、终点 **0x8650b8**（与除数常量**同址**）。⇒ 不是性能计时器；B 卡「不能定为计时器」成立，其「屏幕/格子尺度」猜测被表律替换为具体结论。

**⑦ 0xabf00c = 整数键 BST 根指针（全局共享注册表）.** 字节直证：`6a 10` push 0x10 → `e8` call **0x7c8e17**(operator new) → `89 7e 08` mov [esi+8],edi（key）→ `8b 15 0c f0 ab 00` mov edx,[0xabf00c]（根）；根空则写根并清左右子，否则 `39 7a 08` cmp [edx+8],edi / `7d 03` jge / `83 c2 04` add edx,4 / `e8` call **0x5b3ff0**（挂接）。⇒ 节点 **0x10 B**：left@+0 / right@+4 / key@+8 / value@+0xc。调用者：0x5b40b0 **116**（0x41caf7/0x41cb08/0x4279da/0x427a04…）、0x5b4270 **5**、释放 0x5b4310 **1**（0x6be28f）。同对象检验：6 个宿主函数体内链表槽立即数命中 **0**、对 0x5b3b10/0x5b3e97/0x5b4357/0x5b44a1 的 call 命中 **0**；随机 3 个 .text 入口反控亦 0 ⇒ 判据非恒真。

**⑧ 0xabf010 / 0xabf018 = 第二组角度标量.** 0x5b47a0 一次 `a3` 清 0xabf018 / 0xabf01c / 0xabf020 / 0xabf024；0x5b4870（启动表项）`fld 0x7edf60`（实读 **π/180**）`× 0x7e1730(90.0) → 0xabf010` ⇒ **0xabf010 = 90° 的弧度值**（两常量直证）；0x5b4850 `π/180 × 0x7e1728 → 0xabf038`；0x5b4890 `(0xabf010 − 0xabf038) → tan 查表 → ×0xabf030 → ×0.5 → ftol → 0xabf088`。

**⑨ 复算与两处自抓错（如实登记）.** 执行卡 #871 census.json 与主会话 m17 归一化比对 **diff = NONE**（19 槽 / 54 条 / 逐站点 R/W 全同）；m9 原始字节直搜的槽命中次数逐槽同。(a) m7 的读写判据用「按第一个逗号切 dst/src」，对 FPU 单操作数指令（fdivl/fldl/fildl 无逗号）整句落 dst 被判 W ⇒ 曾得 W=40/R=14；m17 改用助记符表后 **W=27/R=27**（site 集合不变，A 卡未受污染）。(b) 执行卡 #873 的 .rdata 常量读数把 dword 对当 float（「0x7e1718={1.0,22.0,30.0,44.0}」等）⇒ **该行作废**；双精度实读 2.0 / 256.0 / 1.0 / 90.0 / 0.5 / 1÷256 / 0.0 / 60.0 / π÷180 / 60.0 / π÷180；其余（函数边界、指令数、启动表归属、调用者计数、同对象 0 命中）复算成立；其产物落在 `_cards/_r263/B_groups/` 而非 `_r263/B_groups/`（路径如实登记）。

**⑩ 门禁.** check_disc sha 43edfbf5 → **d8ff3e28**（C16_FLOORS 增 309:6180、C16_FLOORS_SHA256 7d114846 → **10174cf2**），exit 0（297 节全钉、unpinned 0、min margin 0；C16d pin OK；C19 ok(e733f4fa/420759/R17_R131_FACTINDEX_V628)；C20 三路一致）；facts_floors exit 0（D0–D10 全 PASS，D7 items 367 / uniq 257 / lost 43 未变）；gate_runner exit 0（G3e 由 297 节重算一致 10174cf2）。

**⑪ 未取得 / 下轮.** ①0xabefc0 / 0xabefc4 的语义命名；②x87 helper 0x7c8fb0 / 0x4cac40 未定性（0xabef78 的产生式 `fld 256.0; fld 2.0; call 0x7c8fb0; fadd st,st; call 0x4cac40`）；③0xabf030 的写入者函数入口未定位（只知被 0x5b4890 读）；④0xabf00c 树的 value 字段无观察写点；⑤tan/atan 两表的调用方（哪些游戏逻辑用角度换算）未追。

**防 OOM 与并发.** 复用一次 objdump 全 .text 文本（1,392,516 条指令、3,980 条纯字节续行并入）流式解析；未对整段 .text 开 capstone detail=True；所有二进制读取走 pefile 直读 + 4/8 字节精确窗口；长任务带 timeout；收口 0 孤儿 objdump。并发峰值 2 (#871 / #873) ≤ MAX_SUBAGENTS。
"""
append('lead/next_re_20261117_r14/STATUS_BOARD.md', SEC, 0, 'board263')
after=open('lead/next_re_20261117_r14/STATUS_BOARD.md','rb').read()
print('lines after', after.count(b'\n'))
