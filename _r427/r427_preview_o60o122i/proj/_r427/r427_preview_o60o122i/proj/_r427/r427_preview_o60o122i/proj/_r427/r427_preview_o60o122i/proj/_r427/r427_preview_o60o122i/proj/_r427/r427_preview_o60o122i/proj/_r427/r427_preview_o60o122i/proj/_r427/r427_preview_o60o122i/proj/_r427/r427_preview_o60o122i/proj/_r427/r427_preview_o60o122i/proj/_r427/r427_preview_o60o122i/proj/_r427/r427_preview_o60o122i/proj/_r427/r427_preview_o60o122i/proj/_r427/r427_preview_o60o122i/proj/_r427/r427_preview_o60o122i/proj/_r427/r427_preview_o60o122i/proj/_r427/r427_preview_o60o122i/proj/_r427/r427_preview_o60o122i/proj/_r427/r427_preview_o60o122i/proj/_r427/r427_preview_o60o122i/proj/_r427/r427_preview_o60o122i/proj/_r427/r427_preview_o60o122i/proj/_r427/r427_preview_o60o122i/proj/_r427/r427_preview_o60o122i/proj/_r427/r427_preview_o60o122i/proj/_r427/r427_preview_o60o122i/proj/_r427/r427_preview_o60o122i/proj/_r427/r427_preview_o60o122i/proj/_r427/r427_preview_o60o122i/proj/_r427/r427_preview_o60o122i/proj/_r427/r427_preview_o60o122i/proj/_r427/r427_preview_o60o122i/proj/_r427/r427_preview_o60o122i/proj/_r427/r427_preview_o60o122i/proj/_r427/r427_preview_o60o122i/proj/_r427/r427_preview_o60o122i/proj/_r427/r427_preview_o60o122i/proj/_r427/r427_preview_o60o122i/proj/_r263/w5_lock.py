import sys
sys.path.insert(0,'_r263')
from w1_append import append
SEC = """
## QZ · R17 第 263 轮（2026-11-30）· 0xabefc0..0xabf018 静态簇结案：窗口非单一对象（4 洞 / 0 处 this ABI / 82.6% vs 2.258% 基线）、GenericList 边界 0xabefd8..0xabeff4 与 _onexit 清理者 0x5b3b10、FPU 组 = tan/atan 查表、0xabf00c = 整数键 BST

**Q1 窗口不是单一对象.** 23 槽 / 19 有引用 / 4 洞（0xabefcc / d4 / 0xabeff4 / 0xabf014）；绝对形 54 条（W27/R27）；`mov|lea reg,<窗口>` 仅 2 处且都是内部哨兵（0x5b3b73→0xabefe8、0x5b3bbe→0xabefdc）；`mov ecx,<窗口槽>` **0 处** ⇒ 无 this ABI，与 R260/R261 的 177 个绝对槽形状相反。密度基线 2.258%（20156/892665）、窗口 82.6%、P(X>=19|n=23,p=.02258)=4.3e-28；负控 +0x1000 → 0 槽、随机 200 → 4 命中。

**Q2 GenericList 静态对象边界.** ctor 0x5b3ac0（启动表项）7 写全在 +0x00..+0x18（a3 形两条：0x5b3ad2→+0x04、0x5b3ad7→+0x10，均 0x7e1b0c；c7 05 三条：0x5b3ae2→+0x18=0xabefdc、0x5b3aec→+0x08=0xabefe8、0x5b3af6→+0x00=0x7edf38；89 0d 两条 →+0x0c=0、+0x14=0）。dtor 0x5b46e0 最大位移 +0x10 ⇒ 跨度 >= 0x1c；+0x1c 是零引用洞、0xabeff8 由另一表项 0x5b3aa0 清 ⇒ 右边界 0xabeff8。

**Q3 0x5b3b10 = 析构侧 _onexit 清理（非第二 ctor）.** `push 0x5b3b10`（0x5b3ac7）+ `call 0x7c978a`(_onexit, 0x5b3b00)；0x5b3b10 `in_startup=False`、直接调用者 0、立即数仅 1 处。守卫 0xabf008 字节标志幂等。0x5b3b2b 把 vptr 由 0x7edf38 降回 0x7e1b04（?AVGenericList@@）⇒ R262「随后被改写」的改写者是析构侧。

**Q4 COMDAT 折叠.** 0x5b46e0 与 0x40e3e0 前 166 B 逐字节同；0x5b46e0 零立即数引用，唯一到达 = 0x7edf38 slot0（连续 .text 指针长 1，0x7edf3c 已是下一表 COL 0x805e30）。

**Q5 FPU 组 = 角度/坡度双向查表.** 0x4cad50 角度→tan（×4096/2π=651.8986469 → ftol → `and 0x80000fff` → `flds 0x85d0a4(,eax,4)`），表 0x85d0a4 = **tan(2πi/4096)** signed 4094/4096、长 4096、终点 0x8610a4；0x4cade0 斜率→atan（÷0.024413355≈25/1024 → abs → cmp 0x1001 → `flds 0x8610b4(,eax,4)`，越界取 π/2 并 fchs），表 0x8610b4 = **atan(i×25/1024)** 4095/4095、长 4097、终点 0x8650b8（与除数常量同址）。⇒ 非计时器。

**Q6 0xabf00c = 整数键 BST 根.** `push 0x10; call 0x7c8e17` → `mov [esi+8],edi`；根 `mov edx,[0xabf00c]`，空则写根，否则 `cmp [edx+8],edi / jge / add edx,4 / call 0x5b3ff0`。节点 0x10 B：left@+0/right@+4/key@+8/value@+0xc。调用者 116/5/1。同对象检验 6 宿主内链表槽 0 命中、三个 List 读函数 call 0 命中，随机入口反控 0。

**Q7 0xabf010 = 90° 弧度.** 0x5b4870 `π/180(0x7edf60) × 90.0(0x7e1730) → 0xabf010`；0x5b4850 `π/180 × 0x7e1728 → 0xabf038`；0x5b4890 `(0xabf010−0xabf038) → tan → ×0xabf030 → ×0.5 → ftol → 0xabf088`；0x5b47a0 清 0xabf018/1c/20/24。

**自抓错（登记）.** (a) m7 读写判据按首个逗号切 dst/src，对 fdivl/fldl/fildl 单操作数指令全错（W40/R14），m17 改助记符表后 W27/R27，site 集合不变；(b) 执行卡 #873 的 .rdata 常量读数把 dword 对当 float 读 ⇒ 该行作废（双精度实读 2.0/256.0/1.0/90.0/0.5/1÷256/0.0/60.0/π÷180/60.0/π÷180），其余项复算成立；其产物落在 `_cards/_r263/B_groups/`。

**门禁.** check_disc sha 43edfbf5 → **d8ff3e28**（C16_FLOORS += 309:6180，C16_FLOORS_SHA256 7d114846 → **10174cf2**），exit 0（297 节全钉、unpinned 0、min margin 0；C19 ok(e733f4fa/420759/V628)、C20 三路 ok）；facts_floors exit 0（D0–D10）；gate_runner exit 0（G3e 由 297 节重算一致）。

**子代理.** #871 hy4flash-free/exec（A_cluster：23 槽普查 + 两项负控 + 两项正控，产物 census.json/census.txt/negatives.json/REPORT.md）；#873 hy4flash-free/exec（B_groups：13 个宿主片段边界 + 指令数 + 立即数 + call + 启动表归属 + 调用者计数 + 同对象 0 命中，常量读数行作废）；两卡均 succeeded。本轮无 deepseek 审计（未派），全部数字由主会话 m1–m21 自写脚本复算并保留两处订正前后对照。

**未取得.** 0xabefc0 / 0xabefc4 命名；x87 helper 0x7c8fb0 / 0x4cac40 未定性；0xabf030 写入者函数入口未定位；0xabf00c 树 value 无观察写点。
"""
append('lead/LEAD_LOCK', SEC, 137, 'qz')
