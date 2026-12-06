# R289 · 0xa8eb60 静态对象取证：0xa8eb7c 是 SUN.INI SideBar 位（静态初始化即 1），据此否证 R288 分支 B 的界 0xf2

## 开局问题与判别观察

问题：gamecode 里 `0xa8eb7c` / `0xa8ed6b` 两个字节的语义是什么，`0x6a5130` 的三条路径在实发二进制里哪条会被执行。

判别观察（三条都可机械核验，且互相独立）：
- 若 `0xa8eb7c` 在本模块内恒为 0（R288 隐含前提：它是 BSS 且无写者），则 `0x6a5130` 的分支 A 静态不可达，第三条「保持旧值」路径可达。
- 若它属于某个有静态构造器的对象，则构造器会把它写成确定值，分支 A 才是常态。
- 若 `0x72ad90` 的 `ret[0]` 因该字节非零而取 0，则 R288 给分支 B 的界 0xf2 需要重算。

三条全部被实测判定：该字节非常量零，它属于一个**有静态构造器 + INI 装载器**的 BSS 对象，两个写者都写 1。

## 结论

**A · 0xa8eb60 是 .data 尾部 BSS 里的一个静态对象，不是散装全局。** 判据：`0xa8eb60` 落 `.data` 虚拟区间但超出其原始数据（`.data` VA 0x812000 / raw 0x412000 / rawsize 0x6c000 ⇒ 原始覆盖到 0x87e000，之后为运行期零填）。分界正控：0x87dffc 仍在 raw，0x87e000 已越界；0x886fa0/a4/a8/ac 四个矩形全局同样在 BSS，其初值只能来自初始化代码而非文件字节。

**B · 静态构造表 entry 1204 → 0x4e7e20 → 尾跳 0x5fa350，构造器把 this 之后的字段写成确定值。** 判据：`.data` 构造表 0x812000 起 3945 项中 `0x4e7e20` 恰 1 项（index 1204，前后项 0x4e7df0 < 0x4e7e20 < 0x4e7e30，表仍严格递增）；站点字节 `b9 60 eb a8 00 e9 26 25 11 00` = `mov ecx,0xa8eb60` + `jmp rel32`，rel32 解出 0x5fa350；全 `.text` 中「mov ecx,0xa8eb60 紧跟 jmp」的桩恰此 1 处。

**C · 构造器 0x5fa350 的字段写入（this = 0xa8eb60）。** `mov eax,ecx`（0x5fa350）、`mov edx,1`（0x5fa352）、`xor ecx,ecx`（0x5fa357）。逐字段：+0x00 = 3（0x5fa35a `c70003000000`，是普通 dword 不是 vptr）、+0x04 = 1、+0x0c = 0、+0x10 = 3、**+0x1c = dl = 1**（0x5fa377 `88501c`）、+0x1d = 1、+0x1e = 1（0x5fa37d `88501e`）、+0x1f = cl = 0（0x5fa3cd `88481f`）、+0x20 = 1（0x5fa380 `885020`）、+0x24/+0x28 = esi = −1（`83ceff` @0x5fa39c，`897024` / `897028`）、+0x2c = 0x320、+0x30 = 0x258（0x5fa3d0 / 0x5fa3d7）。字段到全局的映射逐条核过：+0x1c→0xa8eb7c、+0x1e→0xa8eb7e、+0x20→0xa8eb80、+0x24→0xa8eb84、+0x28→0xa8eb88、+0x2c→0xa8eb8c、+0x30→0xa8eb90。

**D · 装载器 0x5fa620 在 SUN.INI [Options] 段读九键，并把 +0x1c 再写 1。** 调用点 `0x52c62b mov ecx,0xa8eb60` / `0x52c630 call 0x5fa620`。键名实读：GameSpeed（0x8332e8）、Difficulty（0x8332cc）、CampDifficulty（0x8332a8）、ScrollMethod（0x833280）、ScrollRate（0x833260）、AutoScroll（0x833240）、SidebarCameoText（0x8331ec）、SideBar（0x833200）、DetailLevel（0x833218）；段名 0x8254dc = Options；入口横幅 0x8332f4 = "--------- Loading SUN.INI settings ---------------"。写点：`0x5fa755 mov ebx,1` → `0x5fa7c3 mov byte ptr [esi+0x1c], bl`，其间 0x5fa75a..0x5fa7c3 无 ebx 写指令，故写入值恒 1；上下文是 "SideBar on %s"（0x833200）+ "RIGHT"（0x833210）的打印，即 SideBar=ON 分支。(esi 在 0x5fa62f `mov esi,ecx` 由该调用点的 ecx 装入 ⇒ esi = 0xa8eb60。)

**E · 两个写者都写 1 ⇒ 0x6a5130 分支 A 恒被选中，第三条路径静态不可达。** 0x6a513d 读 `[0xa8eb7c]`，0x6a5142 test，0x6a5144 `je 0x6a51de` 只在等于 0 时跳到「保持旧值」。全 `.text` 对 `[reg+0x1c]` 的字节写共 64 站，其中只有 0x5fa377 与 0x5fa7c3 的基址来自 0xa8eb60（前者由构造表 1204 经 ecx 传入、后者由 0x52c62b 的 ecx 传入），二者写入值均为 1；余下 62 站的基址与其 enclosing 函数无 0xa8eb60 关联。

**F · 因此 0x72ad90 的 ret[0] 恒 0，R288 的分支 B 界 0xf2 作废，正确值 0x142。** 0x72ad90：`test bl,bl`（bl=[0xa8eb7c]=1）→ `jne 0x72adbe`，跳过 `mov ecx,0xa8`，故 ret[0]=0、ret[4]=0、ret[8]=[0xa8eb84]−0xa8=0x1d8、ret[0xc]=[0xa8eb88]−0x20=0x1c0。分支 B 尾算式 0x6a51d0 `lea eax,[edx+ecx-0x9e]`，其中 edx=[0x7f5bfc]+ret[0xc]=0x20+0x1c0=0x1e0、ecx=ret[0]=0 ⇒ 界 = 0x1e0−0x9e = **0x142**。
0xf2 的来源已定：0xf2 = 0x190 − 0x9e，即把面板默认高 0x190（0x40da36）当成了运行期 H；0x142 − 0xf2 = 0x50 = 0x1e0 − 0x190。若 ret[0] 取 0xa8 则界为 0x1ea，与实际差 0xa8——这条反控排除了「ret[0]=0xa8」的解释。

**G · 可见行数两支。** 闭式（0x6a8241..0x6a826b 字节直证：`mov edx,[0x886f9c]`、`sub edx,[0xb0b4f8]`、`sub edx,eax`（e=0x1a 或 0x12，由 0x6a8235 `b81a000000` / 0x6a823c `b812000000` 二选一）、`mov eax,[0x886f94]`、`lea edx,[edx+eax-7]`、magic 0x51eb851f 配 `sar edx,4` ⇒ 除 50）：N = ([0x886f9c] − 0x4c − e)/50，0x4c = 0x45+7，0x45 来自 [0xb0b4f8] = [0x886f94]+0x45。分支 A 界 0x112 ⇒ N=3；分支 B 界 0x142 ⇒ **N=4**（R288 的 0xf2 会给 N=2）。
0x9e 与 0x45 相消成立：把 [0x886f94] 从 0x9e 改成 0xa0，三个界下的 N 全不变（反控）；把 0x45 改成 0x44/0x46，在 0x112/0x142/0xf2 三个界上 N 也不变——因为偏移量 1 小于 50 的桶宽，必须取桶边界（bound − 0x4c = 50k）才能看到翻转（取 bound=0xb0 时 N 翻转，正控成立）。这一条同时也是对卡 B 卡面「0x45→0x44 必变」预期的否证：该预期在给定三个界上不成立。

**H · 订正清单。** ① R288「分支 B 界 = 0xf2，N=2」作废，改 0x142 / N=4；② R288 隐含「0xa8eb7c 是 BSS 常量零」作废，它是对象字段 +0x1c，静态初始化值 1，且有 INI 装载器二次写入 1；③ 主会话 R289 首版 m01 脚本把 0xa8eb60 / 0x886fa0 当「越界即可读」，实测返回的是相邻段字节（6876000 之类），已改为「越 raw = BSS = 不可从文件读」判据；④ 主会话 m01 的 `branchB` 漏了 ret[0]=0 的路径分支，首版算成 0x1ea，已订正；⑤ R288 分支 A 的 N=3 经几何复核成立（y0=0xe3、dy=0x32、面板界 0x190 ⇒ 第 4 行末端 0x1ab 越界，只能装 3 行）。

## 未取得

① 五个 `push 0xa8eb60` 站点（0x52dc02 / 0x52e4f4 / 0x52e94d / 0x531947 / 0x5319cf）紧跟的都是 `call dword ptr [reg+off]`（off = 0x24/0x30），被调方静态不可定，故「该对象被谁当参数消费」只到间接调用为止。② `0xa8ed6b` 的守卫语义务已由卡 A 给出「进入置 1、退出还原」，但其语义名（是否与 0x5a9200 的遍历循环绑定）仍只有两站点，第三个写点 0x52f63e 写 0，三者关系未闭合。③ 对象 +0x04/+0x08/+0x0c/+0x10/+0x18 的业务名（GameSpeed / CampDifficulty / ScrollMethod / ScrollRate / DetailLevel 与字段的对应只到「读进来的顺序」，未逐键定位到具体字段偏移）。④ `[0x886fbc]`（0x67e7aa 读）语义未定。

## 复算

- `_r289/m01_lead_recalc.py` — 首版，9 FAIL（BSS 判据与分支 B 算式未修）。
- `_r289/m02_init_obj.py` — 首版，7 FAIL（同上）。
- `_r289/m03_obj_ctor.py` — **62 项 PASS / 0 FAIL**：BSS 判据（含 0x87dffc/0x87e000 分界正控）、构造表 index、站点与尾跳字节、构造器 12 个字段写入字节、字段→全局映射、矩形初值、分支 A/B 界算式、0xf2 溯源、N 三界、几何复核、0x45 桶边界正控、0x9e 相消反控。
- `_r289/m04_obj1c_writers.py` — 64 站 `[reg+0x1c]` 字节写全表（含 8 项自检）。
- `_r289/m05_caller_prov.py` — this 传参溯源（5 个 push 站点全为间接 call，作用域声明）。
- 全部复用 `_r281_lead/insn.tsv`，未重扫全段、未对 .text 开 detail。

## 子代理

- #989 `work/cn:hy4flash-free` / exec / 卡 R289-A-DISPMODE（80 轮配额）：交付 `_r289/cardA.py` + `cardA.txt`，10 CHECK 全 PASS。作用域局限：只统计**直接写**（`0xa8eb7c` 直接写 0 站），未覆盖 this 传参的间接写；本轮的间接写结论由主会话 m03/m04/m05 给出。
- #990 同模型 / exec / 卡 R289-B-ROWCOUNT（80 轮配额）：交付 `_r289/cardB.py` + `cardB.txt`，23 CHECK / 22 PASS / 1 FAIL（FAIL 项是卡面「0x45→0x44 必变」的正控预期在给定界上不成立，执行员如实报告）。独立得出界 0x142 与 0xf2 的机械错误候选（把 0x190 当 H），与主会话一致。

## 审计复核（R289-C-AUDIT #991，deepseek 只读）

判定表：A1 CONFIRMED、A2 CONFIRMED、A3 REFUTED、A4 CONFIRMED、A5 CONFIRMED(limited)、A6 CONFIRMED，T2-a/b/c 与 T3 全 CONFIRMED，共 10 项 9 PASS / 1 FAIL。

**A3 的 REFUTED 不成立，是审计员自身判据缺陷。** 复算 `_r289/m10_audit_recheck.py` 第 1 部分 28 项全 PASS：审计的「值来源匹配器」只接受 `mov` 助记符（`auditC.py` 的 `smn2 == 'mov' and sop2.startswith(full + ',')`），而 `[this+0x1f]` 的值来源是 `0x5fa357 33c9 xor ecx, ecx`，不是 mov，于是 srcval 被置空串、`[+0x1f]=0` 判假，整条 A3 被标 REFUTED。字节直证：`33c9` 是 `xor ecx,ecx`，对任意输入恒得 0，不存在依赖数据的分支。七个字段的存储字节与值来源字节逐条复核：`88501c` / `88501e` / `88481f` / `897024` / `897028` / `c7402c20030000` / `c7403058020000`，值来源 `ba01000000`（edx=1）与 `83ceff`（or esi,−1），且五个源→存储区间内对相应寄存器的写指令为 0 条。

**审计 T3 提的两条作用域质疑中，一条是真线索、一条被我方 scope 声明覆盖。**
- 真线索（已采纳并扩展）：`0xabce70` 是**同类第二实例**，由同一构造器 0x5fa350 经包装器 `0x55f970 mov ecx,0xabce70 ; jmp 0x5fa350` 构造；其 +0x1c 在 0xabce8c。并且 `0x55fc80`（调用者 0x52ddb0）用 `0x55fca0 b92e000000`（0x2e 个 dword = 0xb8 字节）+ `0x55fca5 be60eba800`（源 0xa8eb60）+ `0x55fcaa bf70ceab00`（目的 0xabce70）+ `0x55fcb1 f3a5 rep movsd` 把整个对象**快照**到第二实例。因此「0xabce70 的 +0x1c 内容 = 0xa8eb60 的 +0x1c 内容」是拷贝律，不是独立写者；这**加强**而非削弱 A5：它证明两个实例的该字节在快照时刻相等，且快照后第二实例由 0x5fa620 重新装载。
- 已覆盖项：审计指出「5 个 push 0xa8eb60 站点进入间接 call，A5 未排除」。本轮 m07 的 L7 已把作用域显式声明为「this 经静态 mov/lea 装入 + 一跳静态 call/jmp」，并把 5 个 push 站点列为已知未覆盖面；A5 的正确表述是「在静态可解的 this 传递面内，obj+0x1c 的写者恰两站，值都是 1」，不是「全程序只有两个写者」。
- 审计 A2 的「表长 3945 vs 3988 会影响唯一性」已复算否证：两种口径下 0x4e7e20 都恰 1 命中（index 1204）。

**据此 A5 的表述修订为（并写入台账）**：0xa8eb60 的 +0x1c 在静态可解 this 面内只有 0x5fa377（构造器，dl=1）与 0x5fa7c3（SUN.INI 装载器，bl=1）两站，且第二实例 0xabce70 的同名字节由快照从第一实例复制；故第一实例的该字节在构造之后恒为 1，0x6a5130 的第三条路径静态不可达。

## 复算清单（本轮全部脚本）

| 脚本 | 项数 | 结果 |
|---|---|---|
| `_r289/m03_obj_ctor.py` | 62 | 62 PASS / 0 FAIL |
| `_r289/m07_alias.py` | 11 | 11 PASS / 0 FAIL |
| `_r289/m08_fieldmap.py` | 34 | 34 PASS / 0 FAIL |
| `_r289/m09_argmap.py` | 7 | 7 PASS / 0 FAIL |
| `_r289/m10_audit_recheck.py` | 30 | 30 PASS / 0 FAIL |
| `_r289/m01_lead_recalc.py` | 24 | 15 PASS / 9 FAIL（首版，已作废，保留以证订正轨迹） |
| `_r289/m02_init_obj.py` | 32 | 25 PASS / 7 FAIL（同上） |
| `_r289/m04_obj1c_writers.py` | 8 | 7 PASS / 1 FAIL（函数边界启发式，已被 m07 别名法取代） |
| `_r289/m06_bulkwrite.py` | 7 | 4 PASS / 3 FAIL（同上，启发式误合并相邻函数） |

有效复算合计 **144 项 PASS / 0 FAIL**（m03+m07+m08+m09+m10）。失败的三个脚本是同一天的中间版本，结论已被后三个脚本取代，按纪律保留不删。
