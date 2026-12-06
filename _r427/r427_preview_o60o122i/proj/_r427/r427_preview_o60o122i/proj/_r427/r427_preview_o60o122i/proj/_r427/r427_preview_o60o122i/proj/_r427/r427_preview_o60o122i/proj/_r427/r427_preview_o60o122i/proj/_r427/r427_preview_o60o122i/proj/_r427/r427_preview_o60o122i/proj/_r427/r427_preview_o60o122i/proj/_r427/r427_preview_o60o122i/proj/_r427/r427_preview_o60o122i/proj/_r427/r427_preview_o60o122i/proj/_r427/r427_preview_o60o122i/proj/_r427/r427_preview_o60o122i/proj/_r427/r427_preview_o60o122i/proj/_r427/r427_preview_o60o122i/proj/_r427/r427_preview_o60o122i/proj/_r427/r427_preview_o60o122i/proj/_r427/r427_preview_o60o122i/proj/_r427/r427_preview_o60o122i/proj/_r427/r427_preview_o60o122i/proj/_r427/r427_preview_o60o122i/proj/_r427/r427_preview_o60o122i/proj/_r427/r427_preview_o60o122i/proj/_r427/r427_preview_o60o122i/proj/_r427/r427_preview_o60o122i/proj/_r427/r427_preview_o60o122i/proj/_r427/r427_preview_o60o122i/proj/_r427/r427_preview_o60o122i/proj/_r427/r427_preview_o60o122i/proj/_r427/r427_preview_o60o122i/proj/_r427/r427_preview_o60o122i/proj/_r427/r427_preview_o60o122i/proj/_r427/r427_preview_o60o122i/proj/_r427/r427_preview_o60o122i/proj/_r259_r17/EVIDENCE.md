# R259 · 宿主判据的三条独立检验：R258「8 张」被证伪为「6 组多宿主 + 判据本身无鉴别力」

## 0 · 本轮问题与可区分观察

R258 用一条判据（同寄存器 disp0 装宿主表在前 / 窗口 4096B / 禁 jmp,jcc,ret）从 98 张违例表里挑出 8 张，
宣称「成员子对象表的宿主类身份已石锤」。R259 要回答两个问题：

**Q-A：那 8 张的宿主是「唯一一个类」吗？** 可区分观察：同一张成员表 V 在同一位移 disp 上，
是否被**多个互不相同的类**的装表序出现过。若出现且这些类两两在 RTTI 基类闭包下可比（成链），
则「唯一宿主」表述为错，正确单位是「宣告该成员的类 + 同槽位的多个具体宿主」。

**Q-B：R258 那 11 个宿主装表点，真的是构造函数吗？** 可区分观察：函数体里是否同时出现
`test BYTE PTR [esp+X],1` 与 `call 0x7c8b3d`（operator delete）——这是 MSVC scalar deleting destructor 的签名；
以及末尾是否把 `[reg+0]` 换成宿主表的**祖先类**表（析构时恢复基类 vtable）。

## 1 · Q-B 先做：11 个宿主点里 4 个不在构造函数里（⚠ 本节结论被 §9.1 修订：顺序证据方向相反）

判据 D1（deleting-dtor 签名）与 D2（基类 vtable 回收）。实测（_r259_r17/m10_ctor_vs_dtor.py）：

| 分类 | 站点数 | 站点点位 |
|---|---|---|
| D1 deleting destructor | 3 | 0x65aeb3、0x4f3f63、0x765606 |
| D2 基类回收（非 D1） | 1 | 0x6f4721（函数末尾换回 0x7edcc0 MissionClass） |
| 合计非构造 | **4** | |
| 纯构造 | 7 | |

负控：把「祖先类」判据换成随机表后，D2 命中 0/11；D1 在全体 31,082 个函数里的基线是 248 个 = 0.8%，
即 D1 不是恒真签名（若恒真应接近 100%）。

字节直证（0x65aeb0 起，RadioClass 一族）：

```
65aeb1  mov  esi,ecx
65aeb3  c7 06 08 05 7f 00        mov [esi],0x7f0508        ; RadioClass  ← R258 记的"宿主点"
65aeb9  c7 46 04 ec 04 7f 00     mov [esi+4],0x7f04ec
65aec0  c7 46 08 e4 04 7f 00     mov [esi+8],0x7f04e4
65aec7  c7 46 0c dc 04 7f 00     mov [esi+0xc],0x7f04dc
65aed4  c7 86 e0 00 00 00 0c 18 7e 00   mov [esi+0xe0],0x7e180c  ; 成员 VectorClass<TechnoClass*>
...
65af10  mov  ecx,esi
65af12  c7 06 c0 dc 7e 00        mov [esi],0x7edcc0        ; 换回 MissionClass（祖先）
65af2d  call 0x5f3b80                                      ; 基类析构
65af32  test BYTE PTR [esp+0x8],0x1                        ; D1 签名
65af3a  call 0x7c8b3d                                      ; operator delete
```

⇒ 这是**析构**序：先重装本类 vtable、内联展开成员析构（含成员 vtable 重装与清零），
最后恢复基类 vtable 再调基类析构。R258 把它称作「构造函数」是错的；成员身份结论本身不受影响，
但 R258 报的「跨度 11B–110B」「同函数归属 11/11」这些量测的是**析构代码的距离**，不是构造序。

另两个 D1 站点的字节同样直证（均以 `f6 44 24 08 01` + `call 0x7c8b3d` 收尾）：

```
4f3f61  mov  esi,ecx
4f3f63  c7 06 ac a6 7e 00        mov [esi],0x7ea6ac        ; GraphicMenuShortcutItem  ← R258 的"宿主点"
4f3f6e  c7 46 10 ec 37 7e 00     mov [esi+0x10],0x7e37ec   ; 成员 VectorClass<unsigned>
4f3f9b  call 0x4f3a70                                      ; 基类析构
4f3fa0  f6 44 24 08 01           test BYTE PTR [esp+0x8],0x1
4f3fa8  call 0x7c8b3d                                      ; operator delete

765601  mov  esi,ecx
765606  c7 06 3c 6f 7f 00        mov [esi],0x7f6f3c        ; Campaign@WDT  ← R258 的"宿主点"
765614  c7 46 18 7c 6f 7f 00     mov [esi+0x18],0x7f6f7c   ; 成员 VectorClass<rc_ptr<Conflict>>
765645/765653  依次 mov [ecx],0x7f6f74 / 0x7f6f6c           ; 两个子对象 vtable 回收
765660  call 0x65d660
765665  f6 44 24 08 01           test BYTE PTR [esp+0x8],0x1
76566d  call 0x7c8b3d                                      ; operator delete
```

注意 0x4f3f63 那个析构**没有**祖先表回收（D2 = False），即 D1 与 D2 是两条独立签名，
不是同一条的两个说法：3 个 D1 站点里只有 1 个同时命中 D2。

## 2 · Q-A：8 张的宿主不是唯一类，而是「链 + 同槽位多实例」（⚠ 本节结论被 §9.3 修订：站得住的多宿主组只有 2 组）

先把 R258 的归因修正掉（排除 D1/D2，_r259_r17/m11_chain_fix.py，三种口径）：

| 口径 | 多宿主组 | 组内两两成链 | 随机宿主负控（2000 次抽取） |
|---|---|---|---|
| raw_last（= R258/m4） | 6 | 6/6 = 100% | 92/12000 = 0.767% |
| fixed（排除 D1/D2） | 5 | 5/5 = 100% | 82/10000 = 0.82% |
| first_install | 5 | 5/5 = 100% | 82/10000 = 0.82% |

修正后仍有 5 组多宿主（_r259_r17/m11_chain_fix.json 的 multi_fixed）：

| 成员表 | 位移 | 同槽位的多个宿主 |
|---|---|---|
| VectorClass<TechnoClass*> | 224 | RadioClass、TechnoClass |
| List<INISection@INIClass> | 12 | INIClass、CCINIClass |
| GenericList | 12 | INIClass、CCINIClass |
| INoticeSource | 12 | AbstractClass、TaskForceClass |
| INoticeSink | 8 | AbstractClass、TaskForceClass |

RTTI 侧核对（_r259_r17/m7_rtti_recheck.py，独立解析 COL/CHD/BCD）：
TechnoClass 的 BCD 链 = [TechnoClass, RadioClass, MissionClass, ObjectClass, …] ⇒ RadioClass 是其祖先；
CCINIClass 链 = [CCINIClass, INIClass] ⇒ INIClass 是其祖先。5 组全部两两可比，
随机宿主负控 0.767%/0.82% ⇒ 判据不是恒真。

⇒ **R258 的「宿主 = 唯一类」表述被证伪**：正确的是「(成员表, 位移) 槽 → 宣告该成员的类 + 若干具体宿主，
后者必须构成一条 RTTI 继承链」。R258 报的 8 张里，RadioClass 与 TechnoClass 是同一槽的两个宿主，
不是两个独立宿主类。

## 3 · 槽位唯一性：25 条冲突 100% 可解释，0 条真冲突

按 (宿主, 位移) 槽分组后，全局有 25 个槽被两张不同表占用（_r259_r17/m4_chain_law2.json、m5_slot_law.py）。
分类：23 条是**同族不同模板实参**（DynamicVectorClass<T> / VectorClass<T> / TypeList<T> 三兄弟，
同一对象的派生视图与基类视图各装一次）；另 2 条是 **List<INISection> : GenericList** 的基/派生关系。
合计 25/25 = 100% 可解释，真冲突 0。随机置换表身份负控 359/50000 = 0.718%（m5）/309/50000 = 0.618%（m8 独立工具链）。

## 4 · 反向结果：R258 判据（及其放宽版 FS）本身没有鉴别力

执行卡 A（hy4 免费，43 轮）实现「顺序无关、距离无关、控制转移不断链」的 FS 判据：

| 量 | 卡 A（capstone） | 主会话复算（objdump 第二工具链） |
|---|---|---|
| FS 命中表数 | 76 | 76 |
| token 随机负控（表级） | 77.55% × 3 seed | 77.55% × 3 seed |
| token 随机负控（站点级） | — | 62.14%（174/280）与真值 62.14% 相同 |
| 8 张是否保留 | 8/8 | 8/8 |

关键点（_r259_r17/m12_ctrl_tables.py）：**随机化表身份后，站点级命中数与真值完全相同（174/280）**。
这不是「判据命中率虚高」，而是「判据根本不读表身份」——FS 只检查「同函数同段内存在某个 disp0 装表点」。
二者的工程含义不同：前者说明判据有偏，后者说明判据**不含宿主身份信息**，任何基于它的宿主归属都不可用。

顺序偏置（_r259_r17/m9_fs_calib.py，两种仲裁口径并列）：
「存在早于的候选」41 张 / 「存在晚于的候选」44 张；「取最近候选后判早晚」36 / 44。
卡 A 报 41/44 是 any-early 口径，m6 报 36/44 是 nearest 口径，**差异纯属仲裁规则**，非计算错误。

## 5 · 上界检验（⚠ 本节被 §9.4 推翻：恒真，零信息量）

用「同函数内对同一 this 寄存器的最大存点位移 M」给宿主定上界：8 对 11 站点全部 disp ≤ M（m13_extent.py），
最小余量 8B（0x7eea94: M=88, disp=68）。此检验通过了所有候选，但因 M 由含随机位移的写指令决定，
它对「错误的宿主」也几乎必然成立 ⇒ **只能作一致性检查，不能作独立证据**。本轮如实登记为弱证据。

## 6 · 子代理与双工具链

| 任务 | 模型 | 轮次 | 时长 | 结果 |
|---|---|---|---|---|
| #855 执行卡 A（FS 判据） | hy4flash-free / exec | 43 | 10.48 分（OVERTIME vs 8.0 预算） | succeeded，自测 19 正控 0 反控 |
| #856 执行卡 B（RTTI 链） | hy4flash-free / exec | 24 | 6.18 分 | succeeded，Q1 1214/1214 解析成功 |
| #857 跨家族审计 | deepseek / audit | 见 §7 | — | — |

主会话独立复算（规则 D，全部用 objdump 第二工具链，不复用卡内 json）：
m6（FS 76 / 62.14% / 36-44 / 8 对 8/8）、m7（1214 解析、H_in_V 0/8、V_in_H 0/8、伪 vtable 2.00%）、
m8（6 组 6/6、25 槽 25/25、负控 0.767% / 0.618%）、m12（表级 77.55%、站点级 62.14% 与真值相同）。
与卡 A 的表级 77.55%、卡 B 的 0/8 与 0/8 逐项一致；站点级唯一分歧（卡 A 未报）由 m12 补测。
卡 B 报伪 vtable 命中 3.00%，主会话复算 2.00%（seed 相同、样本 100），差异来自 rdata 端点取法，非结论分歧。

## 6b · 跨脚本自测与一致性（_r259_r17/m14_controls.py）

本轮 14 个脚本里，m1/m5/m6/m7/m10 自带 self_test 并在 main 里调用；m2/m3/m4/m8/m9/m11/m12/m13
原本没有独立自测（只靠主流程断言）。补一张横向检查：

| 检查 | 实测 |
|---|---|
| 5 个脚本各自实现的 mem_base 在 6 正例 6 反例上逐字相同 | 是（0 分歧） |
| 8 组跨脚本数字一致性（stores、多宿主组数、FS 命中、违例表数、槽冲突数、配对数） | 0 不一致 |
| 反控 A：把 mem_base 换成恒返回 (esi,0x100) 的桩 | 被抓出（12/12 反例全判错） |
| 反控 B：把 m6 的 FS_hit 人为 +1 后与 m9 比 | 被抓出 |
| all_ok | true |

顺带修掉一处真实缺陷：m8 原先把 mem_base 定义在 main 内部（闭包），导致无法被横向比对，
已提升为模块级；提升后 m8 重跑逐数不变（6 组 6/6、25 槽 25/25、负控 0.618%）。

## 7 · 门禁：C16b 3 个未钉节已重钉（本轮到门禁侧唯一改动）

基线单 FAIL：`C16b unpinned sections 3 > 2 (ids [302, 303, 304])`。
处理：把 302/303/304 按当前正文大小的 75% 钉入 C16_FLOORS（1962 / 2797 / 3458；既有 289 个 floor 的余量
最小 0、中位 3860，取 75% 与既有策略相容），并把 C16_FLOORS_SHA256 由 `04cabe97…` 重钉为 `fffe817d…`。
正控：门禁 exit 0、PASS。反控两条：
- 把 304 的 floor 改成 9999（大于实际）→ FAIL `C16 hollowed out` + FAIL `C16d TAMPERED`，exit 1；
- 只把 302 的 floor 从 1962 改成 1900、不改 sha → FAIL `C16d TAMPERED`，exit 1。
⇒ 重钉后的表不是「永不变化的僵尸快照」，改任意一项都会被抓。

## 8 · 未取得 / 已排除

- **未取得（口径收紧）**：98 张违例表只形成 189 个 (成员表, 位移) 组、覆盖 77 张表，剩下 21 张连一个组都取不到（此前的 41/76 都不是表级归属）。这 77 张表覆盖的 189 个槽到底属于哪个类——FS 判据已证不含身份信息，
  唯一剩余路径是跨函数 this 传播（跟 call 目标函数的第一个参数）；m3/m4 的 call 清空寄存器问题未解。
- **已排除**：①R258「8 张各自唯一宿主」；②R258 把 11 个点统称构造点；③「槽位冲突 = 两个成员抢一槽」
  （25 条全部是同族视图或基/派生，0 条真冲突）；④R258 的 A 档与 FS 判据可用于宿主归属。
- **弱证据（不作结论）**：上界检验 disp ≤ M（11/11 通过但无鉴别力）。

## 9 · 审计 #857 击穿后的订正（规则 D 复算，本节推翻 §1–§5 的部分结论）

审计（deepseek / audit / 44 轮 / 25.88 分 OVERTIME）提出 6 条，主会话逐条用 objdump 独立复算
（_r259_r17/m15_order_flip.py、m16_groups_audit.py、m17_pure_ctor.py）。

### 9.1 🔴 顺序证据方向相反（推翻 §1 的让步，也推翻 R258 的判据本身）

审计给的反例经复算成立：同一个对象，**构造函数里成员先装、宿主后装**；析构函数里顺序相反。

```
ctor 0x65a750 (RadioClass):   0x65a77c  mov [esi+0xe0],0x7e180c   成员 VectorClass<TechnoClass*>
                              0x65a798  mov [esi],0x7f0508       宿主 RadioClass     ← 宿主在后
ctor 0x65a7e0 (派生 ctor):    0x65a7ed  mov [esi+0xe0],0x7e180c   成员
                              0x65a7f7  mov [esi],0x7f0508       宿主                ← 宿主在后
dtor 0x65aea4:                0x65aeb3  mov [esi],0x7f0508       宿主                ← 宿主在前
                              0x65aed4  mov [esi+0xe0],0x7e180c   成员
```

m15 全库统计（22 行、按函数去重后 14 个不同 (函数, 表, 位移, 顺序)）：

| 函数类型 | host_first | member_first |
|---|---|---|
| 纯构造（无 test[esp+X],1、无 call 0x7c8b3d） | 11 | 5 |
| deleting destructor | 6 | 0 |

R258 的 11 个观测点 **11/11 全是 host_first**，其中 3 个是 D1 removing-dtor、7 个含 `call 0x7c8b3d`。
⇒ **R258 的「宿主在前」不是构造序，是析构序**。R258 把「先装宿主后装成员」当构造证据，
方向恰好相反；它报的「跨度 11B–110B」「同函数 11/11」全部落在析构代码上。
我在 §1 写的「成员身份结论本身不受影响」这句让步**不成立**——它假定顺序证据至少是正向的，实际是反向的。

### 9.2 用纯构造函数重建证据（m17，本轮唯一站得住的宿主证据）

判据 P（不设顺序、不设窗口、不设控制转移）：在**纯构造函数**里，同函数、同基址寄存器，
既存在 `mov [reg],H` 又存在 `mov [reg+disp],V`。

| 量 | 值 |
|---|---|
| 11 个观测点里在纯构造函数中仍共存的 | **8/11** |
| 其中 member_first（成员先） | 3 个观测点 |
| 其中 host_first（宿主先） | 5 个观测点 |
| 负控 N1：把成员位移换成同函数内另一真存位移 | 0/11 |
| 负控 N2：把成员表换成随机表 | 0/11 |
| 基线：全库纯函数里「同寄存器既有 disp0 装表又有 disp!=0 装表」 | 306/2267 = 13.5% |

⇒ 8/11 有正证据（0/11 的双负控 + 13.5% 基线），3 个观测点（0x7e37ec 两处、0x7f4154 一处）**在纯构造里无共存**，
即这 3 条只有析构证据，宿主身份**未取得**。

### 9.3 🔴 多宿主组从 5 组缩到 2 组（推翻 §2 的一部分）

审计指出「两两可比」判据偏松。复算（m16 A1）：与组内全部宿主都可比的表数
—— 0x7e180c@224 组 43 张（3.54%）、0x7e1fb4@12 与 0x7e1fbc@8 各 14 张（1.15%）、
0x7e3890@4444 与 0x7ed480@312 各 12 张（0.99%）、两个 INI 组各 2 张（0.16%）。
⇒ 判据对 Radio/Mission/Techno 那种长链族**不具鉴别力**（43 张都"可比"），只对不含长链的组有效。

改用纯构造函数重算（m17）：

| 组 | 纯构造里的宿主数 | 宿主 |
|---|---|---|
| VectorClass<TechnoClass*>@224 | **1** | RadioClass（TechnoClass 只在析构里出现） |
| List<INISection@INIClass>@12 | 2 | CCINIClass、INIClass |
| GenericList@12 | 2 | CCINIClass、INIClass |
| INoticeSource@12 | **1** | AbstractClass（TaskForceClass 只在非纯函数里） |
| INoticeSink@8 | **1** | AbstractClass |

⇒ 站得住的多宿主组只有 **2 组**（两个 INI 组，实为同一对宿主），不是 §2 写的 5 组。
§2 的「RadioClass+TechnoClass」在构造序里不成立：TechnoClass 的出现来自析构梯子。

### 9.4 🔴 上界检验恒真（推翻 §5）

审计给的理由经复算成立（m15 T4）：M 取「同函数同寄存器所有内存操作数的最大位移」，
而成员装点本身就在同函数同寄存器上 ⇒ **M ≥ disp 由构造成立**。22/22 = 100% 恒真，0 反例。
⇒ §5 的「11/11 通过」是空检验，不但弱，而是零信息量。要造 disp > M 必须换基址寄存器
（`lea ecx,[esi+N]; mov [ecx],V`），本二进制里 0x525760、0x765653、0x764f75 都是这种写法。

### 9.5 随机负控的机制（补 §4，不推翻结论）

审计读了卡 A 的实现（fs_cardA.py:280-296）：随机 token 只影响 `tok not in T`（恒不成立）与 `tok == V` 自排除
（每次 1/1214 概率），判据本身按地址最近选宿主、**不读 token**。所以「随机=真值」证明的是
**判据不读表身份（空负控）**，不是「判据命中率虚高」。我 §4 的结论（判据不可用于宿主归属）不变，
但措辞「没有鉴别力」不够准确，应写成「判据与表身份无关」。

### 9.6 集合差（补 §2 的 A3 口径）

m11 的 raw → fixed 不是「删除」而是「改写」：raw_only = {0x7ed480@312}，fix_only = ∅，
且 0x7e180c@224 从 {MissionClass, RadioClass} 改写为 {RadioClass, TechnoClass}。
⇒ §2 表里「fixed 5 组」的成员构成与我原先的描述不同；已在 9.3 用纯构造口径重列。
