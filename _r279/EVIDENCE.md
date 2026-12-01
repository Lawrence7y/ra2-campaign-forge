# R279 证据册 · 槽 54 跨类共享实现定案（SidebarClass 引入、Tab/Scroll/Mouse 覆写）

**开局问题.** 0x6d04f0 已定是 MouseClass / TabClass / ScrollClass 三张主视图虚表零基槽 54 的同一实现者，体内既有 25 命令槽遍历又有 25 项映射表遍历。本轮问两件事：① 槽 54 是这条继承链上的**新虚函数**还是某个基类槽的**重载**？② 0x6d04f0 相对其基类实现多做了什么？

**判别观察（各自可失败）.**
1. 若 RTTI 基类链上各层 0 号主视图虚表的**长度**在某一层恰好由 54 跳到 55，则槽 54 是该层新增 —— 可失败条件是「所有层长度都 >= 55」或「长度谱与槽 54 的实际取值不匹配」。
2. 若 0x6d04f0 体内有**唯一一条** E8 直调某个同签名函数，则该函数就是它包装的基类实现 —— 可失败条件是「0 条」或「多条不同目标」。

两条都跑，能区分「槽 54 是链上原生新增并被子类覆写」与「三张表各自独立装了同一份代码」。

---

## A · 基调：二进制身份与公共库修正

sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size = 4825360。

`_r279/n_util.py` 是本轮建立的公共库。**首版有实质缺陷**：直接把 `pefile` 的 `s.VirtualAddress` 当 VA 用，实际是 RVA（本镜像 ImageBase = 0x400000），导致所有读段操作返回 `None`，`in_text(0x6d04a0)` 判 False。修正为 `_IB + s.VirtualAddress` 后全部通过。这是本轮主会话自抓缺陷之一。

## B · 槽 54 归属定案（主结论）

沿 RTTI 基类链取各 0 号主视图虚表长度（虚表长度定义：从 vt 起连续多少个 dword 落在 .text）：

| 类 | 虚表基址 | COL | 长度 | 槽 54 |
|---|---|---|---|---|
| GScreenClass | 0x7ea6fc | 0x8027f0 | 22 | 无 |
| MapClass | 0x7ed404 | 0x8054c8 | 30 | 无 |
| DisplayClass | 0x7e6114 | 0x7ffcb8 | 50 | 无 |
| RadarClass | 0x7f0344 | 0x8083c0 | 54 | 无 |
| PowerClass | 0x7eff54 | 0x808118 | 54 | 无 |
| **SidebarClass** | **0x7f3058** | **0x8095b8** | **55** | **0x6a7d70** |
| TabClass | 0x7edfb4 | 0x805ea0 | 55 | 0x6d04f0 |
| ScrollClass | 0x7f1094 | 0x809060 | 55 | 0x6d04f0 |
| MouseClass | 0x7e1964 | 0x7fab38 | 55 | 0x6d04f0 |

⇒ **槽 54 由 SidebarClass 引入**，Tab / Scroll / Mouse 三者的 0x6d04f0 是对 0x6a7d70 的**覆写**。三表的槽 53 亦同值 0x6d02b0（同层引入、同样被三者覆写），构成一致性辅证。

反控：0x7e8088 ShapeButtonClass 长度 35（< 55），槽 54 值 0x4e1960 ≠ 0x6d04f0 —— 说明「槽 54 = 0x6d04f0」不是任何 Gadget 派生类的普遍属性。

## C · RTTI 基类链（绝对 VA 解码，三链零未解析）

BaseClassDescriptor 的 `pTypeDescriptor` 字段是**绝对 VA**。按三种解码模式各试一遍：

| 类 | abs | 相对 CHD | 相对数组起点 |
|---|---|---|---|
| MouseClass | 12/12 | 0/12 | 0/12 |
| TabClass | 10/10 | 0/10 | 0/10 |
| ScrollClass | 11/11 | 0/11 | 0/11 |

链内容：
- MouseClass(12) = Mouse, Scroll, Tab, Sidebar, Power, Radar, Display, Map, GScreen, UIGameMap, UIUnknown, INoticeSink
- TabClass(10) = Tab, Sidebar, Power, Radar, Display, Map, GScreen, UIGameMap, UIUnknown, INoticeSink
- ScrollClass(11) = Scroll, Tab, Sidebar, Power, Radar, Display, Map, GScreen, UIGameMap, UIUnknown, INoticeSink

⇒ **SidebarClass 是 Tab / Scroll / Mouse 三者的共同基类**，与「三表共享槽 54 且槽 53 亦同值」自洽；也解释了为什么 MouseClass 的链里 Scroll 与 Tab 并列。

## D · 包装关系定案

0x6d04f0 在 `0x6d04fc  e86f78fdff` **E8 直调 0x6a7d70**，且 0x6a7d70 在全 .text 的 E8 调用者**只有这一处**。

区分易混点：0x52eb1f / 0x561113 / 0x67e69f / 0x684c88 四处 E8 调的是 **0x6d04f0**，不是 0x6a7d70 —— 这一点容易在「谁调用谁」上搞反。

首参传递链：`0x6d04f0: 8b442404`(mov eax,[esp+4]) → `0x6d04fb: 50`(push eax) → `0x6d04fc: E8`。所以 0x6a7d70 的首个栈参就是 0x6d04f0 的首个栈参。

0x6a7d70 形态：`56`(push esi) / `8bf1`(mov esi,ecx)，两条 `c20400` 出口（0x6a7fc0 / 0x6a807c），返回 `8ac3`(mov al,bl)，bl 来自 `0f95c3`(setne) ⇒ **al = 状态是否发生变化**，不是错误码，也不是对象指针。

## E · 0x6a7d70 的字段集（实测）

| 地址 | 字节 | 语义 |
|---|---|---|
| 0x6a7d79 | `8a86a5530000` | 读 [this+0x53a5]，进函数即取旧值 |
| 0x6a7da6 | `888ea5530000` | 参数 = 1 时写 [this+0x53a5] = 1 |
| 0x6a7db3 | `8896a5530000` | 参数 = -1 时写 [this+0x53a5] = 旧值取反 |
| 0x6a7df8 | `c686a653000001` | 写 [this+0x53a6] = 1 |
| 0x6a7ed7 / 0x6a7eee / 0x6a801c | `8b869c530000` | 读 [this+0x539c] 作槽号索引 |

前置旁路两条：`0x6a7d7f f6c102`(test cl,2 其中 cl = [0xa8d5f8]) 与 `0x6a7d8e 83f905`(cmp [0xa8b238],5)。

## F · 0x6d04f0 四出口 = 三判据的四组合

判据一 = 0x6a7d70 的 al（状态是否变化）；判据二 = [this+0x53a5]；判据三 = [this+0x5544]。

| 出口 | 到达条件 | 动作 |
|---|---|---|
| 0x6d053a | al==0（`0x6d0505 0f8467010000 je 0x6d0672`） | 仅回写 al，无其它动作 |
| 0x6d05c0 | al≠0 且 +0x53a5≠0 且 +0x5544≠0 | `call 0x6d1200` → 槽 +0x38 push 2 重绘 |
| 0x6d064a | al≠0 且 +0x53a5==0 且 +0x5544≠0 | 25 槽 +0x34 循环 + 25 项映射循环 + push 0xf0 + 重绘 |
| 0x6d0679 | al≠0 且两标志皆 0 | push 0xf1 + 重绘 |

门指令字节：`0x6d0505 0f8467010000`、`0x6d0519 0f84a4000000`、`0x6d0521 741a`、`0x6d05c5 0f8482000000`。

函数体 0x6d04f0..0x6d067c = 124 条指令 / 396 字节；尾 `0x6d067c..0x6d067f = 90909090`，紧接 0x6d0680 分发器。

## G · Tip 串表定标（新事实）

`0x6d058f c744242038288400` 把 0x842838 作为 dword 存进记录，再交 0x724730 / 0x724580。

0x842838 起 13 个串：

```
0x842838 Tip:ThumbClosed   0x842848 Tip:ThumbOpen    0x842858 Tip:TypeSelect
0x842868 Tip:Team03        0x842874 Tip:Team02       0x842880 Tip:Team01
0x84288c Tip:Stop          0x842898 Tip:PlanningMode 0x8428ac Tip:Guard
0x8428b8 Tip:Deploy        0x8428c4 Tip:Cheer        0x8428d0 Tip:Beacon
0x8428dc Tip:AttackMove
```

其中 11 项与 R286 命令名字表（Team01/Team02/Team03/TypeSelect/Deploy/AttackMove/Guard/Beacon/Stop/PlanningMode/Cheer）**一一同名**，另 2 项（ThumbClosed / ThumbOpen）是拇指窗开合状态。这把「命令槽」与「提示文本」两条线接到了同一张表上。

push 0xf0（0x6d062f）/ push 0xf1（0x6d065f）是追加到 [0x887368] 容器的两个哨兵元素。

## H · 25 槽循环与 25 项映射循环无静态数据依赖

循环一 0x6d05d1..0x6d05e2 体 = `8b16 / 57 / 8bce / ff5234 / 83c760 / 81ff20cbb000 / 7ced`（7 条），既不写 0xb0cb78..0xb0cbdc，也不写 [槽+0x24]。
循环二 0x6d05f5..0x6d0627 只读 `[0xb0cb78+4k]`（越界判据 `cmp eax,0x19`）与 `[slot+0x24]`（`0x6d060f 8b4824`）。

⇒ 前者无法静态改变后者输入；任何依赖只能经虚槽 +0x34 的副作用，静态不可证。

## I · 三条 R278 读数订正

1. **call [reg+0x5c] 站点数**：R278 记 82 处。本轮全 .text 对齐分块扫描（1 392 706 条指令 / 343 个位移桶，分块尾按最后一条指令边界对齐防跨块切断）实测 **166 处**。正控 call [reg+0x60] = 234、call [reg+0x2c] = 1109，负控 call [reg+0x5d] = 0（位移敏感）。⇒ 「82」不成立。
2. **三槽 ret 形态**：R278 记「0x4e1570 / 0x4e1920 / 0x4e1a00 三槽均 ret 4」。实测 0x4e1570 尾 `c20400`、0x4e1920 尾 `c20400` 成立，但 **0x4e1a00 的两道出口 0x4e1a18 / 0x4e1a1e 都是 `c3`（plain ret）**，不清理栈参。
3. **0x4e1a00 返回值语义**：R278 记「沿 [vt+4] 取首个置位节点」。实测两出口分别 `33c0 c3`(0x4e1a16) 与 `b801000000 c3`(0x4e1a19) ⇒ **返回 BOOL**（链上是否存在 [node+0x1c]≠0 的节点），不是节点指针。消费者侧 `0x4f4357 ff525c` 取槽 +0x5c → `0x4f435a 85c0`(test eax,eax) → `0x4f435c 7409`(je 跳过刷新) 与 BOOL 语义严格对应。

## J · 0xa8ef54 第二事实线

全 .text 该全局 7 处引用 = **2 写 + 5 读**：

- 写 0x4f443c `893554efa800`（存 esi = 把本对象登记为当前视图）
- 写 0x4f446a `a354efa800`（存 `call [edx+0x24]` 的返回值）
- 读 0x4f434b / 0x4f437a / 0x4f43f9 / 0x4f4425 / 0x4f4547

⇒ 0xa8ef54 是当前 UI 视图对象的单槽缓存。R278 记「槽虚调结果存全局 0xa8ef54」方向正确，但**写者有两个**，不是一个。

## K · 主会话自身否证（本轮）

- 首版把 `0x4f4463` 当成独立函数（实为 0x4f4450 内 `0x4f445d 7504 jne 0x4f4463` 的跳转目标）。由 `m07` 自证撤回。同类失误在 `m20` 首版**重复出现**（`body()` 用「首 ret 即止」规则定界），已改为按已知 stop 地址定界。
- `n_util.py` 首版把 RVA 当 VA。
- `m20` 首版另有 4 处自身断言错误：`8b442404` 之后 `push` 与 `E8` 只占 5 字节却按 7 字节比较；`0x6d058f` 的 10 字节串漏写末字节；`tail()` 用 `[-1]` 取到 `pop esi` 而非 `ret`；`0x4e1a16` 的 `33c0` 与 `c3` 混在一起算长度。

上述全部在 `m20_final.py` 终版修正并通过。

## L · 复算入口

| 脚本 | 项数 | 内容 |
|---|---|---|
| `_r279/m20_final.py` | **70 PASS / 0 FAIL** | 本轮全部数字与全部正反控的总装 |
| `_r279/m01_vtslot.py` | 19 | 三表 COL / 长度 / 槽 54 / 槽 0；20 张 Gadget 表 +0x5c 全同 |
| `_r279/m05_verify.py` | 11 | 槽 54 链段位、包装关系、ret 形态、1214 张虚表枚举 |
| `_r279/m09_5c.py` | 5 | 位移桶普查（166 / 234 / 1109 / 0） |
| `_r279/m07_a8ef54.py` | 8 | 0xa8ef54 二写五读；0x4e1a00 双出口 |
| `_r279/m10_tips.py` | 4 | Tip 表 13 项定标 |
| `_r279/m06_split.py` | 2 | 0x4f4463 归属自证 |
| `_r279/m03_chain.py` | — | 1214 张虚表枚举与链段长度谱 |
| `_r279/m02_rtti.py` | — | 三链基类数组三模式解码对照 |

## M · 子代理

| 卡 | 模型 / 角色 | 配额 | 交付 |
|---|---|---|---|
| R279-A-FOCUSCHAIN | hy4flash-free / exec | 80 轮 | `cardA.py` + `cardA.txt`，独立复算 disp=0x5c 166 与三档反控；**否证卡面 ret 4 假设**（实测 c3） |
| R279-B-SLOT54 | hy4flash-free / exec | 80 轮 | `cardB.py` + `cardB.txt`，39/39 PASS（四出口判据链、Tip 串表、0x724730 / 0x724580 定性、槽 53/55 非平凡反控） |
| R279-C-AUDIT | deepseek-v4.1-flash / audit | 50 轮 | `audit/auditC.py` + `auditC.txt`，逐条独立重建 P1..P6（含 RTTI 绝对/相对双模式反控、槽号提取器反控） |

并发峰值 3 ≤ MAX_SUBAGENTS=4。三卡结论均由主会话复算。

## N · 未取得

1. 0x724730 / 0x724580 所属类的 C++ 名与 [0x887368] 全局的构造点。
2. [this+0x5544]（候选：命令 UI 已装 guard）与 [this+0x53a5] 的业务名。
3. 0x6a7d70 中由 [this+0x539c] 索引的数组元素类型与容量（0x6a7f41 的魔数 0x51eb851f 提示有一处除以 20 的定点运算，步长未定）。
4. 四出口在实机上的触发占比 —— 动态项，留 win-main。
