# R278 四件套追加：R14_COMMON §2.332 / 台账 §1385 / LEAD_LOCK RL / STATUS_BOARD R278
import hashlib, os, sys
P='lead/next_re_20261117_r14/R14_COMMON.md'
L='lead/GOAL_THREE_TARGETS_20261018.md'
K='lead/LEAD_LOCK'
B='lead/next_re_20261117_r14/STATUS_BOARD.md'

R14 = """## 2.332
**R278 · 命令槽对象状态字节族与 20 张 Gadget 派生 UI 控件虚表的共享实现块（+0x2c/+0x34/+0x5c 三槽 20/20 全同）**

- **A · 开局问题与判别观察.** 问题：0x6d04a0 / 0x6d04d0 / 0x6d04f0 三个遍历函数把命令槽（数组 0xb0c1c0 起 25 个元素、步长 0x60）交给槽虚槽 +0x20 / +0x34 后，槽对象 +0x1c 这个「进入即置 1」的字节被谁读？判别观察：若宿主全部走 TabClass 虚表转发且 ecx 恒为 TabClass this，则 +0x1c 的读者必在同族实现者体内，可在 25 槽元素类 35 个虚函数体内一次性列出全部 [reg+0x1c] 站点。实测该假设成立。
- **B · 宿主函数定界（含自证否证）.** 0x6d04a0..0x6d04c5 单 ret、17 条指令；0x6d04d0..0x6d04ee 单 ret、14 条指令；0x6d04f0 有**四道 ret 4**（0x6d053a / 0x6d05c0 / 0x6d064a / 0x6d0679），尾部 0x6d067c..0x6d067f = 90909090 填充，紧接 0x6d0680 分发器。**否证本会话首版定界**：按「首个 ret 即止」规则 0x6d04f0 只有 27 条指令，而它自己的 25 槽遍历循环在 0x6d05cc，落在首 ret 之后 —— 真实函数体延伸至 0x6d067c。该否证由跨家族审计员 P1 提出、主会话用 `_r278/m20_recheck.py` 复算确认。
- **C · 槽数组几何三口径.** 0xb0cb20 − 0xb0c1c0 = 0x960 = 25 × 0x60；三处基址立即数 0x6d04a4 / 0x6d04d4 为 `bec0c1b000`（mov esi），0x6d05cc 为 `bfc0c1b000`（mov edi）；三处上界 `81fe20cbb000` / `81fe20cbb000` / `81ff20cbb000`；三处步长 `83c660` / `83c660` / `83c760`。
- **D · 槽虚调真实入口（否证 R287 的 ecx 外推）.** TabClass 主视图 vt+0x34 = 0x4f4450：`8b01`(mov eax,[ecx]) / `56`(push esi) / `8b742408`(mov esi,[esp+8]=命令槽) / `56`(push esi) / `ff502c`(call [eax+0x2c]) / `84c0 7504` / `8bce`(mov ecx,esi) / `ff5224`(call [edx+0x24]) / `a354efa800`(存全局 0xa8ef54) / al=1 / ret 4。**ecx 在此明确取槽对象**，不取 TabClass this。
- **E · +0x1c 有真实读者（否证 R287 待办③ 的「用途未知」）.** 25 槽元素类 0x7e8088 的 35 个虚槽内共 8 处 [reg+0x1c] 站点：写者 4 处 0x4e1960（`c6411c01c3`，vt+0x48）、0x4e1450（`8b01 c6411e00 c6411c01 ff6054`，vt+0x40）、0x4e1460（`b001 88411e 88411c 8b01 ff6054`，vt+0x3c）、0x4e131f（`88581c`，在 vt=0x7e92bc 的构造器内）；读者 2 处 0x4e1a00（vt+0x5c，`8a411c` 于 0x4e1a04，为 0 时循环 `ff5004` 沿 [vt+4] 前行）、0x4886a0（vt+0x60，`8a411cc3` 纯取回）。正控 +0x2d 命中 2 处（0x69def2 / 0x69df01）；负控 +0x1f / +0x2e / +0x3f 均 0 命中，+0x1d 唯一命中 0x4e1970 经复核为真指令 `8a411d`（非 +0x1c 误配）。
- **F · 20 张共享实现块虚表（本轮主结论）.** 以 dw(vt−4) 取 COL、COL+0xc 取 pTD、pTD+8 取 TD 名称、COL+0x10 取 pCHD、pCHD+8 取 numBase 的 MSVC RTTI 链路（先用 0x7e8088 → .?AVShapeButtonClass@@ / numBase 5 定标），解出 +0x5c 槽值为 0x4e1a00 的全部 20 张虚表：0x7e4f84 CheckListClass(5) / 0x7e5054 ColorListClass(5) / 0x7e528c ControlClass(3) / 0x7e5e3c Dial8Class(4) / 0x7e608c TacticalClass@DisplayClass(3) / 0x7e7fcc DropListClass(5) / 0x7e8088 ShapeButtonClass(5) / 0x7e8118 ToggleClass(4) / 0x7e81a4 EditClass(4) / 0x7e92bc GadgetClass(2) / 0x7e9384 GaugeClass(4) / 0x7e9430 TriColorGaugeClass(5) / 0x7ed10c ListClass(4) / 0x7ed21c SliderClass(5) / 0x7f02bc RTacticalClass@RadarClass(3) / 0x7f2f44 SBGadgetClass@SidebarClass(3) / 0x7f2fcc SelectClass@StripClass@SidebarClass(4) / 0x7f3ea0 StaticButtonClass(3) / 0x7f55dc TextButtonClass(5) / 0x7f5b44 TextLabelClass(3)。20 个类名互异、零未解析，且**这 20 张虚表的 +0x2c / +0x34 / +0x5c 三槽 20/20 全部相同**（0x4e1570 / 0x4e1920 / 0x4e1a00）。基类 GadgetClass 本身在集合内。
- **G · 三槽语义（链遍历递归例程）.** 0x4e1570（+0x2c）：取 [esp+4] 后 `81e7ff000000`(and edi,0xff)，循环 `ff506c`(call [eax+0x6c] 把 byte 键下发) → `ff5204`(call [edx+4] 取链后继) 直至 esi==0，`c20400`(ret 4)。0x4e1920（+0x34）：取 [esp+4]=目标，循环 `ff5044`(call [eax+0x44] 取 [this+0x24]) → `3bc7`(cmp eax,edi) → 命中即返回 esi，否则 `ff5204`(call [edx+4]) 前行，`c20400`(ret 4)。0x48e610（vt+0x44）实测 `8b4124c3` = mov eax,[ecx+0x24]; ret。0x4e1a00（+0x5c）：以 [ecx+0x1c] 为判据沿 [vt+4] 链前行首个 +0x1c≠0 的节点。
- **H · +0x20 是标志位容器（非计数）.** 0x4e19a0..0x4e19cd：`8b4620 80cc01 894620`(or [esi+0x20],0x100 置 bit8) 后 `8935903e8b00`(写焦点全局 0x8b3e90)；0x4e19d0..0x4e19eb：`8b4120 80e4fe 894120`(and [ecx+0x20],0xfffffeff 清 bit8) 后 `c705903e8b0000000000`(清焦点全局)。故 +0x20 是「当前 UI 控件」标志位，bit8 = 焦点安装。
- **I · 门禁.** 本轮仅新增正文，未改动任何既有节字节：R14_COMMON 由 319 节增至 320 节、字节 2957786 → 新增后见收口行；`check_disc` 在前置态 exit 0（C16 319 节全钉 pinned 319 / unpinned 0 / min margin 0，C16d pin 690efae681236f98，C19 fact 376295ff/521557，C20 三路一致）。
- **J · 复算入口.** `_r278/m21_final.py`（52 项正反控全 PASS，含 SHA256 73201cc0 与全部字节断言）、`_r278/m20_recheck.py`（审计员两条订正 13+3 项复算）、`_r278/m18_verify.py`（首版本会话自测，暴露主会话自身 4 条断言错误，已全部订正并在 m21 中重测）、`_r278/m11_col6.py`（RTTI 链定标）、`_r278/m16_state.py`（35 槽字段普查）、`_r278/m2_1c.py`（+0x1c 站点扫描）。
- **K · 子代理.** R288-A-SLOTIMPL（hy4flash-free / exec，80 轮配额）实测 15 轮，交付 `_r278/cardA.py`+`cardA.txt` 20/20 PASS；R288-B-SLOTSTATE（hy4flash-free / exec，80 轮配额）实测 13 轮，交付 `_r278/cardB.py`+`cardB.txt` 13/13 PASS，并**否证本卡面假设**「0x7e8088+0x48 未定义」（实测 0x4e1960）；R288-C-AUDIT（deepseek-v4.1-flash / audit，50 轮配额）实测 31 轮，交付 `_r278/audit/auditC.py`+`auditC.txt`，4 CONFIRMED / 1 REFUTED。并发峰值 3 ≤ MAX_SUBAGENTS=4。
- **L · 否证汇总（5 条）.** ① 本会话首版 0x6d04f0 单出口定界（真实为四道 ret 4，尾部延伸至 0x6d067c）；② 卡 B 卡面的「0x7e8088+0x48 未定义」；③ 主会话 m18 自身 4 条断言错误（`8b742408` 篇偏移写错、13 字节串写成 14、`rd(...,4)` 与 2 字节期望比较、负控措辞把「地址 0 次出现」写成「内容为 0」）；④ m20 首版 `body()` 未在首 ret 截断导致跨函数误捕；⑤ R287 遗留外推「handler 入参 ecx 恒为 TabClass this」——0x4f4450 的 `mov ecx,esi` 明确取槽对象。
- **M · 未取得.** ① 0x4e1a00 作为 82 处 `call [reg+0x5c]` 的消费者，其上层调用者是谁、返回节点语义（焦点链 / Z 序链 / 父容器链）仍未定；② 命令槽对象 25 个实例的 +0x2c / +0x34 / +0x1c 运行期取值（静态不可得）；③ 0x6d04f0 四道 ret 4 各自对应哪个判据分支的业务名；④ 0x4e131f 所属「祖先构造器」的类归属（vt=0x7e92bc 已定，但该构造器是 [Gadget → 子类] 链的哪一段未钉）。
"""

LEDGER = """## §1385
**R278 · 命令槽状态字节族 + 20 张 Gadget 派生 UI 控件虚表共享实现块（+0x2c/+0x34/+0x5c 三槽 20/20 全同）+ 0x6d04f0 四出口定界订正**

- 宿主定界：0x6d04a0..0x6d04c5（单 ret，17 条）、0x6d04d0..0x6d04ee（单 ret，14 条）、0x6d04f0..0x6d067c（**四道 ret 4**：0x6d053a/0x6d05c0/0x6d064a/0x6d0679；0x6d067c..0x6d067f=90909090，0x6d0680 起分发器）。0x6d04f0 的 25 槽遍历循环 0x6d05cc 位于首 ret 之后 —— 首版单出口定界被否证。
- 槽数组几何：0xb0cb20−0xb0c1c0=0x960=25×0x60；基址立即数 bec0c1b000（0x6d04a4/0x6d04d4）、bfc0c1b000（0x6d05cc）；上界 0xb0cb20 三处；步长 0x60 三处。
- 槽虚调真实入口：TabClass vt+0x34=0x4f4450 → mov ecx,esi（ecx 取槽对象）→ call [edx+0x24] → 结果存全局 0xa8ef54。否证 R287 遗留的「ecx 恒为 TabClass this」外推。
- +0x1c 读者定案：0x4e1a00（vt+0x5c，8a411c，为 0 时沿 [vt+4] 循环）与 0x4886a0（vt+0x60，8a411cc3）；写者四处 0x4e1960 / 0x4e1450 / 0x4e1460 / 0x4e131f。35 虚槽内共 8 处命中；正控 +0x2d 2 处；负控 +0x1f/+0x2e/+0x3f 均 0，+0x1d 唯一命中经复核为真指令 0x4e1970 `8a411d`。
- 20 张共享块虚表（dw(vt−4)→COL，COL+0xc→pTD，pTD+8→TD 名，COL+0x10→pCHD，pCHD+8→numBase）：0x7e4f84 CheckListClass(5)、0x7e5054 ColorListClass(5)、0x7e528c ControlClass(3)、0x7e5e3c Dial8Class(4)、0x7e608c TacticalClass@DisplayClass(3)、0x7e7fcc DropListClass(5)、0x7e8088 ShapeButtonClass(5)、0x7e8118 ToggleClass(4)、0x7e81a4 EditClass(4)、0x7e92bc GadgetClass(2)、0x7e9384 GaugeClass(4)、0x7e9430 TriColorGaugeClass(5)、0x7ed10c ListClass(4)、0x7ed21c SliderClass(5)、0x7f02bc RTacticalClass@RadarClass(3)、0x7f2f44 SBGadgetClass@SidebarClass(3)、0x7f2fcc SelectClass@StripClass@SidebarClass(4)、0x7f3ea0 StaticButtonClass(3)、0x7f55dc TextButtonClass(5)、0x7f5b44 TextLabelClass(3)。20 名互异、零未解析；+0x2c=0x4e1570 / +0x34=0x4e1920 / +0x5c=0x4e1a00 三槽 20/20 全同。
- 三槽语义：0x4e1570 = and edi,0xff 后循环 call [eax+0x6c]（下发 byte 键）+ call [edx+4]（链前行）直至空；0x4e1920 = 循环 call [eax+0x44]（取 [this+0x24]）+ cmp eax,edi 命中即返回，否则链前行；0x48e610 = 8b4124c3（vt+0x44 getter）。均 ret 4。
- +0x20 标志位：0x4e19c0 `80cc01`(or ah,1) 置 bit8 并写焦点全局 0x8b3e90；0x4e19db `80e4fe`(and ah,0xfe) 清 bit8 并清该全局。故 +0x20 非计数而是标志容器，bit8=焦点安装。
- 复算：`_r278/m21_final.py` 52 项全 PASS（SHA256 73201cc0）；`_r278/m20_recheck.py` 13+3 项复算审计员两条订正；子代理卡 A 20/20、卡 B 13/13、审计 C 4 CONFIRMED/1 REFUTED。
"""

LOCK = """
**RL · R278.**

**A · 主攻.** 命令槽对象状态字节族与 20 张 Gadget 派生 UI 控件虚表的共享实现块取证完成。20 张虚表（CheckList/ColorList/Control/Dial8/Tactical@Display/DropList/ShapeButton/Toggle/Edit/Gadget/Gauge/TriColorGauge/List/Slider/RTactical@Radar/SBGadget@Sidebar/Select@Strip@Sidebar/StaticButton/TextButton/TextLabel）的 +0x2c / +0x34 / +0x5c 三槽 20/20 全同为 0x4e1570 / 0x4e1920 / 0x4e1a00，三者均为链遍历递归例程。RTTI 链路 dw(vt−4)→COL，COL+0xc→pTD，pTD+8→TD 名，COL+0x10→pCHD，pCHD+8→numBase，先用 0x7e8088→.?AVShapeButtonClass@@/numBase 5 定标后套用。

**B · +0x1c 读者定案.** 0x4e1a00（vt+0x5c）在 0x4e1a04 读 [ecx+0x1c]，为 0 时循环 call [eax+4] 沿链前行取首个置位节点；0x4886a0（vt+0x60）纯取回。写者四处：0x4e1960（vt+0x48）、0x4e1450（vt+0x40，置 +0x1e=0）、0x4e1460（vt+0x3c，置 +0x1e=1）、0x4e131f。35 虚槽内共 8 处命中，正控 +0x2d 2 处，负控 +0x1f/+0x2e/+0x3f 全 0。

**C · 槽虚调真实入口.** TabClass vt+0x34=0x4f4450 内 `8bce`(mov ecx,esi) 把命令槽设为 this 再 call [edx+0x24]，结果存全局 0xa8ef54 —— 否证 R287 遗留的「ecx 恒为 TabClass this」外推。

**D · 0x6d04f0 四出口订正.** 该函数有 0x6d053a / 0x6d05c0 / 0x6d064a / 0x6d0679 四道 ret 4，尾部 0x6d067c..0x6d067f=90909090 后紧接 0x6d0680 分发器。其 25 槽遍历循环 0x6d05cc 落在首 ret 之后，故「首个 ret 即止」的单出口定界被否证（审计员 P1 提出，主会话 m20 复算）。

**E · +0x20 标志位.** 0x4e19c0 `80cc01`(or ah,1) 置 bit8 并写焦点全局 0x8b3e90；0x4e19db `80e4fe`(and ah,0xfe) 清 bit8 并清该全局。+0x20 是标志容器而非计数。

**F · 子代理.** R288-A-SLOTIMPL（hy4flash-free/exec，80 轮配额）15 轮，20/20 PASS；R288-B-SLOTSTATE（hy4flash-free/exec，80 轮配额）13 轮，13/13 PASS 并否证卡面假设「0x7e8088+0x48 未定义」；R288-C-AUDIT（deepseek-v4.1-flash/audit，50 轮配额）31 轮，4 CONFIRMED / 1 REFUTED（P1 边界订正有效，P3 对 0x4e1450/0x4e1460「只差前缀」的否证有效）。并发峰值 3 ≤ MAX_SUBAGENTS=4。三卡结论均由主会话复算（m21 52 项、m20 16 项、m18 46 项）。

**G · 否证.** ① 本会话首版 0x6d04f0 单出口定界；② 卡 B 的「0x7e8088+0x48 未定义」；③ 主会话 m18 自身 4 条断言错误（偏移字节数写错、13 字节串写成 14、rd 长度与期望不符、负控措辞歧义）；④ m20 首版 body() 未在首 ret 截断致跨函数误捕；⑤ R287 遗留的 ecx=TabClass this 外推。

**H · 未取得.** ① 0x4e1a00 上层 82 处 call [reg+0x5c] 的消费者与返回节点语义（焦点链/Z 序/父容器链）；② 25 个命令槽实例三状态字节的运行期取值；③ 0x6d04f0 四道 ret 4 各自对应判据分支的业务名；④ 0x4e131f 所属祖先构造器在 Gadget 派生链中的段位。
"""

BOARD = """### R278 命令槽状态字节族 + 20 张 Gadget 派生 UI 控件虚表共享块（+0x2c/+0x34/+0x5c 三槽 20/20 全同）
- 开局问题：0x6d04a0 / 0x6d04d0 / 0x6d04f0 三个遍历函数把命令槽交给槽虚槽 +0x20 / +0x34 后，槽对象 +0x1c 这个「进入即置 1」的字节被谁读？判别观察：若宿主全走 TabClass 虚表转发且 ecx 恒为 this，+0x1c 读者必在同族实现者体内，可在 25 槽元素类 35 个虚函数体内一次列全 [reg+0x1c] 站点
- 宿主定界（含自证否证）：0x6d04a0..0x6d04c5 单 ret 17 条；0x6d04d0..0x6d04ee 单 ret 14 条；**0x6d04f0 有四道 ret 4**（0x6d053a / 0x6d05c0 / 0x6d064a / 0x6d0679），尾部 0x6d067c..0x6d067f = 90909090 后紧接 0x6d0680 分发器。其 25 槽循环 0x6d05cc 落在首 ret 之后 ⇒「首个 ret 即止」定界被否证，真实函数体延至 0x6d067c（审计员 P1 提出，m20 复算）
- 槽数组几何三口径：0xb0cb20 − 0xb0c1c0 = 0x960 = 25 × 0x60；基址立即数 bec0c1b000（0x6d04a4 / 0x6d04d4）与 bfc0c1b000（0x6d05cc）；上界 0xb0cb20 三处；步长 0x60 三处
- 槽虚调真实入口（否证 R287 外推）：TabClass vt+0x34 = 0x4f4450 内 `8bce`(mov ecx,esi) 把命令槽设为 this 再 `ff5224`(call [edx+0x24])，结果存全局 0xa8ef54 —— ecx 不是 TabClass this
- +0x1c 读者定案：0x4e1a00（vt+0x5c）在 0x4e1a04 `8a411c` 读，为 0 时循环 `ff5004` 沿 [vt+4] 前行取首个置位节点；0x4886a0（vt+0x60）`8a411cc3` 纯取回。写者四处：0x4e1960 `c6411c01c3`（vt+0x48）、0x4e1450（vt+0x40，置 +0x1e=0）、0x4e1460（vt+0x3c，置 +0x1e=1）、0x4e131f `88581c`。35 虚槽内共 8 处命中；正控 +0x2d 2 处；负控 +0x1f / +0x2e / +0x3f 均 0，+0x1d 唯一命中经复核为真指令 0x4e1970 `8a411d`
- 20 张共享实现块虚表（RTTI 链 dw(vt−4)→COL，COL+0xc→pTD，pTD+8→TD 名，COL+0x10→pCHD，pCHD+8→numBase，先以 0x7e8088→.?AVShapeButtonClass@@/numBase 5 定标）：0x7e4f84 CheckList(5)、0x7e5054 ColorList(5)、0x7e528c Control(3)、0x7e5e3c Dial8(4)、0x7e608c Tactical@Display(3)、0x7e7fcc DropList(5)、0x7e8088 ShapeButton(5)、0x7e8118 Toggle(4)、0x7e81a4 Edit(4)、0x7e92bc Gadget(2)、0x7e9384 Gauge(4)、0x7e9430 TriColorGauge(5)、0x7ed10c List(4)、0x7ed21c Slider(5)、0x7f02bc RTactical@Radar(3)、0x7f2f44 SBGadget@Sidebar(3)、0x7f2fcc Select@Strip@Sidebar(4)、0x7f3ea0 StaticButton(3)、0x7f55dc TextButton(5)、0x7f5b44 TextLabel(3)。20 名互异零未解析，且 **+0x2c / +0x34 / +0x5c 三槽 20/20 全同** 为 0x4e1570 / 0x4e1920 / 0x4e1a00
- 三槽语义（均为链遍历递归例程、均 ret 4）：0x4e1570 = `81e7ff000000`(and edi,0xff) 后循环 `ff506c`(call [eax+0x6c] 下发 byte 键) + `ff5204`(call [edx+4] 链前行) 直至空；0x4e1920 = 循环 `ff5044`(call [eax+0x44] 取 [this+0x24]) + `3bc7`(cmp eax,edi) 命中即返回否则链前行；0x48e610 = `8b4124c3`(vt+0x44 getter)
- +0x20 是标志位容器非计数：0x4e19c0 `80cc01`(or ah,1) 置 bit8 后 `8935903e8b00` 写焦点全局 0x8b3e90；0x4e19db `80e4fe`(and ah,0xfe) 清 bit8 后 `c705903e8b0000000000` 清该全局 ⇒ bit8 = 焦点安装
- 子代理：R288-A-SLOTIMPL（hy4flash-free/exec 80 轮配额）实测 **15 轮**，`_r278/cardA.py`+`cardA.txt` 20/20 PASS；R288-B-SLOTSTATE（hy4flash-free/exec 80 轮配额）实测 **13 轮**，`_r278/cardB.py`+`cardB.txt` 13/13 PASS 并否证卡面「0x7e8088+0x48 未定义」（实测 0x4e1960）；R288-C-AUDIT（deepseek-v4.1-flash/audit 50 轮配额）实测 **31 轮**，`_r278/audit/auditC.py`+`auditC.txt` 4 CONFIRMED / 1 REFUTED；并发峰值 3 ≤ MAX_SUBAGENTS=4
- 否证 5 条：本会话首版 0x6d04f0 单出口定界；卡 B 的「0x7e8088+0x48 未定义」；主会话 m18 自身 4 条断言错误（`8b742408` 偏移写错、13 字节串写成 14、rd 长度与期望不符、负控措辞把「地址 0 次出现」写成「内容为 0」）；m20 首版 body() 未在首 ret 截断致跨函数误捕；R287 遗留的 ecx=TabClass this 外推
- 自测：`_r278/m21_final.py` **52 项全 PASS**（SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）；`_r278/m20_recheck.py` 13+3 项；`_r278/m18_verify.py` 46 项（首版暴露主会话 4 条断言错误）；`_r278/m11_col6.py` RTTI 链定标；`_r278/m16_state.py` 35 槽字段普查；`_r278/m2_1c.py` +0x1c 站点扫描
- 未取得：① 0x4e1a00 上层 82 处 call [reg+0x5c] 的消费者与返回节点语义（焦点链 / Z 序链 / 父容器链）；② 25 个命令槽实例三状态字节的运行期取值（静态不可得）；③ 0x6d04f0 四道 ret 4 各自对应判据分支的业务名；④ 0x4e131f 所属祖先构造器在 Gadget 派生链中的段位
- 下轮待办：R279 继续 gamemd.exe 静态本体取证：(1)【最高优先】定 0x4e1a00 返回节点的语义 —— 统计 82 处 call [reg+0x5c] 站点所在函数，看返回值被喂给谁（若喂给 SetFocus / Draw 则定焦点链或 Z 序）；(2) 定 0x6d04f0 四道 ret 4（0x6d053a / 0x6d05c0 / 0x6d064a / 0x6d0679）各自的判据分支与业务名；(3) 定 0x4e131f 所在祖先构造器（vt=0x7e92bc）在 Gadget 派生链中的段位；(4) 次优先：C11 永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变
- 门禁：check_disc 前置态 exit 0（31 项 live check、C16 319 节 pinned 319 / unpinned 0 / min margin 0、C16d pin 690efae681236f98、C19 fact 376295ff/521557、C20 三路一致）；本轮仅追加正文不动既有节字节
"""

def crlf_count(b): return b.count(b'\r')
def append(path, text, expect_cr):
    old=open(path,'rb').read()
    assert crlf_count(old)==expect_cr, '%s CR mismatch: %d != %d'%(path,crlf_count(old),expect_cr)
    oldsha=hashlib.sha256(old).hexdigest()
    new=old+text.encode('utf-8')
    fd=os.open(path, os.O_WRONLY|os.O_TRUNC)
    os.write(fd,new); os.close(fd)
    back=open(path,'rb').read()
    assert back==new, 'readback mismatch '+path
    assert crlf_count(back)==expect_cr, 'CR changed on '+path
    print('APPEND %-46s %d -> %d bytes  CR=%d  old_sha=%s' % (path,len(old),len(back),crlf_count(back),oldsha[:16]))

append(P, R14, 1081)
append(L, LEDGER, 337)
append(K, LOCK, 137)
append(B, BOARD, 0)
print()
for p in (P,L,K,B):
    b=open(p,'rb').read()
    print('%-50s bytes=%d LF=%d CR=%d' % (p,len(b),b.count(b'\n'),crlf_count(b)))
