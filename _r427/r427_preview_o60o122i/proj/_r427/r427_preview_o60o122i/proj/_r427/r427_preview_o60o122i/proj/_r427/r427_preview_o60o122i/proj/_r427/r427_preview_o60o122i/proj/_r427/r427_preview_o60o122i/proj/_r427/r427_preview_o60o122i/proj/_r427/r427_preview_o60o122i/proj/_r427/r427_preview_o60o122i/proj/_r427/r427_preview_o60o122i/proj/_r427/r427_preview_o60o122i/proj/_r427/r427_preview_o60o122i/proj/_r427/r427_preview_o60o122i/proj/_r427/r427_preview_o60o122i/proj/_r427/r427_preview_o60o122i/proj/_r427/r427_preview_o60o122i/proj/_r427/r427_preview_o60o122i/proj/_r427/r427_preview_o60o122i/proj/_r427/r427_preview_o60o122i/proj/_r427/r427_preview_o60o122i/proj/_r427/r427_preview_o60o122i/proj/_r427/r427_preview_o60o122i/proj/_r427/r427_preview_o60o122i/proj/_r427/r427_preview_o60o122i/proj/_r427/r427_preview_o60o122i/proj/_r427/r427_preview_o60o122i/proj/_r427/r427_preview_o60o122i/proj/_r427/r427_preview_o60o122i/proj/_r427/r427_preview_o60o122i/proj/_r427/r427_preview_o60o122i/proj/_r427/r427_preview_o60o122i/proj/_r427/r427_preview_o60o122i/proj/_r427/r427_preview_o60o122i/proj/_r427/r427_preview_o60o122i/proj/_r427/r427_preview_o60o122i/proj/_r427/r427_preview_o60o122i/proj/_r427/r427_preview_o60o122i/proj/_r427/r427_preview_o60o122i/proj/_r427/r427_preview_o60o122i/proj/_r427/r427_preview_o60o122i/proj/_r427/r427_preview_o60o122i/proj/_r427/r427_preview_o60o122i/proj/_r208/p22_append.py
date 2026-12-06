# -*- coding: utf-8 -*-
"""R208 第三段四件套追加：R14_COMMON §2.241 / GOAL §1291 / LEAD_LOCK QZJ / STATUS_BOARD 第 208 轮第三段。"""
import io,os,hashlib,sys
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def bak(p,tag):
    b=open(p,'rb').read()
    dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    return dst,hashlib.sha256(b).hexdigest()

R14_BODY = u'''## 2.241 · R208 第三段（2026-11-29）· TeamTypeClass INI 装载器 0x6f1090（vtable 0x7f47d0 slot[25]）键->偏移全表 33 键 + +0xf2..+0xf7 六布尔键语义定案 + 0x763610/0x763690 = Waypoint 26 进制字母码编解码对 + 0x407860 形参口径与 0x1b58 真语义订正

**A. 主攻（静态本体，第一优先）.** `0x7f47d0` 是 `.?AVTeamTypeClass@@` 主视图 vftable（R208 前段四表之一），**slot[25] = `0x6f1090`**、**slot[26] = `0x6f1550`**（直读真表 dword，非猜）。`0x6f1090` 体 **336 条** `[0x6f1090,0x6f1542)`、体末 `ret 4`（`__thiscall` 单 this）。体内 `call` 频次：`0x5295f0` ×21、`0x5276d0` ×6、`0x528a10` ×5、`0x763610` ×2、`0x763690` ×2，余 8 种各 1。

**B. 键->偏移全表（本段核心取得）.** 体內 `push <str>` 候选 **33** 条（`House` 走 `0x475540` 属别路，余 **32** 条配到三 reader）。三 reader 实参口径由 `ret` 立即数定：`0x5295f0` `ret 0xc`（bool：段/键/默认值）、`0x5276d0` `ret 0xc`（int）、`0x528a10` `ret 0x14`（id：段/键/缓冲/长度/默认）。布尔键 **21** 个，每键前恰有 1 条「取旧值入 al/cl/dl」指令（`0x6f1150` `+0xa4` … `0x6f13f3` `+0xf5`），即**读-改-写**、默认值 = 旧值：

- `Loadable`→`+0xa4`(`0x6f116a`)、`Full`→`+0xa5`(`0x6f118d`)、`Annoyance`→`+0xa6`(`0x6f1198`)、`GuardSlower`→`+0xa7`(`0x6f11b8`)、`Recruiter`→`+0xa8`(`0x6f1254`)、`Autocreate`→`+0xa9`(`0x6f11db`)、`Prebuild`→`+0xaa`(`0x6f11e6`)、`Reinforce`→`+0xab`(`0x6f1206`)、`Whiner`→`+0xac`(`0x6f1277`)、`Aggressive`→`+0xad`(`0x6f12c5`)、`LooseRecruit`→`+0xae`(`0x6f12a2`)、`Suicide`→`+0xaf`(`0x6f1282`)、`Droppod`→`+0xb0`(`0x6f1229`)、`UseTransportOrigin`→`+0xb1`(`0x6f1234`)、`OnTransOnly`→`+0xb3`(`0x6f12d0`)。
- **`AvoidThreats`→`+0xf2`(`0x6f138b`)**、**`IonImmune`→`+0xf3`(`0x6f13ab`)**、**`TransportsReturnOnUnload`→`+0xf4`(`0x6f13f9`)**、**`AreTeamMembersRecruitable`→`+0xf5`(`0x6f141a`)**、**`IsBaseDefense`→`+0xf6`(`0x6f13ce`)**、**`OnlyTargetHouseEnemy`→`+0xf7`(`0x6f13d9`)**。六条写站字节一律 `88 86 <off>000000`（`8886f2000000` 等）。

int 键 8 个：`VeteranLevel`→`+0xa0`(`0x6f113f`)、`MindControlDecision`→`+0xc0`(`0x6f114a`)、`Priority`→`+0xb4`(`0x6f12f0`)、`Max`→`+0xb8`(`0x6f1313`)、`TechLevel`→`+0xcc`(`0x6f1324`)、`Group`→`+0x9c`(`0x6f1380`)、`Waypoint`→`+0xd4`(`0x6f1440`)、`TransportWaypoint`→`+0xd8`(`0x6f1473`)。`Tag`/`Script`/`TaskForce` 三 id 键读取后**不落 `[esi+off],reg` 直写站**（另路）。**带写站的键 29 个、去重偏移 29 个 ⇒ 一键一偏移、零共享、无歧义**（订正 R208 前段 QZI5 只列 `+0xf5` 的窄口径）。

**C. `+0xf0..+0xf7` 语义定案（R208 前段待办④的完整版）.** `+0xf2` = `AvoidThreats`、`+0xf3` = `IonImmune`、`+0xf4` = `TransportsReturnOnUnload`、`+0xf5` = `AreTeamMembersRecruitable`、`+0xf6` = `IsBaseDefense`、`+0xf7` = `OnlyTargetHouseEnemy`。`+0xf0`/`+0xf1` **零键站点**（`+0xf0` 是 `word[+0xf0]` 低字节、`+0xf1` 由 ctor `0x6f07d3` 清 0）⇒ `+0xf0..+0xf1` 不属本装载器，`+0xf2..+0xf7` 才是六个 INI 布尔键。

**D. `0x763610` / `0x763690` = Waypoint 字母码编解码对（新取得）.** `0x763610` 体 **36 条** `[0x763610,0x763681)`、**3 个 ret**（`0x763621`/`0x763643`/`0x763680`），`0x763681` 起 15 个 `0x90` 填充。三分支：`ecx==-1` ⇒ `mov byte[0xb72654],0` + 返回该缓冲；`ecx<0x1a` ⇒ `add ecx,0x41` + `wsprintfA(buf,"%c",ecx)`；否则 `idiv 0x1a`（除数 esi=0x1a）取余 `+0x41`、`0x4ec4ec4f` 魔乘 + `sar edx,3` + `shr eax,0x1f` 取商 `+0x40`，`wsprintfA(buf,"%c%c",商,余)`（**cdecl 实参压栈逆序：先压余、后压商**）。两格式串 `0x847f44="%c"`（3 B）、`0x847f3c="%c%c"`（5 B）均在 `.data`；两处调用为 `call dword ptr [0x7e14b0]` = **USER32.dll!wsprintfA**（PE 导入表解析）。`0x763690` 是逆函数（35 条到首 ret）：`0x7c990e`（isalpha）×2 + `0x7c97d3`（toupper）×2，`lea eax,[eax+edx*2-0x27]` 中 `edx = 13*esi = 13*(C0-0x41)` ⇒ 返回 **`26*(C0-0x41+1)+(C1-0x41)`**；`enc/dec` 在 `0..700` 全域互逆，锚点 `0→A`/`25→Z`/`26→AA`/`27→AB`/`51→AZ`/`52→BA`。
`0x763610` 的 7 处到达点全部只传 `ecx`（`0x6dd4b6`/`0x6dd4fe`/`0x6dd535`/`0x6f1420`/`0x6f1453`/`0x6f17ef`/`0x6f1808`），后四处均由 `mov ecx,dword[esi+0xd4]` 或 `[esi+0xd8]` 供参 ⇒ **Waypoint 数值经此编码成字母串落 INI，`0x763690` 反向解码**。

**E. `0x407860` 形参口径与 `0x1b58` 真语义（订正本段卡面 A6 的错误说法）.** `0x407860` 体 **109 条** `[0x407860,0x4079bb)`、**3 个 `ret 8`**（`0x407872`/`0x40798e`/`0x4079b8`）⇒ callee-cleanup，形参 2 个 dword，`ecx` = 全局池单例（`0x407010` 返回 `[0x87e728]`）。**`0x1b58`（`0x40787d` `b8581b0000`，全函数唯一）不是下限而是「arg1 非法时的默认地板」**：`0x407882 ja 0x40789c`（arg1>0 直接跳过）、`0x40788a jbe 0x407896`（arg2<=0 且 arg1<=0 才落到 `0x407896 mov [esp+0x18],eax` + `xor esi,esi`）。arg1 槽 `[esp+0x18]` 三读（`0x407876`/`0x407884`/`0x4078e3`）一写（`0x407896`），**arg2 槽 `[esp+0x1c]` 全函数零访问** ⇒ 第二形参在静态面上完全未被使用（签名残缺，如实登记）。四静态站点 arg1 = `0x1388`/`0x4e20`/`0xbb8`/`0xbb8` **恒 >0** ⇒ **`0x1b58` 默认分支在全部静态到达点不可达**。

**F. `call 0x407860` 站点真数 = 4（本轮自错 E1，审计员反证成立）.** 全段线性 `disasm_lite` 单遍流给 **3** 处（`0x5bc8cd`/`0x7522fb`/`0x752ae6`），漏 `0x72072b`；改用 **E8 rel32 暴力扫** 得 **4** 处，且 `0x72072b` 字节 `e83071ceff` 的 rel32 解算 = `0x407860`、按带重同步的局部解码确认它落在指令边界上（非内联数据误判）。**教训写法：跨全段的 call 站点统计必须「E8 暴力臂 + 对齐臂」两臂对照，单臂结果记为下界而非真值。**

**G. `0x408080` = 名字拷贝 + 只清 `+0xf3`.** 体 **11 条** `[0x408080,0x40809e)`：`0x408083` 压长度 `0x50`、`0x408085` 压源 `edx`、`0x408086` `lea eax,[esi+0xa4]`、`0x40808d call 0x7c91d0`（strncpy 家族）、`0x408095` 清 `+0xf3`，**该写指令恰 7 字节 `c686f300000000`**（`c6`+`86`+disp32 `f3 00 00 00`+imm8 `00`；审计员 A8 的「6 字节立即数」说法错，本轮 S7-3 已复算）。对 `byte[esi+0xf2]` 零站点（反控成立）。三到达点 `0x72073e`/`0x752311`/`0x752afc`，各自前一刻 `edx` 立即数分别 = `0x844750="Music Stream"`、`0x84667c="EVA Stream"`、`0x846688="Taunt Stream"`（三串均 `.data`）。`0x407860` 自身把 `0x8162c8="Audio Stream"` 拷进 `+0xa4`（`repne scasb` + `rep movsd` 序列，长度上限 `0x50`）。

**H. 同偏移跨类禁互代（第 4 次独立复现）.** `+0xf2`/`+0xf3` 在 **TeamTypeClass** 里是 `AvoidThreats`/`IonImmune` 两个 INI 布尔键（写站 `0x6f138b`/`0x6f13ab`）；在 **`0x407860` 隐私对象**（Audio/EVA/Taunt Stream 容器）里，`+0xf3` 是「已装载标志」、由 `0x408080` 在拷完名字后清 0，`+0xf2` 在该类零站点。两类无继承关系（`0x407860` 体内 vftable 立即数安装 0 处，`0x408080`/`0x407860` 在 `.rdata+.data` 引用各 0）⇒ 同名偏移**不可互代**。

**I. 判据.** `_r208/m41_suite.py` **62 断言 0 FAIL**（S1 5 / S2 6 / S3 5 / S4 10 / S5 8 / S6 10 / S7 8 / S8 3 / S9 5，含 6 条反控）。全程 `disasm_lite` 64KB 分块全段扫（`ins=1150117`）+ 命中地址单开 `disasm` + `resync()` 重同步局部解码；**无整段 `detail=True`**；无孤儿进程。断言内所有字节串、地址、条数均现测后填入，无预估。

**J. 跨家族（§2.12 规则 D 全复算）.** exec `#623`（hy4，7 回合 / 4.18 分钟，无 OVERTIME）T1–T8 与负控 N1–N3 复算一致：`0x763610` 36 条三分支、`%c`/`%c%c`、`wsprintfA`；`0x763690` 公式与 `0x27` 单站点；`0x407860` 109 条 + 3 个 `ret 8`；`0x408080` 11 条与 `0x50`/`+0xa4`；三串名；IAT 372 槽与 6 槽命名；`0x5295f0` `ret 0xc`。其方法学说明「全段 `disasm_lite` 在内联数据处失步，改用 E8 相对扫 + 入口同步」**与本轮 E1 同因**，独立复现。审计 `#624`（deepseek，15 回合 / 4.63 分钟，无 OVERTIME）**10 TRUE / 2 FALSE**：A7 FALSE 成立（4 站点，反证 `0x72072b` `e83071ceff`）⇒ 主会话按 E1 订正数字；A8 FALSE 成立（`c686f300000000` 7 字节）⇒ 订正卡面措辞。**A6 审计判 TRUE 但主会话复算为错**：审计员顺着卡面「0x1b58 是下限」走，未检查 `0x407882 ja` 的跳过条件与 arg1 恒 >0；主会话 S6-6 复算后改判为「arg1<=0 时的默认地板、静态不可达」，**不采纳审计员 A6**。Q1（实参属调用方栈、但 0x407860 是 callee-cleanup 非 `__cdecl`）/ Q2（`0x752ad0` 对 `0xb1d4cc` 零写）/ Q3（7 字节 `c686f300000000`）三问复算一致。

**K. 自错 5 条 0 进结论.** E1 全段线性流失步致 `call 0x407860` 报 3 处（真值 4，缺 `0x72072b`）；E2 局部解码窗口起点非指令边界致 `push` 序列错位（`0x720722 add byte ptr [eax],al`），加 `resync()` 后恢复；E3 断言里 `bytes` 与 `str` 混比致 21 条假 FAIL；E4 `for i,k in enumerate(b)` 变量序颠倒致 `AttributeError`；E5 两处「`... or True`」空洞断言（永真），改为真实判据（S2-6 去重偏移计数、S9-2 全 `.text` 写站区间判定）。

**L. 落盘与门禁.** R14_COMMON **§2.241** CR 保持 **1081**；GOAL **§1291** CR 保持 **337**；本段 **QZJ** CR 保持 **137**；STATUS_BOARD 第 208 轮第三段 CR 保持 **0**（开局 **266 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，ARCH CR 保持 **2952**（1604877→1609082 B），归档后 **228 行**，追加后 **240 行** ≤ 300）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（本轮 S9-5 现测）。

**M. 未取得.** ① 三宿主 `0x720590`（Themes 枚举器）/`0x752290`（`audio` 段）/`0x752ad0` 的**类名**——三宿主体内零 vftable 安装、`0x408080`/`0x407860` 零表引用，且本轮新增反证：`.rdata+.data` 无任何指向三宿主的 dword；② `0x407860` 第二形参（`[esp+0x1c]`）**全函数零访问**，其声明语义不可静态判定（签名残缺）；③ `+0x6cc` 死存设计意图（R208 前段遗留）；④ `0x4035f0` 的 `0x7f` 上限与 `0x666` 阈值常量语义（R230 遗留）；⑤ `0x4093f0` 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主（R230 遗留）；⑥ `+0x0c` 守卫字节置位者（R228 遗留）。
'''
print('R14 body bytes =',len(R14_BODY.encode('utf-8')))
