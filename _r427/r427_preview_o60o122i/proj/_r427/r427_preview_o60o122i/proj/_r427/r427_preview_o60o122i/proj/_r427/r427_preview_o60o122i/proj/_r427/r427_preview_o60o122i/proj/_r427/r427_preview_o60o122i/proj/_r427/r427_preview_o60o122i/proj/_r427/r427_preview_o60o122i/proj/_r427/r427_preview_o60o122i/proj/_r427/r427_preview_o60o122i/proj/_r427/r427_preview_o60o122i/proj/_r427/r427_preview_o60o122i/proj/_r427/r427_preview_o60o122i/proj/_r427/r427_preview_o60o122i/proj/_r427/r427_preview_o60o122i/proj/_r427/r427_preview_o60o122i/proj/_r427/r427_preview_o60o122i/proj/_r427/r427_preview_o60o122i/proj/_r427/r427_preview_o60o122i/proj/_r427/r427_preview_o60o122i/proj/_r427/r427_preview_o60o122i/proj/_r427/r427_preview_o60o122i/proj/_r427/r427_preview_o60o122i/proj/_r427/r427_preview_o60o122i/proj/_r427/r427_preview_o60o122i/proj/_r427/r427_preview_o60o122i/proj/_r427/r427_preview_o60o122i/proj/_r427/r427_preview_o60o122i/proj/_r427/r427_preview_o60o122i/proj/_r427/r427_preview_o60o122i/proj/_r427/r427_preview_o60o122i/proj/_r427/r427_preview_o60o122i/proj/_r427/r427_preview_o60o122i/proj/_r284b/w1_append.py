#!/usr/bin/env python3
# R284 w1: four-piece append (R14_COMMON 2.352 / LEDGER 1405 / LEAD_LOCK SI / STATUS_BOARD R284)
# with wx backup, sha256+CR assertions, one-shot write, readback verify.
import hashlib, os, time, sys, re
BASE='/home/t628/projects/ra2-campaign-forge/'
BK=BASE+'R17_LEAD_BASELINE/'
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)

R14=BASE+'lead/next_re_20261117_r14/R14_COMMON.md'
LED=BASE+'lead/GOAL_THREE_TARGETS_20261018.md'
LCK=BASE+'lead/LEAD_LOCK'
BRD=BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'

def sha(b): return hashlib.sha256(b).hexdigest()

# ---------- content ----------
R14_TXT = """
## 2.352 · R284（harness 轮次 283 接续）Init Commands 真值 89 个命令注册对象（非 42）+ 9 个命令构造子与 RTTI 定名 + CommandContainer 0x87f658 双 vtable 实为 7 槽 + 容器 B 0x87f680 与 0x538780/0x5387d0/0x5388a0/0x538980 四成员真体

**A · 开局问题与判据.** R283 结转 T①：14 个命令构造子字段布局与 0x7eb84c 五变体语义。判据：① 若函数体内每个 push 4 分配的对象都用 mov [eax],<rdata> 内联写 vtable，则该 vtable 的 COL[-4] 指向 .rdata 且 COL+12 的 TypeDescriptor 名以 .?AV 开头；② 若同一 vtable 被多次注册，则区分变体的唯一手段只能是对象内某个字段的立即数，逐次取值必然构成 1..N 序列；③ 若某地址既不在任何 vtable 槽、也不被 e8 直接调用之外的方式引用，则它是局部构造函数而非虚函数。

**B · 注册对象总数订正 42 → 89.** 0x532150 体内 call 0x7c8e17 站点 89 个，前面最近的 push 立即数只有 4（41 次）与 8（48 次）两种。R283 的 42 只是 4 字节内联 vtable 那一波；另 47 个 8 字节对象走 push 小立即数 + mov ecx,eax + call <ctor>。89 个分配块按 [alloc_k, alloc_{k+1}) 严格切分后 89/89 全部可分类，无跨块串扰。

**C · 两波插入路径.** 42 个内联对象在写完 vtable 后直接手工数组存：mov ecx,[0x87f65c] + mov [ecx+eax*4],esi（计数字面量 [0x87f668] 自增），体内 42 次；47 个 ctor 对象改为 mov ecx,0x87f658 + push + call 0x538780，体内 47 次。两条路径的插入站点数分别等于两波对象数（42 / 47），合计 89。47 个插入站点地址自 0x5333a1 起等差 0x30 连续 46 次，末尾一次跨 0x2e。

**D · 46 个命令类与 5 个多实例类.** 89 个注册 → 46 个不同 RTTI 类：41 个类各 1 实例，4 个类各 10 实例（CreateTeam / SelectTeam / AddTeam / CenterTeam），Taunt 8 实例。每个多实例类的 id 均为 1..N 连续（N 为实例数），类内互不重复，故 id 是"该类内的命令变体序号"而非全局命令号。

**E · CreateTeam 的两段式注册（R283 五变体之谜解）.0x7eb84c 9 槽：0x535cd0 / 0x535c20 / 0x535c40 / 0x535c70 / 0x535c90 / 0x535bd0 / 0x535be0 / 0x535bf0 / 0x535cc0。该类 10 个实例分两段：前 5 个（分配站点 0x533134 / 0x5331a8 / 0x53321c / 0x533290 / 0x533304）内联写 vtable 并在 0x533140 / 0x5331b4 / 0x533228 / 0x53329c / 0x533310 写 [eax+4] = 1..5；后 5 个（同一批分配站点之后的 0x533378 / 0x5333a8 / 0x5333d8 / 0x533408 / 0x533438）改调构造函数 0x535c00，后者 body 仅 5 条（mov eax,ecx / mov ecx,[esp+4] / mov [eax+4],ecx / mov [eax],0x7eb84c / ret 4），把 id 6..10 写进同一字段。两段写出的 vtable 完全相同 ⇒ R283 的"五变体"不是五个子类，而是同一命令的 10 个变体被分两批注册。

**F · 9 个命令构造子.** 0x535c00（CreateTeam，id 6..10）、0x535fc0（SelectTeam，id 1..10）、0x5360b0（AddTeam，id 1..10）、0x5361a0（CenterTeam，id 1..10）、0x536290（Taunt，id 1..8）五个都是 mov eax,ecx + mov ecx,[esp+4] + mov [eax+4],ecx + mov [eax],<vt> + ret 4 的同构 5 条体；0x537b40（ScreenCapture）/ 0x537dd0（PageUser）/ 0x537e70（CursorPosition）/ 0x537f10（Delete）四个是 mov eax,ecx + mov [eax],<vt> + ret 的无参体（调用点 0x533b96 / 0x533bc4 / 0x533bf2 / 0x533c20 前 5 条内无 push 立即数）。9 个 ctor 写的 vtable 依次 0x7eb84c / 0x7ebe64 / 0x7ebe8c / 0x7ebeb4 / 0x7ebedc / 0x7ebf04 / 0x7ebf2c / 0x7ebf54 / 0x7ebf7c，RTTI 全部命中 .?AV<Name>CommandClass@@。基类 vtable 0x7ebe3c = .?AVCommandClass@@，9 槽，槽 5/6/7 = 0x535bd0 / 0x535be0 / 0x535bf0 被全部 39 张派生表共享。

**G · RTTI 解析口径（本轮新增可复算路径）.** vtable 前一个 dword（vt-4）是 .rdata 里的 CompleteObjectLocator；其 +12 是 TypeDescriptor 指针，而 TypeDescriptor 不在 .rdata 而在 .data（本例 0x826d90 段），+8 起为修饰名。R283 及本轮 m08..m14 早期版本因要求 TypeDescriptor 落在 .rdata 而漏判全部类名（46 类全 None），m18 起改用 .data 判定后 46/46 命中。m20/m25 复算通过。

**H · CommandContainer 0x87f658 vtable 槽数订正 5 → 7.** 两张表 0x7e182c（活体）与 0x7e184c（析构降级）各 7 槽：0x7e182c = 40c160 / 40beb0 / 40c030 / 40be50 / 40c0e0 / 40be80 / 40bea0，0x7e184c = 40c110 / 40beb0 / 40bef0 / 40bfa0 / 40bfd0 / 40c010 / 40bea0。槽 1（0x40beb0）实为"容量相等 + 逐元素 4 字节比较"的相等判定，不是扩容例程；扩容在槽 2 = 0x40c030（0x7c8e17 分配 + 逐元素拷贝 + 0x7c8b3d 释放旧数组）。0x538780 体内唯一间接调用 0x5387a8 ff 52 08 正是 [edx+8] = 槽 2。槽 0 两张表不同 = 析构降级链（0x40c160 先写 0x7e184c 再按 +0xd 字节决定释放）；槽 6（0x40bea0）两表共用。

**I · 0x87f680 容器与四成员真体.** 0x87f680 与 0x87f658 都落在 .data 的 BSS 尾巴（.data 文件后备止于 0x87e000；注意 .rsrc 0xb7a000 与 .detour 0xb93000 在更高 VA 仍有文件字节，故"文件后备止于 0x87e000"只对 .data 成立）。0x87f680 初始化入口 0x40bd70（0x40bd68..0x40bd6f 八个 0x90），体 11 条：清 +0/+4/+8、byte +0xc、+0x10 后 push 0x40bda0 + call 0x7c978a 注册 atexit；注册体 0x40bda0 释放 [0x87f680] 并清同样 5 个字段。0x87f658 ctor 入口 0x40bdd0（0x40bdca..0x40bdcf 六个 0x90；R283 记的 0x40bdca 是 nop 填充起点），dtor 0x40be10。四成员可达体与出口：0x538780 = 35 条 / 2 个 ret 4（0x5387b2 与 0x5387cd）、字段 base[+4] cap[+8] count[+0x10] growable byte[+0xd] step[+0x14]；0x5387d0 = 81 条 / 2 个 ret 8（0x53888a 与 0x538894）、容器 B 元素 8 字节（lea edx,[ebp*8] 与 [eax+edi+4] 可证）、字段 base[0] count[+4] cap[+8] sortedflag byte[+0xc]、扩容下限 0xa、0x7c8e17 分配 / 0x7c8b3d 释放旧数组；0x5388a0 = 90 条 / 2 个 ret 4（0x538920 与 0x538972）、首调时 call 0x7c8b48（比较器 0x48bc20）排序并置 [+0x10]=0 / byte[+0xc]=1，随后按记录首 dword 二分（[ebp+eax*8]）；0x538980 = 71 条 / 3 个 ret 4（0x5389a6 / 0x538a04 / 0x538a14）。四函数体的第一个 ret 都在函数中部而不是末尾，按"到第一个 ret 为止"定界会各少算 10 / 7 / 36 / 49 条。

**J · Init Commands 尾段与复算.** 0x533c3e..0x533d1d 共 47 条：0x533c3e call 0x533d20（后者 push 0x827b88 KEYBOARDMD.INI 进 0x4739f0），随后 9 次 mov ecx,0x87f680，键立即数 0x2e / 0x1b / 0x20（0x538980 查 → 命中则 0x5388a0 取 → 0x5387d0 追加）。复算终态 _r284b/m25_final.py 36 PASS / 0 FAIL；m21_bounds.py 10 PASS / 0 FAIL；m22_audit_recalc.py 7 PASS / 0 FAIL。子代理 #1044 hy4flash-free/exec R284-A-WAVE2（区间 0x533360..0x533c60 = 715 条 / 47 分配 / 47 插入 / 9 ctor，8 控制项 7 PASS 1 FAIL 且 FAIL 是卡面写错"分配数必为偶数"）、#1045 hy4flash-free/exec R284-B-CONTAINER（四成员字段读写普查，结论方向对但体长全部截断在第一个 ret）、#1046 deepseek-v4.1-flash/audit R284-C-AUDIT（16 轮 267 s，16 条判据 12 CONFIRMED / 2 PARTIAL / 0 REFUTED；两条 PARTIAL 分别是"47 个 ctor 里 4 个无 push 立即数"与"0x538780 实为 35 条而非 34"），三处订正均由主会话 m22 复算采纳。

**K · 未取得.** ① 46 个命令类的 LoadFromINI / SaveToINI 键串与命令分发消费者；② 0x87f680 的 8 字节记录第二字段（payload）语义；③ 0x533d20 完整体（已见 0x535aa0 / 0x4739f0 / 0x4741f0，未到 ret）；④ 0x52cd70 调用的 0x431b80 / 0x43ae50 / 0x4739f0 / 0x4741f0 四个规则解析子函数体内；⑤ 0x69a120 第 4 条 0x1bc 构造路径；⑥ TypeList<DiskID> 枚举与 MISSIONS.YRO 映射；⑦ FACT_INDEX 引脚（单独一轮）。
"""

LED_TXT = """
## §1405 · R284 Init Commands 真值 89 个命令注册（非 42）＋ 9 个命令构造子与 46 个 RTTI 类名 ＋ CommandContainer 0x87f658 双 vtable 实为 7 槽（槽 1 是相等判定、槽 2 才是扩容）＋ 容器 B 0x87f680 与四成员真体

- 注册对象总数 42 → 89：0x532150 体内 call 0x7c8e17 站点 89，push 立即数只有 4（41 次）与 8（48 次）；R283 的 42 只是 4 字节内联 vtable 那一波，另 47 个 8 字节对象走 push 小立即数 + mov ecx,eax + call ctor。按 [alloc_k, alloc_{k+1}) 严格切块后 89/89 全可分类。
- 两波插入路径：42 个内联对象手写 mov ecx,[0x87f65c] + mov [ecx+eax*4],esi（计数 [0x87f668] 自增）共 42 次；47 个 ctor 对象改走 mov ecx,0x87f658 + push + call 0x538780 共 47 次。47 个插入站点自 0x5333a1 起等差 0x30 连续 46 次，末次跨 0x2e。
- 46 个命令类 / 89 实例：41 类各 1 实例、CreateTeam / SelectTeam / AddTeam / CenterTeam 各 10、Taunt 8；每类 id 为 1..N 连续且类内不重复 ⇒ id 是类内变体序号而非全局命令号。
- CreateTeam 10 实例分两段：前 5 个内联 vtable 并在 0x533140 / 0x5331b4 / 0x533228 / 0x53329c / 0x533310 写 [eax+4] = 1..5；后 5 个改调 0x535c00（5 条同构体：mov eax,ecx / mov ecx,[esp+4] / mov [eax+4],ecx / mov [eax],0x7eb84c / ret 4）写 6..10，vtable 完全相同 ⇒ R283「0x7eb84c 五变体」实为同一命令 10 个变体被分两批注册。
- 9 个构造子：0x535c00 CreateTeam（6..10）/ 0x535fc0 SelectTeam（1..10）/ 0x5360b0 AddTeam（1..10）/ 0x5361a0 CenterTeam（1..10）/ 0x536290 Taunt（1..8）五个 5 条同构体；0x537b40 ScreenCapture / 0x537dd0 PageUser / 0x537e70 CursorPosition / 0x537f10 Delete 四个无参体（ret 无立即数，调用点 0x533b96 / 0x533bc4 / 0x533bf2 / 0x533c20 前无 push 立即数）。写出 vtable 依次 0x7eb84c / 0x7ebe64 / 0x7ebe8c / 0x7ebeb4 / 0x7ebedc / 0x7ebf04 / 0x7ebf2c / 0x7ebf54 / 0x7ebf7c。
- RTTI 解析口径（新）：vt-4 是 .rdata 的 COL，COL+12 是 TypeDescriptor 指针，该 TypeDescriptor 在 .data（0x826d90 段）而非 .rdata，名字从 +8 起。早期版本要求 TD 落 .rdata 导致 46 类全漏，改用 .data 后 46/46 命中。基类 0x7ebe3c = .?AVCommandClass@@ 9 槽，槽 5/6/7 = 0x535bd0 / 0x535be0 / 0x535bf0 被 39 张派生表共享；0x7eb84c 9 槽 = 0x535cd0 / 0x535c20 / 0x535c40 / 0x535c70 / 0x535c90 / 0x535bd0 / 0x535be0 / 0x535bf0 / 0x535cc0。
- CommandContainer 0x87f658 双 vtable 槽数 5 → 7：0x7e182c = 40c160 / 40beb0 / 40c030 / 40be50 / 40c0e0 / 40be80 / 40bea0，0x7e184c = 40c110 / 40beb0 / 40bef0 / 40bfa0 / 40bfd0 / 40c010 / 40bea0。槽 1（0x40beb0）是"容量相等 + 逐元素 4 字节比较"的相等判定；扩容在槽 2（0x40c030，0x7c8e17 分配 + 拷贝 + 0x7c8b3d 释放旧数组），0x538780 的唯一间接调用 0x5387a8 ff 52 08 正是 [edx+8]。
- 0x87f680（容器 B）：与 0x87f658 同落 .data BSS 尾巴（.data 文件后备止 0x87e000；.rsrc 0xb7a000 / .detour 0xb93000 在更高 VA 仍有文件字节，故该界只对 .data 成立）。初始化入口 0x40bd70（0x40bd68..0x40bd6f 八 0x90），清 +0/+4/+8/byte+0xc/+0x10 后 push 0x40bda0 + call 0x7c978a；atexit 0x40bda0 释放 [0x87f680]。0x87f658 ctor 入口 0x40bdd0（0x40bdca..0x40bdcf 六个 0x90，R283 记的 0x40bdca 是填充起点），dtor 0x40be10。
- 四成员真体（按分支可达性定界，不能停在第一个 ret）：0x538780 = 35 条 / 2 ret 4（0x5387b2 + 0x5387cd）、字段 base[+4] cap[+8] count[+0x10] growable byte[+0xd] step[+0x14]；0x5387d0 = 81 条 / 2 ret 8（0x53888a + 0x538894）、元素 8 字节（lea edx,[ebp*8]、[eax+edi+4]）、字段 base[0] count[+4] cap[+8] sortedflag byte[+0xc]、扩容下限 0xa；0x5388a0 = 90 条 / 2 ret 4（0x538920 + 0x538972）、首调 call 0x7c8b48（比较器 0x48bc20）排序后按记录首 dword 二分（[ebp+eax*8]）；0x538980 = 71 条 / 3 ret 4（0x5389a6 / 0x538a04 / 0x538a14）。停第一个 ret 各少算 10 / 7 / 36 / 49 条。
- Init Commands 尾段 0x533c3e..0x533d1d（47 条）：0x533c3e call 0x533d20（后者 push 0x827b88 KEYBOARDMD.INI 进 0x4739f0），随后 9 次 mov ecx,0x87f680，键 0x2e / 0x1b / 0x20（0x538980 查 → 0x5388a0 取 → 0x5387d0 追加）。
- 复算终态：_r284b/m25_final.py 36 PASS / 0 FAIL、m21_bounds.py 10 PASS / 0 FAIL、m22_audit_recalc.py 7 PASS / 0 FAIL、m24_slots.py 7 PASS / 0 FAIL。子代理 #1044 hy4flash-free/exec R284-A-WAVE2（715 条 / 47 分配 / 47 插入 / 9 ctor）、#1045 hy4flash-free/exec R284-B-CONTAINER（体长被第一 ret 截断）、#1046 deepseek-v4.1-flash/audit R284-C-AUDIT（16 轮 267 s，12 CONFIRMED / 2 PARTIAL / 0 REFUTED）。门禁 check_disc.py（R166）exit 0。
"""

LOCK_TXT = """
## SI · R17 第 283 轮（2026-12-02）· Init Commands 真值 89 个命令注册对象（R283 的 42 只是内联 vtable 那一波，另 47 个走 9 个构造子）+ 89 注册 → 46 个 RTTI 命令类（41 单例 + 4×10 + 1×8）+ CreateTeam 10 变体两段式（内联 id 1..5 + ctor 0x535c00 id 6..10，同一 vtable 0x7eb84c）+ CommandContainer 0x87f658 双 vtable 订正为 7 槽（槽 1 = 相等判定、槽 2 = 扩容）+ 容器 B 0x87f680 与 0x538780/0x5387d0/0x5388a0/0x538980 四成员真体（停在第一个 ret 会各少算 10/7/36/49 条）

**A · 判据与开局问题.** R283 结转 T①（14 个命令构造子字段布局、0x7eb84c 五变体语义）。判据：① 内联写 vtable 的对象其 vt-4 是 .rdata 的 COL，COL+12 的 TypeDescriptor 名以 .?AV 开头（注意 TD 在 .data 不在 .rdata）；② 同一 vtable 多次注册时变体只能靠对象内某个立即数字段区分，逐次取值必为 1..N；③ 既不在任何 vtable 槽、也不被 e8 以间接方式引用的地址是局部构造函数而非虚函数。

**B · 注册总数订正.** 0x532150 体内 call 0x7c8e17 = 89 站点，前最近 push 立即数只有 4（41 次）/ 8（48 次）。R283 的 42 是 4 字节内联 vtable 那一波；另 47 个 8 字节对象 push 小立即数 + mov ecx,eax + call ctor。按 [alloc_k, alloc_{k+1}) 严格切块 89/89 全分类（m12 的宽松按块扫描会把下一块的 push 立即数串进来、m13 的 imm 取值只读 operands[0]，两次都被 m14 的状态机取代）。

**C · 两波插入路径.** 42 个内联对象手写 mov ecx,[0x87f65c] + mov [ecx+eax*4],esi（计数 [0x87f668] 自增）42 次；47 个 ctor 对象 mov ecx,0x87f658 + push + call 0x538780 47 次。47 个插入站点自 0x5333a1 起等差 0x30 连续 46 次，末次跨 0x2e；站点数与两波对象数 42 / 47 一一对应。

**D · 46 个命令类.** 41 类各 1 实例；CreateTeam / SelectTeam / AddTeam / CenterTeam 各 10；Taunt 8。每类 id 为 1..N 连续、类内不重复 ⇒ id = 类内变体序号（不是全局命令号）。9 个 ctor 的 id 组：[6,7,8,9,10] / [1..10] / [1..10] / [1..10] / [1..8] / 4 个无参（0x537b40 ScreenCapture、0x537dd0 PageUser、0x537e70 CursorPosition、0x537f10 Delete）。

**E · CreateTeam 两段式（R283 五变体之谜）.0x7eb84c 9 槽 = 0x535cd0 / 0x535c20 / 0x535c40 / 0x535c70 / 0x535c90 / 0x535bd0 / 0x535be0 / 0x535bf0 / 0x535cc0。前 5 实例（分配 0x533134 / 0x5331a8 / 0x53321c / 0x533290 / 0x533304）内联写 vtable 并在 0x533140 / 0x5331b4 / 0x533228 / 0x53329c / 0x533310 写 [eax+4] = 1..5；后 5 实例（0x533378 / 0x5333a8 / 0x5333d8 / 0x533408 / 0x533438）调 0x535c00（体 5 条：mov eax,ecx / mov ecx,[esp+4] / mov [eax+4],ecx / mov [eax],0x7eb84c / ret 4）写 6..10。两段 vtable 相同 ⇒ 五变体实为同一命令 10 个变体分两批注册。

**F · 命令类继承骨架.** 基类 vtable 0x7ebe3c = .?AVCommandClass@@，9 槽，槽 5/6/7 = 0x535bd0 / 0x535be0 / 0x535bf0 被 39 张派生表共享；槽 1 全为 0x4c9150 桩。9 个 ctor 写出的 vtable 依次 0x7eb84c / 0x7ebe64 / 0x7ebe8c / 0x7ebeb4 / 0x7ebedc / 0x7ebf04 / 0x7ebf2c / 0x7ebf54 / 0x7ebf7c。

**G · RTTI 解析口径（新增）.vt-4 = .rdata 的 COL；COL+12 = TypeDescriptor 指针；TypeDescriptor 在 .data（0x826d90 段）而非 .rdata，名字从 +8 起。R283 与本轮 m08..m14 早期因要求 TD 落 .rdata 导致 46 类全 None，m18 改 .data 判定后 46/46 命中，m20/m25 复算通过。

**H · CommandContainer 0x87f658 槽数订正 5 → 7.** 0x7e182c = 40c160 / 40beb0 / 40c030 / 40be50 / 40c0e0 / 40be80 / 40bea0；0x7e184c = 40c110 / 40beb0 / 40bef0 / 40bfa0 / 40bfd0 / 40c010 / 40bea0。槽 1（0x40beb0）是"容量相等 + 逐元素 4 字节比较"的相等判定，不是扩容；扩容在槽 2（0x40c030：0x7c8e17 分配 + 逐元素拷贝 + 0x7c8b3d 释放旧数组），0x538780 体内唯一间接调用 0x5387a8 ff 52 08 正是 [edx+8]。槽 0 两表不同 = 析构降级链（0x40c160 / 0x40c110 都先写 0x7e184c，再按 [+0xd] 决定是否释放 [+4]）；槽 6（0x40bea0）两表共用。

**I · 容器 B 0x87f680 与四成员真体.** 0x87f680 与 0x87f658 同落 .data BSS 尾巴（.data 文件后备止于 0x87e000；.rsrc 0xb7a000 / .detour 0xb93000 在高 VA 仍有文件字节 ⇒ 该界只对 .data 成立）。0x87f680 初始化入口 0x40bd70（0x40bd68..0x40bd6f 八 0x90），体 11 条：清 +0/+4/+8、byte +0xc、+0x10，push 0x40bda0 + call 0x7c978a；atexit 0x40bda0 释放 [0x87f680] 并清同 5 字段。0x87f658 ctor 入口 0x40bdd0（0x40bdca..0x40bdcf 六 0x90，R283 记的 0x40bdca 是填充起点，不是入口），dtor 0x40be10。四成员：0x538780 = 35 条 / 2 ret 4（0x5387b2 + 0x5387cd）、base[+4] cap[+8] count[+0x10] growable byte[+0xd] step[+0x14]；0x5387d0 = 81 条 / 2 ret 8（0x53888a + 0x538894）、元素 8 字节（lea edx,[ebp*8]、[eax+edi+4]）、base[0] count[+4] cap[+8] sortedflag byte[+0xc]、下限 0xa、0x7c8e17 分配 / 0x7c8b3d 释放旧数组；0x5388a0 = 90 条 / 2 ret 4（0x538920 + 0x538972）、首调 call 0x7c8b48（比较器 0x48bc20）排序并置 [+0x10]=0 / byte[+0xc]=1，再按记录首 dword 二分（[ebp+eax*8]）；0x538980 = 71 条 / 3 ret 4（0x5389a6 / 0x538a04 / 0x538a14）。停在第一个 ret 会各少算 10 / 7 / 36 / 49 条。

**J · 尾段与复算.** 0x533c3e..0x533d1d 共 47 条：0x533c3e call 0x533d20（后者 push 0x827b88 KEYBOARDMD.INI 进 0x4739f0），随后 9 次 mov ecx,0x87f680，键立即数 0x2e / 0x1b / 0x20（0x538980 查 → 0x5388a0 取 → 0x5387d0 追加）。复算终态：_r284b/m25_final.py 36 PASS / 0 FAIL、m21_bounds.py 10 PASS / 0 FAIL、m22_audit_recalc.py 7 PASS / 0 FAIL、m24_slots.py 7 PASS / 0 FAIL。审计 #1046 报 P3/P9 两条 PARTIAL（"47 个 ctor 里 4 个无 push 立即数"、0x538780 实为 35 条而非 34），均由 m22 复算采纳；其"文件后备止于 0x87e000"的措辞订正为只对 .data 成立，也由 m22 A2/A3 复算采纳。

**K · 未取得（R284 结转 R285）.** ① 46 个命令类的 LoadFromINI / SaveToINI 键串与命令分发消费者；② 0x87f680 的 8 字节记录第二字段（payload）语义；③ 0x533d20 完整体（已见 0x535aa0 / 0x4739f0 / 0x4741f0 三个调用，未到 ret）；④ 0x52cd70 调用的 0x431b80 / 0x43ae50 / 0x4739f0 / 0x4741f0 四个规则解析子函数体内；⑤ 0x69a120 第 4 条 0x1bc 构造路径；⑥ TypeList<DiskID> 枚举与 MISSIONS.YRO 映射；⑦ FACT_INDEX 引脚（单独一轮）。
"""

BRD_TXT = """
## R284 · 2026-12-02 · Init Commands 真值 89 个命令注册（R283 的 42 只是内联 vtable 那一波）+ 46 个 RTTI 命令类 + CreateTeam 10 变体两段式 + CommandContainer 0x87f658 双 vtable 实为 7 槽（槽 1 相等判定 / 槽 2 扩容）+ 容器 B 0x87f680 与四成员真体

- 主攻：gamemd.exe 静态本体，R283 结转 T①（14 个构造子字段布局与 0x7eb84c 五变体）结案；新增命令类名全表与容器槽数订正
- 注册总数 42 → 89：call 0x7c8e17 站点 89，push 立即数只有 4（41）/ 8（48）；42 个 4 字节对象内联写 vtable 并手写 mov ecx,[0x87f65c] + mov [ecx+eax*4],esi（42 次），47 个 8 字节对象 push 小立即数 + mov ecx,eax + call ctor 后经 mov ecx,0x87f658 + call 0x538780 插入（47 次）
- 46 个命令类 / 89 实例：41 类各 1；CreateTeam / SelectTeam / AddTeam / CenterTeam 各 10；Taunt 8；每类 id 1..N 连续且类内不重复 ⇒ id 是类内变体序号
- 9 个构造子：0x535c00（CreateTeam，id 6..10）/ 0x535fc0 / 0x5360b0 / 0x5361a0（id 各 1..10）/ 0x536290（Taunt 1..8）为 5 条同构体（mov eax,ecx / mov ecx,[esp+4] / mov [eax+4],ecx / mov [eax],vt / ret 4）；0x537b40 / 0x537dd0 / 0x537e70 / 0x537f10 为 3 条无参体（mov eax,ecx / mov [eax],vt / ret）
- CreateTeam 10 变体两段式：前 5 个内联并在 0x533140 / 0x5331b4 / 0x533228 / 0x53329c / 0x533310 写 [eax+4]=1..5，后 5 个调 0x535c00 写 6..10，vtable 同为 0x7eb84c ⇒ R283「五变体」实为同一命令分两批注册
- RTTI 口径：vt-4 = .rdata 的 COL，COL+12 的 TypeDescriptor 在 .data（0x826d90 段）不在 .rdata，名字从 +8 起；早期要 TD 落 .rdata 导致 46 类全漏，改 .data 后 46/46 命中
- CommandContainer 0x87f658 双 vtable 5 → 7 槽：0x7e182c = 40c160 / 40beb0 / 40c030 / 40be50 / 40c0e0 / 40be80 / 40bea0；0x7e184c = 40c110 / 40beb0 / 40bef0 / 40bfa0 / 40bfd0 / 40c010 / 40bea0；槽 1（0x40beb0）是相等判定、槽 2（0x40c030）才是扩容（0x7c8e17 分配 + 拷贝 + 0x7c8b3d 释放旧数组），0x538780 的唯一间接调用 ff 52 08 即 [edx+8]
- 容器 B 0x87f680：初始化入口 0x40bd70（前 8 个 0x90）+ atexit 0x40bda0（push 在 0x40bd72）；0x87f658 ctor 入口实为 0x40bdd0（前 6 个 0x90，R283 记的 0x40bdca 是填充起点），dtor 0x40be10
- 四成员真体（按分支可达性定界）：0x538780 = 35 条 / 2 ret 4（0x5387b2 + 0x5387cd）；0x5387d0 = 81 条 / 2 ret 8（0x53888a + 0x538894）、元素 8 字节；0x5388a0 = 90 条 / 2 ret 4（0x538920 + 0x538972）、首调 0x7c8b48（比较器 0x48bc20）排序后二分；0x538980 = 71 条 / 3 ret 4（0x5389a6 / 0x538a04 / 0x538a14）。停第一个 ret 各少算 10 / 7 / 36 / 49 条
- Init Commands 尾段 0x533c3e..0x533d1d（47 条）：call 0x533d20（push 0x827b88 KEYBOARDMD.INI 进 0x4739f0）后 9 次 mov ecx,0x87f680，键 0x2e / 0x1b / 0x20
- 复算终态：m25_final.py 36 PASS / 0 FAIL、m21_bounds.py 10 PASS / 0 FAIL、m22_audit_recalc.py 7 PASS / 0 FAIL、m24_slots.py 7 PASS / 0 FAIL；门禁 check_disc.py（R166）exit 0（C10 ok R166 / C19 6de76442 / C20 三路一致 / C16 339 节 unpinned 0）
- 自抓方法论两条：① 内联写 vtable 的注册块与 ctor 形态的注册块必须按 [alloc_k, alloc_{k+1}) 严格切块，按窗口扫描会把下一块的 push 立即数当成当前块的 id；② 带 ret 的函数定界必须做分支可达性 walk，停在第一个 ret 会把同一函数的后续分支整段丢掉（本轮四成员全部中招）
- 子代理：#1044 hy4flash-free/exec R284-A-WAVE2（_r284/A_wave2.py+.txt，715 条 / 47 分配 / 47 插入 / 9 ctor，8 控制项 7 PASS 1 FAIL——FAIL 是卡面写错「分配数必为偶数」而实测 47）、#1045 hy4flash-free/exec R284-B-CONTAINER（_r284/B_container.py+.txt，字段读写普查对、体长全部截断在第一个 ret）、#1046 deepseek-v4.1-flash/audit R284-C-AUDIT（_r284r/audit*.py+.txt，16 轮 267 s，12 CONFIRMED / 2 PARTIAL / 0 REFUTED）；三卡无 OVERTIME
- 未取得：① 46 个命令类 INI 键串与分发消费者；② 0x87f680 记录第二字段语义；③ 0x533d20 完整体；④ 0x431b80 / 0x43ae50 / 0x4739f0 / 0x4741f0 规则解析子函数；⑤ 0x69a120 第 4 条 0x1bc 构造路径；⑥ TypeList<DiskID> 与 MISSIONS.YRO 映射；⑦ FACT_INDEX 引脚
- 下轮待办：R285 gamemd.exe 静态本体：(1)【最高】46 个命令类的 LoadFromINI / SaveToINI 键串与命令分发消费者（先从 0x87f680 的 8 字节记录 payload 追）；(2) 0x533d20 完整体（已见 0x535aa0 / 0x4739f0 / 0x4741f0）；(3) 0x431b80 / 0x43ae50 / 0x4739f0 / 0x4741f0 四规则解析子函数；(4) 0x69a120 第 4 条 0x1bc 构造路径；(5) TypeList<DiskID> 与 MISSIONS.YRO 映射；(6) 次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支；(7) FACT_INDEX 引脚。禁投项与元审计红线不变
"""

def append(path, text, expect_cr, label, bak_prefix):
    raw=open(path,'rb').read()
    cr=raw.count(b'\r'); lf=raw.count(b'\n'); before=sha(raw)
    chk(label+".1 CR == %d"%expect_cr, cr==expect_cr, "cr=%d"%cr)
    chk(label+".2 file ends with LF", raw.endswith(b'\n'))
    add=text.encode('utf8')
    chk(label+".3 append block has no CR", add.count(b'\r')==0, "len=%d"%len(add))
    chk(label+".4 append block has no backtick", b'`' not in add)
    os.makedirs(BK, exist_ok=True)
    bak=BK+path.replace('/','_').split('ra2-campaign-forge_')[-1]+"."+bak_prefix+"_"+time.strftime("%Y%m%d_%H%M%S")+".bak"
    fd=os.open(bak, os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(raw)
    chk(label+".5 wx backup created", os.path.getsize(bak)==len(raw), os.path.basename(bak))
    chk(label+".6 backup sha == old sha", sha(open(bak,'rb').read())==before)
    new=raw+add
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    chk(label+".7 readback new bytes", len(back)==len(raw)+len(add), "%d -> %d"%(len(raw),len(back)))
    chk(label+".8 readback tail equals block", back.endswith(add))
    chk(label+".9 CR unchanged", back.count(b'\r')==cr, "%d"%back.count(b'\r'))
    chk(label+".10 LF added exactly", back.count(b'\n')==lf+add.count(b'\n'), "%d -> %d"%(lf,back.count(b'\n')))
    return back

def board_append():
    path=BRD; text=BRD_TXT
    raw=open(path,'rb').read()
    cr=raw.count(b'\r'); lf=raw.count(b'\n')
    chk("BOARD.1 CR == 0", cr==0, "cr=%d"%cr)
    chk("BOARD.2 ends with LF", raw.endswith(b'\n'))
    add=text.encode('utf8')
    chk("BOARD.3 no CR in block", add.count(b'\r')==0, "len=%d"%len(add))
    chk("BOARD.4 no backtick in block", b'`' not in add)
    bak=BK+'lead_next_re_20261117_r14_STATUS_BOARD.md.r284_'+time.strftime("%Y%m%d_%H%M%S")+'.bak'
    fd=os.open(bak, os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(raw)
    chk("BOARD.5 wx backup", os.path.getsize(bak)==len(raw), os.path.basename(bak))
    new=raw+add
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    chk("BOARD.6 readback len", len(back)==len(raw)+len(add), "%d -> %d"%(len(raw),len(back)))
    chk("BOARD.7 CR still 0", back.count(b'\r')==0, "%d"%back.count(b'\r'))
    nl=back.count(b'\n')
    chk("BOARD.8 lines <= 300", nl<=300, "%d lines"%nl)
    t=back.decode('utf8')
    chk("BOARD.9 R284 present", '## R284 · 2026-12-02' in t)
    chk("BOARD.10 R283 before R284", t.find('## R283 · 2026-12-02') < t.find('## R284 · 2026-12-02'))
    return back
board_append()
# verification of the three already-written files (no rewrite)
b14=open(R14,'rb').read(); bled=open(LED,'rb').read(); blck=open(LCK,'rb').read()
chk("V1 R14 2.352 present", '## 2.352 · R284' in b14.decode('utf8'))
chk("V2 R14 CR still 1081", b14.count(b'\r')==1081, "%d"%b14.count(b'\r'))
chk("V3 LED 1405 present", '## §1405 · R284' in bled.decode('utf8'))
chk("V4 LED CR still 337", bled.count(b'\r')==337, "%d"%bled.count(b'\r'))
chk("V5 LOCK SI present", '## SI · R17 第 283 轮（2026-12-02）' in blck.decode('utf8'))
chk("V6 LOCK CR still 137", blck.count(b'\r')==137, "%d"%blck.count(b'\r'))
tl=blck.decode('utf8')
chk("V7 SI comes after SH in LEAD_LOCK", tl.find('## SH · R17 第 282 轮') < tl.find('## SI · R17 第 283 轮'))
chk("V8 no backtick in any new block", b'`' not in blck[blck.find('## SI ·'.encode()):] and b'`' not in b14[b14.find('## 2.352'.encode()):])
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
sys.exit(0 if f==0 else 1)
