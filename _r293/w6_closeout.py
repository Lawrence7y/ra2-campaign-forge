import os,hashlib,re
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

COMMON=("""
## 2.362 【R293 续，2026-12-02】LoadOptionsClass 定名（RTTI 实证）+ 跨家族审计 #1082 十三条裁决与三处本方订正

**A 消费方定名（RTTI 逐跳实证）.** 0xa8b238 的 GameType 值由 **LoadOptionsClass** 的虚表槽驱动/读取。虚表在 0x7ED2E4，0x7ED2E0 存 CompleteObjectLocator 0x8053B8：
0x7ED2E4 slot0=0x55A0D0 / slot1=0x559D60 / slot2=0x559E40 / slot3=0x559EB0 / slot4=0x559ED0 / slot5=0x55A050 / slot6=0x55A070 / slot7=0x55A090。
RTTI 链：COL 0x8053B8 = [0,0,0, TypeDescriptor 0x829E80, CHD 0x8053A8]；TypeDescriptor 0x829E80 名字 = **.?AVLoadOptionsClass@@**；CHD 0x8053A8 = [0,0,1, BaseClassArray 0x8053A0]；BCA[0]=0x805388；BCD 0x805388 = [TypeDescriptor 0x829E80, 0, 0, -1, 0, 0] ⇒ 单继承、无基类。
槽语义：slot1 = 载入触发（0x559DC5 call 0x67E440 LOADING GAME）；slot2 = 存档触发（0x559E85 call 0x67CEF0 SAVING GAME）；slot4 = SAVEGAME.NET 读取（0x559F22 call 0x67FD20，内部 0x67FD84 call 0x681840，不写 0xa8b238）；slot5/6/7 字面量均为 LoadDlg.CPP。
**R292 未定名的原因找到**：slot1/slot2/slot4 三个入口的 callers 集合全为空（纯虚表分派，全镜像中每个地址作为 dword 只出现 1 次，即各自虚表槽），按「直接调用者」追溯必然断链。

**B 载入器两条路径的协同（订正 A 卡与审计的措辞）.** 0x681B7C 调 0x682570（定长/带类型门）返回后 0x681B83 test / 0x681B85 `jge 0x682132` —— **成功则跳过**第二条；失败才落到 0x6820E9 `jge 0x682103` → 0x68210F call 0x6824B0（变长/直读 4 字节）。即两条路径是「主 + 回退」，不是「顺序两写」。审计称「路径 1 成功后跳进路径 2」方向相反，本方原表述「两条路径都写 +0x3F0」也不精确。

**C 跨家族审计 #1082（deepseek 只读）13 条.** 17 CONFIRMED / 8 PARTIAL / 6 REJECTED（含子项）。三条实质裁决与本方处置：
① A3 L2 REJECTED（与本方一致）——审计独立指出 A 报告漏掉 `mov [edi],edx`（opcode 89 17）这种寄存器间址写，并补出 0x682615 `cmp WORD [esp+0x10],3` 类型门，比本方原证据更细，采纳。
② B3 REJECTED（与本方一致）——0x5F014F 存在且是 `e9 3c050000 jmp 0x5f0690` 尾跳转，B 报告「不存在」是事实错误；正确表述为「唯一 call 直调 0x5EF701 + 一处尾跳转」，且该尾跳转属 0xa8db30 分派器 case 2 的续跑，不是第二个调用者。
③ B1 PARTIAL（本方采纳其订正）——0x5EFED6 不是 ret 而是 `pop esi`，失败 stub 0x5EFED6..0x5EFEE0 有体内入边 0x5EF50C `je 0x5efed6`，故严格函数体应为 [0x5EF4E0, 0x5EFEE0] 共 712 条（本方 tab-aware 走查亦得 712），B 的 707 只对应线性区间 [0x5EF4E0,0x5EFED5]。
④ 其余：A1 CONFIRMED；A2 PARTIAL（字段另有 2 处经 dest 指针的隐式写）；A4 CONFIRMED（附「4 出现 117/130，更像是当前所处模式而非所选战役类型」的保留）；A5 CONFIRMED；A6 CONFIRMED；B2 CONFIRMED；B4 CONFIRMED（值全对，但 B 的「edi 恒为 0」理由错——实测 0x5EF4E0..0x5EF85A 间有 5 处 edi 定义；不过在分支 C 的 [0x5EF7B0,0x5EF85A] 内 edi 确实无重定义，结论仍成立）；B5 CONFIRMED（「2=单人战役」应降级为待证假设）；B6 PARTIAL（0x43E174 属宿主 0x43E000，另有 +0x40C/+0x410，不触及 +0x108/+0x188/+0x18C/+0x294 ⇒ 只支持「0 作无」的一般判据，不能作本类身份证据）。

**D 本方三处订正.** ① m11_adjudicate 原有 2 条空断言（`chk(..., True, ...)`），已全部改写为实算判据，现 19 PASS / 0 FAIL；② 此前引用的「181 处 cmp」口径错——按 `dword ptr [0xa8b238],` 开头的立即数形式为 **130**，寄存器形式 50，合计 180，第 181 条是 `dword ptr [ecx + 0xa8b238], eax`（不同寻址）；③ 四件套早前把 0x559F60 写成「SUN.EXE 相关宿主」，实测 0x559F60 是宿主 0x559ED0 内的一条 `call 0x6810c0` 指令，SUN.EXE 字面量全语料只在 0x67CFEE（保存侧）引用一次，已全文改正。

**E 复算.** m10_recalc 23/0、m11_adjudicate 19/0、m12_audit_recalc 53/0、m13_mode5 8/0、m14_rtti 10/0、m15_audit_fix 16/0；合计 129 PASS / 0 FAIL。基座 gamemd.exe sha256 73201CC0…F67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 仅用 0x680ff0..0x681051（97 B）窗口，未对 .text 开 detail，无孤儿进程。
""")

LEDGER=("""
## §1415 · R293 续：LoadOptionsClass（RTTI 实证）定 0xa8b238 的消费方；载入器两路径为「主+回退」；审计 #1082 十三条裁决

**追问.** §1414 已证 0xa8b238 ≡ 存档对象 +0x3F0 ≡ 属性 id 0x66 GameType，但仍答不出「谁在用它」。本轮问：驱动这个值的那层代码属于哪个类。

**区分观察.** 若消费方是虚函数，则该函数**没有直接调用者**，只能从 .rdata 的函数指针表反查；若消费方是普通函数，则应能从 call 边追到。先按 call 边追（R292 的做法）断链，正好指向虚分派。

**证据（RTTI 逐跳）.** 虚表 0x7ED2E4，其 -1 槽 0x7ED2E0 = CompleteObjectLocator 0x8053B8。
COL 0x8053B8: [0]=0 [1]=0 [2]=0 [3]=0x829E80 [4]=0x8053A8。
TypeDescriptor 0x829E80: vftable=0x7F9594, spare=0, name 从 +8 起 = ".?AVLoadOptionsClass@@"（首字节 2E 3F 41 56 …，即 MSVC 修饰名）。
CHD 0x8053A8: [0]=0 [1]=0 [2]=1 [3]=0x8053A0。BCA 0x8053A0: [0]=0x805388。
BCD 0x805388: [0]=0x829E80 [1]=0 [2]=0 [3]=0xFFFFFFFF [4]=0 [5]=0 ⇒ numBaseClasses=1、mdisp=-1、numContainedBases=0，单继承无基类。
虚表槽：+0x00 0x55A0D0；+0x04 0x559D60；+0x08 0x559E40；+0x0C 0x559EB0；+0x10 0x559ED0；+0x14 0x55A050；+0x18 0x55A070；+0x1C 0x55A090。
- slot1 0x559D60（66 条，字面量 LoadDlg.CPP）：0x559DA9 `mov ecx,0xa8b238` → 0x559DBC call 0x69BB40 → 0x559DC5 call 0x67E440（LOADING GAME）。
- slot2 0x559E40（35 条，字面量 LoadDlg.CPP）：0x559E85 call 0x67CEF0（SAVING GAME）。
- slot4 0x559ED0（115 条，字面量 SAVEGAME.NET）：0x559F22 call 0x67FD20 → 0x67FD84 call 0x681840（载入器），全程不写 0xa8b238。
- slot3 0x559EB0 是唯一有直接调用者的槽（0x597D55）。
反控：三条入口 0x559D60 / 0x559E40 / 0x559ED0 的直接 callers 集合全为空；且这三个地址在全镜像中作为 4 字节小端常量各只出现 1 次（即各自虚表槽），不存在第二张函数指针表。

**载入器两条路径的真实关系.** 0x681B7C call 0x682570 后：0x681B81 mov esi,eax / 0x681B83 test esi,esi / 0x681B85 `jge 0x682132`。成功即跳到共同收尾，**跳过**第二条；失败才走 0x682132 → 0x6820E9 `jge 0x682103` → 0x68210F call 0x6824B0。故两路径为「主（带类型门）+ 回退（直读 4 字节）」。审计 #1082 与原 A 卡均把顺序说反或说成「顺序两写」，本轮按上述更正。

**审计 #1082.** 13 条主项 = A1 CONFIRMED / A2 PARTIAL / A3 REJECTED / A4 CONFIRMED / A5 CONFIRMED / A6 CONFIRMED / B1 PARTIAL / B2 CONFIRMED / B3 REJECTED / B4 CONFIRMED / B5 CONFIRMED / B6 PARTIAL，加 m11 空断言 1 条附加裁决。本方逐条复算见 m15_audit_fix（16 PASS / 0 FAIL），并采纳三处：
① A3 的补充证据 —— 审计给出 0x682615 `cmp WORD PTR [esp+0x10],3` 类型门与 0x6824B0 的「push 0 / push 4 / push edi / call [edx+0xc]」直读路径，比本方原证据更细；
② B1 的边界订正 —— 0x5EFED6 是 `pop esi` 不是 ret，失败 stub 0x5EFED6..0x5EFEE0 有体内入边，严格函数体 712 条；
③ B4 的理由订正 —— B 的「edi 恒为 0」不成立（0x5EF4E0..0x5EF85A 间 5 处 edi 定义），但分支 C 区间内 edi 无重定义，结论仍成立。
本方另自查出两处自身错误：m11 原有 2 条空断言（已改，现 19/0）；「181 处 cmp」应为「立即数 130 + 寄存器 50 = 180，第 181 条是 [ecx+0xa8b238] 不同寻址」。

**结论.** 0xa8b238 的消费方是 class LoadOptionsClass（虚表 0x7ED2E4，RTTI 0x8053B8 链闭合）；其 slot1 从存档载入 GameType，slot2 存档时回写，slot4 走 SAVEGAME.NET 旁路。mode 值分布（cmp 立即数 130 条中 4 占 117）表明它是「当前所处模式」而非「所选战役类型」。

**未取得.** ① GameType 0..5 逐值业务名；② slot3（0x559EB0，唯一有调用者的槽）与 slot0/slot5/slot6/slot7 的业务名；③ LoadOptionsClass 对象的完整布局（本轮只证类名与槽位，未及 sizeof/字段表）。
""")

LOCK=("""
**SR · R293 消费方定名.** 0xa8b238 的消费方 = class **LoadOptionsClass**（RTTI 实证）。虚表 0x7ED2E4，-1 槽 0x7ED2E0 = COL 0x8053B8；COL=[0,0,0,TypeDescriptor 0x829E80,CHD 0x8053A8]；TypeDescriptor 0x829E80 name=".?AVLoadOptionsClass@@"；CHD=[0,0,1,0x8053A0]；BCA[0]=0x805388；BCD=[0x829E80,0,0,-1,0,0] ⇒ 单继承无基类。槽：+0x00 0x55A0D0 / +0x04 0x559D60（slot1：0x559DA9 mov ecx,0xa8b238 → 0x559DBC call 0x69BB40 → 0x559DC5 call 0x67E440 LOADING GAME）/ +0x08 0x559E40（slot2：0x559E85 call 0x67CEF0 SAVING GAME）/ +0x0C 0x559EB0（唯一有调用者 0x597D55）/ +0x10 0x559ED0（slot4：0x559F22 call 0x67FD20 → 0x67FD84 call 0x681840，字面量 SAVEGAME.NET，不写 mode）/ +0x14 0x55A050 / +0x18 0x55A070 / +0x1C 0x55A090（后三者字面量均 LoadDlg.CPP）。**R292 断链原因**：slot1/slot2/slot4 的 callers 全空（纯虚分派），且这三个地址作为 4 字节常量在全镜像各只出现 1 次。载入器两路径关系订正：0x681B85 `jge 0x682132` ⇒ 0x682570 成功即跳过 0x682103/0x6824B0，两路径是「主（带 0x682615 cmp WORD [esp+0x10],3 类型门）+ 回退（push 0/push 4/push edi/call [edx+0xc] 直读）」，非顺序两写。审计 #1082（deepseek 只读）13 条：A1/A4/A5/A6/B2/B4/B5 CONFIRMED，A2/B1/B6 PARTIAL，A3/B3 REJECTED；本方 m15_audit_fix 16/0 全部复算采纳三点：A3 补类型门与直读证据、B1 订正 0x5EFED6 是 pop esi 且失败 stub 在体内（严格函数体 [0x5EF4E0,0x5EFEE0] 共 712 条）、B4 订正「edi 恒为 0」的理由（区间内有 5 处 edi 定义，但分支 C 内无重定义，结论仍成立）。本方自查两处错：m11 原有 2 条空断言已改写（现 19/0）；cmp 口径应为立即数 130 + 寄存器 50 = 180（第 181 条是 [ecx+0xa8b238] 不同寻址）。另全文改正 0x559F60 误标「SUN.EXE 宿主」——它是 0x559ED0 内一条 call 指令，SUN.EXE 仅在 0x67CFEE 引用一次。复算合计 129/0（m10 23 + m11 19 + m12 53 + m13 8 + m14 10 + m15 16）。
""")

BOARD=("""
## R293 续（2026-12-02）· LoadOptionsClass 定名（RTTI 逐跳）+ 载入器「主+回退」订正 + 审计 #1082 十三条全部复算

- 本轮追问：0xa8b238 的 GameType 值由哪层代码驱动。区分观察：若消费方是虚函数则没有直接调用者，只能从 .rdata 函数指针表反查 —— 沿 call 边追溯断链正好指向虚分派。
- RTTI 实证：虚表 0x7ed2e4，-1 槽 0x7ed2e0=COL 0x8053b8；TypeDescriptor 0x829e80 名字 ".?AVLoadOptionsClass@@"；CHD=[0,0,1,0x8053a0]、BCD=[0x829e80,0,0,-1,0,0] ⇒ 单继承无基类。
- 槽位语义：slot1 0x559d60（0x559dc5 call 0x67e440 LOADING GAME）、slot2 0x559e40（0x559e85 call 0x67cef0 SAVING GAME）、slot4 0x559ed0（0x559f22 call 0x67fd20 → 0x67fd84 call 0x681840，字面量 SAVEGAME.NET，不写 mode）、slot5/6/7 字面量 LoadDlg.CPP、slot3 0x559eb0 是唯一有调用者（0x597d55）的槽。
- 断链原因：slot1/slot2/slot4 的 callers 集合全空（纯虚分派），三个地址作为 4 字节常量在全镜像各只出现 1 次（即各自虚表槽）。
- 载入器两路径订正：0x681b83 test / 0x681b85 jge 0x682132 ⇒ 0x682570 成功即跳过 0x682103/0x6824b0。两路径是「主（0x682615 cmp WORD [esp+0x10],3 类型门）+ 回退（push 0/push 4/push edi/call [edx+0xc] 直读）」，不是顺序两写。原 A 卡与审计都说反了。
- 审计 #1082（deepseek 只读）13 条：A1/A4/A5/A6/B2/B4/B5 CONFIRMED；A2/B1/B6 PARTIAL；A3/B3 REJECTED。m15_audit_fix 16 PASS / 0 FAIL 全部复算，采纳三点：A3 补 0x682615 类型门与 0x6824b0 直读路径；B1 订正 0x5efed6 是 pop esi 不是 ret、失败 stub 0x5efed6..0x5efee0 有体内入边（严格函数体 [0x5ef4e0,0x5efee0] 共 712 条）；B4 订正「edi 恒为 0」的理由（区间内有 5 处 edi 定义，但分支 C 内无重定义，结论仍成立）。
- 本方自查两处错：① m11_adjudicate 原有 2 条空断言（chk 传 True），已全部改写为实算判据，现 19 PASS / 0 FAIL；② 此前「181 处 cmp」口径错 —— 立即数形式 130 + 寄存器形式 50 = 180，第 181 条是 [ecx+0xa8b238]（不同寻址）。
- 另全文改正：0x559f60 此前误标为「SUN.EXE 相关宿主」，实为 0x559ed0 内的一条 call 0x6810c0 指令；SUN.EXE 字面量全语料只在 0x67cfee（保存侧）引用一次。
- 复算合计 129 PASS / 0 FAIL：m10 23 + m11 19 + m12 53 + m13 8 + m14 10 + m15 16。反控全过。基座 gamemd.exe sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 仅 0x680ff0..0x681051（97 B）窗口，未对 .text 开 detail，无孤儿进程。
- 子代理：#1080 hy4flash-free/exec R293-A-MODE-SRC（52 轮，交付 A_REPORT.md，结论 L2 被推翻）、#1081 hy4flash-free/exec R293-B-NULLDLG（34 轮，交付 B_REPORT.md，结论部分订正）、#1082 deepseek-v4.1-flash/audit R293-C-AUDIT（521 行，13 条裁决）。
- 未取得：① GameType 0..5 逐值业务名；② LoadOptionsClass 其余槽（slot0/slot3/slot5/slot6/slot7）业务名与对象完整布局；③ 0x67fd20（SAVEGAME.NET）路径载入后为何不写 mode。
""")

def append(path,tag,text,cr_expect):
    src=open(path,'rb').read(); old=sha(path)
    assert src.count(b'\r')==cr_expect,(path,src.count(b'\r'),cr_expect)
    b=os.path.join(BASE,os.path.basename(path)+'.'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    t=src.decode('utf-8')
    if not t.endswith('\n'): t+='\n'
    t+=text
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read()
    assert back.count(b'\r')==cr_expect,(back.count(b'\r'),cr_expect)
    print("%-58s %s -> %s CR=%d LF=%d->%d bytes %d->%d"%(
        os.path.basename(path),old[:8],sha(path)[:8],back.count(b'\r'),
        src.count(b'\n'),back.count(b'\n'),len(src),len(back)))

append('lead/next_re_20261117_r14/R14_COMMON.md','r293c_common',COMMON,1081)
append('lead/GOAL_THREE_TARGETS_20261018.md','r293c_ledger',LEDGER,337)
append('lead/LEAD_LOCK','r293c_lock',LOCK,137)
append('lead/next_re_20261117_r14/STATUS_BOARD.md','r293c_board',BOARD,0)
