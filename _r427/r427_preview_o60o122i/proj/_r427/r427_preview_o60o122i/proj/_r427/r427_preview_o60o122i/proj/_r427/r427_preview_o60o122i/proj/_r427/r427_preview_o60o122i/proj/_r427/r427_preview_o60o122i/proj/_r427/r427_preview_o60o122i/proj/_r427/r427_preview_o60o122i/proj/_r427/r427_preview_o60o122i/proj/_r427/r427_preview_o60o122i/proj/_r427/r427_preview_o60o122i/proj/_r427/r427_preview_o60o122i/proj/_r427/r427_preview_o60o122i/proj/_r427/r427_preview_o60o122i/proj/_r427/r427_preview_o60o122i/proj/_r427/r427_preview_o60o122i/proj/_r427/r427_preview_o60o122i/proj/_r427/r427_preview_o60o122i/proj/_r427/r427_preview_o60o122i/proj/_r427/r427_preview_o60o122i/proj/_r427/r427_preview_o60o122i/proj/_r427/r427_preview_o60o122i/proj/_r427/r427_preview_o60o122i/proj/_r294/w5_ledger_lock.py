import os, hashlib

BASE = 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def append(path, sec, tag, want_cr, want_lf=None):
    src = open(path, 'rb').read()
    cr = src.count(b'\r')
    assert cr == want_cr, (path, cr, want_cr)
    lf = src.count(b'\n')
    old = sha(path)
    bak = os.path.join(BASE, os.path.basename(path) + '.r294_' + tag + '.bak')
    fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(src)
    assert sha(bak) == old
    assert sec.count('\r') == 0
    new = src.decode('utf-8') + sec
    open(path, 'wb').write(new.encode('utf-8'))
    back = open(path, 'rb').read()
    assert back.count(b'\r') == want_cr, back.count(b'\r')
    print("%-40s %s -> %s ; LF %d -> %d ; CR=%d" % (
        os.path.basename(path), old[:8], sha(path)[:8], lf, back.count(b'\n'), back.count(b'\r')))
    if want_lf is not None:
        assert back.count(b'\n') > want_lf


LEDGER = """
## §1416 · R294 0xa8b238 由「标量全局」订正为「单例对象基址（this）+ GameType = +0x00」；27 个成员方法实证；对象下界 0x30DC；LoadOptionsClass 虚表补第 9 槽

- 待答问题：0xa8b238 是标量全局还是对象基址。区分观察：this 调用形态（mov ecx,0xa8b238 后紧跟 call + 被调方法体内 [ecx+k] 字段访问）只在对象假设下出现。
- 判定：对象基址。mov ecx,0xa8b238 共 **219** 处，其中 **217** 处后 1..7 条内紧跟 call，被调方法去重 **27** 个：0x6970A0 / 0x6977C0 / 0x697AD0 / 0x697B70 / 0x697E70 / 0x6980C0 / 0x6990A0 / 0x699450 / 0x69A1F0 / 0x69A300 / 0x69A310 / 0x69AE70 / 0x69AE90 / 0x69B170 / 0x69B600 / 0x69B700 / 0x69B720 / 0x69B760 / 0x69B7E0 / 0x69B8C0 / 0x69BAB0 / 0x69BB40 / 0x69BBE0 / 0x69BBF0 / 0x69BC20 / 0x69BC60 / 0x69BD60。反控 mov ecx,0xa8b237 计数 **0**。
- GameType = +0x00：ecx 未重定义前对 [ecx] 的访问恰 **2** 站 —— 0x69B173（宿主 0x69B170，mov eax,[ecx] / cmp eax,4；宿主唯一调用者 0x684B53，且 0x684B45 先 mov eax,[0xa8b238] / cmp eax,ebp 命中后才 mov ecx,0xa8b238 进入）与 0x69BAE2（宿主 0x69BAB0，cmp dword ptr [ecx],0）。
- 字段偏移并集 11 项（含 +0）：0x00 / 0x15C / 0x160 / 0x174 / 0x178 / 0x688 / 0x2840 / 0x284C / 0x292C / 0x3074 / 0x30D8；最大 +0x30D8 ⇒ 下界 0x30DC 字节；负偏移访问 **0** ⇒ 0xa8b238 是对象起点。
- direct-global 重合佐证 6 项：+0x15C→0xA8B394（55 直引）、+0x160→0xA8B398（1）、+0x174→0xA8B3AC（23）、+0x2840→0xA8DA78（362）、+0x284C→0xA8DA84（356）、+0x3074→0xA8E2AC（9）；反控同尺寸非对象窗口 0x812000..0x81A000 重合 **0**。+0x30D8→0xA8E310 直引 **0**，故该字段只有 this 口径可见。
- 地址不逃逸：push 0xa8b238 **0**、lea 含 0xa8b238 **0** ⇒ 单例只以「立即数基址 + ecx」使用，从不作为指针参数传递，也不被存入别的对象。
- 0xa8b230 是独立指针槽：**1293** 处引用全为 mov，其中 **1284** 处为 mov reg, dword ptr [0xa8b230]；27 个 this 方法内有 **10** 处从它取对象指针（ecx 4 / eax 6）⇒ 指向另一对象，与本单例不同一。
- LoadOptionsClass 虚表实为 **9** 槽（R293 记 8 槽）：0x7ED2E4 = [0x55A0D0, 0x559D60, 0x559E40, 0x559EB0, 0x559ED0, 0x55A050, 0x55A070, 0x55A090, 0x55A0B0]；0x7ED308 = 0x805370 是下一张表的 COL（CHD 类名 .?AV?$DynamicVectorClass@PAVFileEntryClass@@@@），据此定槽数恰 9。
- 后四槽 0x55A050 / 0x55A070 / 0x55A090 / 0x55A0B0 = 4 个 6 条同构 stub（行号 0x4C0 / 0x4C6 / 0x4CC / 0x4D2；消息 0x829FA0 GUI:LoadMissionMenu、0x829FB4 GUI:SaveMissionMenu、0x829FC8 GUI:DeleteMissionMenu、0x829FE0 TXT_GAME_WAS_SAVED）。
- 比较口径补充：除 cmp [0xa8b238],IMM **130**（{1:5,2:1,3:3,4:117,5:4}）与 cmp [0xa8b238],reg **50** 外，另有 mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM **213**（{1:10,2:8,3:60,4:92,5:43}）；两类合计 **343**，值域并集 {1,2,3,4,5}，**无与立即数 0 的比较**；30 个写站点中 1 处写 0（0x5EFDC3）⇒ 值 0 = 未设置/空（只有写侧证据）。
- 写站点：30 处 / 29 宿主 —— Init.CPP 相位机 0x52D9A0..0x52E816 内 16 处（立即数 0x52DD61 得 4、0x52DD7F 得 3、0x52E10F 得 5、0x52E3C6 得 3）；NullDlg.CPP 簇 0x5EF6AC..0x5EFDE3 内 8 处（唯一立即数 0x5EFDC3 得 0）；载入路径 0x67E4BE（经 getter 0x6812D0 读 [obj+0x3F0]）；0x48CF45 / 0x77B532 / 0x77B562 / 0x77B585 / 0x77B5C9 五处寄存器写。
- R293 口径复核三项全部逐位复现（130 / 50 / {1:5,2:1,3:3,4:117,5:4}）。
- 工具陷阱：fbody_tbl 把尾调用 jmp 0x407150 并入本函数体，使 0x69BAB0 的 [ecx] 站点被误算为 3；加「地址落 [entry-0x100, entry+0x2000]」过滤后恢复 2。0x407150 = mov eax,[ecx] / or al,1 / shl edx,0x10 / mov [ecx],eax / mov [ecx+8],edx / ret，全镜像 **32** 处 jmp 进入、**0** 处 call 进入。
- objdump 复核 0x55DDA4..0x55DDC8 真字节 83 f8 03 / 74 05 / 83 f8 04 / 75 54 与 insn.tsv 一致；该 3/4 分支真宿主为 **0x55D878**（0x55D877 ret 后起，470 条，止 0x55DEDB），无 call 调用者、无 4 字节常量引用、不在虚表中，0x55D5B6 / 0x55D7CE / 0x55D82E 三处 in-function 跳转进入 ⇒ 函数内部块（执行卡 A 记为 0x55DACB 有误）。
- 复算：m31_recalc 30/0 + m32_recalc_fix 13/0 + m35_final_recalc 8/0 = **51 PASS / 0 FAIL**；m31+m32 共 8 条 FAIL 均为本方判据写错（口径 5、RTTI 字段 2、stub 断言形式 1），改写后转绿。反控全过。基座 sha256 73201cc0...f67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 两个不超过 0x2C 字节窗口，未开 detail，无孤儿进程。
- FACT_INDEX 升 V653→V654（566686 B / sha 116dc637），五处重钉；三闸门 exit 0（check_disc C19/C20 一致、facts_floors D0..D10 全绿 master f6987666、gate_runner G1/G2/G3 全 ok）。
- 未取得：① 27 个方法中仅 2 个触碰 +0x00，其余 10 个非零字段语义未定；② 对象真实 sizeof 未定（只证下界 0x30DC）；③ 0xa8b230 指向对象与本单例成员关系方向未定；④ GameType 值 0 无比较侧证据。
"""

LOCK = """
**SS · R294 对象基址订正.** 0xa8b238 不是标量全局，而是**单例对象基址**：mov ecx,0xa8b238 共 219 处，217 处后紧跟 call（this 约定），被调方法去重 27 个（0x6970A0/0x6977C0/0x697AD0/0x697B70/0x697E70/0x6980C0/0x6990A0/0x699450/0x69A1F0/0x69A300/0x69A310/0x69AE70/0x69AE90/0x69B170/0x69B600/0x69B700/0x69B720/0x69B760/0x69B7E0/0x69B8C0/0x69BAB0/0x69BB40/0x69BBE0/0x69BBF0/0x69BC20/0x69BC60/0x69BD60）；反控同址减 1 计数 0。GameType = **+0x00**：ecx 未重定义前 [ecx] 访问恰 2 站 —— 0x69B173（宿主 0x69B170，mov eax,[ecx]/cmp eax,4；唯一调用者 0x684B53，且 0x684B45 先 mov eax,[0xa8b238]/cmp eax,ebp 命中才 mov ecx,0xa8b238 进入）与 0x69BAE2（宿主 0x69BAB0，cmp dword ptr [ecx],0）。字段偏移并集 11 项 {0,0x15C,0x160,0x174,0x178,0x688,0x2840,0x284C,0x292C,0x3074,0x30D8} ⇒ 下界 0x30DC 字节；负偏移访问 0 ⇒ 0xa8b238 是起点。direct-global 重合 6 项（+0x15C→0xA8B394 直引 55、+0x160→0xA8B398 1、+0x174→0xA8B3AC 23、+0x2840→0xA8DA78 362、+0x284C→0xA8DA84 356、+0x3074→0xA8E2AC 9），反控 0x812000..0x81A000 窗口重合 0；+0x30D8→0xA8E310 直引 0，故该字段只有 this 口径可见。地址不逃逸：push 0xa8b238 = 0、lea 含之 = 0。0xa8b230 是独立指针槽（1293 引用全为 mov，1284 为 mov reg,[0xa8b230]；27 个 this 方法内 10 处从它取对象指针）。**LoadOptionsClass 虚表实为 9 槽**（R293 记 8）：0x7ED2E4 = [0x55A0D0,0x559D60,0x559E40,0x559EB0,0x559ED0,0x55A050,0x55A070,0x55A090,0x55A0B0]，0x7ED308=0x805370 是下一张表的 COL（.?AV?$DynamicVectorClass@PAVFileEntryClass@@@@）故槽数恰 9；后四槽为 4 个 6 条同构 stub（行号 0x4C0/0x4C6/0x4CC/0x4D2，消息 GUI:LoadMissionMenu / SaveMissionMenu / DeleteMissionMenu / TXT_GAME_WAS_SAVED）。比较口径补充：除 cmp [0xa8b238],IMM 130（{1:5,2:1,3:3,4:117,5:4}）与 cmp [0xa8b238],reg 50 外，另有 mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM **213**（{1:10,2:8,3:60,4:92,5:43}），两类合计 343，值域并集 {1,2,3,4,5}，无与 0 的比较；30 写站点中 1 处写 0（0x5EFDC3）⇒ 0 = 未设置/空（仅写侧证据）。写站点分布：Init.CPP 相位机内 16（立即数 0x52DD61←4 / 0x52DD7F←3 / 0x52E10F←5 / 0x52E3C6←3）、NullDlg.CPP 簇内 8（立即数 0x5EFDC3←0）、载入 0x67E4BE 经 getter、0x48CF45/0x77B532/0x77B562/0x77B585/0x77B5C9 五处。工具陷阱定量：fbody_tbl 把尾调用 jmp 0x407150 并入本函数体（0x407150 六条 mov/or/shl/mov/mov/ret，32 处 jmp 进入、0 处 call 进入），使 0x69BAB0 的 [ecx] 站点误算为 3，加 [entry-0x100,entry+0x2000] 过滤后恢复 2。objdump 复核 0x55DDA4..0x55DDC8 真字节 83 f8 03/74 05/83 f8 04/75 54 与 insn.tsv 一致；该 3/4 分支真宿主 0x55D878（470 条，止 0x55DEDB，无调用者/无常量引用/非虚表槽，0x55D5B6 / 0x55D7CE / 0x55D82E 三处 in-function 跳转进入）⇒ 函数内部块，执行卡 A 记为 0x55DACB 有误。复算 51/0（m31 30 + m32 13 + m35 8），8 条中途 FAIL 均为本方判据错并已改写。FACT_INDEX V653→V654（566686 B / 116dc637），三闸门 exit 0。
"""

append('lead/GOAL_THREE_TARGETS_20261018.md', LEDGER, '1416', 337, 52146)
append('lead/LEAD_LOCK', LOCK, 'ss', 137, 12259)
