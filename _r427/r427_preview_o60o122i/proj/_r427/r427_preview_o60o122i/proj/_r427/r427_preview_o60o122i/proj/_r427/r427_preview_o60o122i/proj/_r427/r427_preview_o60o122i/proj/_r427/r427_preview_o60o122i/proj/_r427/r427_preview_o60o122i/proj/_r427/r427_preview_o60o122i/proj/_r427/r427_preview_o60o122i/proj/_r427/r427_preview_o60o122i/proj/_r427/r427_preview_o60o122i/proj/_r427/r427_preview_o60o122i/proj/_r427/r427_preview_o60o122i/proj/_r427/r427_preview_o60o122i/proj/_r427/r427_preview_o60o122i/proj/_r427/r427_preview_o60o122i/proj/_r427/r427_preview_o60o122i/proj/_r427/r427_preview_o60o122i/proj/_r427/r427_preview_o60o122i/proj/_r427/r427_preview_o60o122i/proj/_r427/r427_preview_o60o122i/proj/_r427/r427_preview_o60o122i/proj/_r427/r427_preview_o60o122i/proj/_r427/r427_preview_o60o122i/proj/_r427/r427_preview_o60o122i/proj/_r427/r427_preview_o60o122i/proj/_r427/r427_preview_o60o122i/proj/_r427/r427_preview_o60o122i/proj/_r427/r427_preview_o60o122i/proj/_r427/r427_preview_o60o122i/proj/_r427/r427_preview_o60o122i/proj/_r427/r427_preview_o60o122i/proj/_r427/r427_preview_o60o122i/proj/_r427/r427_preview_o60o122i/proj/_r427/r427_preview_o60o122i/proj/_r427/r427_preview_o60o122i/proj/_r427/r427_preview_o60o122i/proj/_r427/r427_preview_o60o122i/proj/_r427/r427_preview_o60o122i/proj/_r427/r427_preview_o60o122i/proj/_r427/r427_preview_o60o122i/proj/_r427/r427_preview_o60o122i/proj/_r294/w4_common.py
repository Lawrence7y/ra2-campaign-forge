import os, hashlib

BASE = 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
P = 'lead/next_re_20261117_r14/R14_COMMON.md'


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


src = open(P, 'rb').read()
assert src.count(b'\r') == 1081, src.count(b'\r')
old_lines = src.count(b'\n')
old = sha(P)
bak = os.path.join(BASE, 'R14_COMMON.md.r294_2363b.bak')
fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(src)
assert sha(bak) == old

SEC = """## 2.363 · R294 gamemd.exe：0xa8b238 由「标量全局」订正为「单例对象基址」，GameType = 该对象 +0x00；LoadOptionsClass 虚表补第 9 槽

- **本轮待答问题**：0xa8b238 到底是一个标量全局变量，还是一个对象的基址？区分观察：若为对象基址，则镜像中必然存在 mov ecx, 0xa8b238 后紧跟 call 的 this 调用形态，且被调方法体内出现 [ecx+k] 字段访问；若为标量，则只会有 [0xa8b238] 直接读写而无 this 调用。
- **判定**：对象基址。全语料 mov ecx, 0xa8b238 共 **219** 处，其中 **217** 处后 1..7 条内紧跟 call（余 2 处为同约定下的就地读），被调方法去重 **27** 个；反控 mov ecx, 0xa8b237（同址减 1）计数 **0**。
- **GameType = +0x00**：27 个方法内在 ecx 未被重定义前对 [ecx] 的访问恰 **2** 站 —— 0x69B173（宿主 0x69B170：mov eax,[ecx] / cmp eax,4；该宿主唯一调用者 0x684B53，且 0x684B45 先 mov eax,[0xa8b238] / cmp eax,ebp 命中后才以 mov ecx,0xa8b238 进入）与 0x69BAE2（宿主 0x69BAB0：cmp dword ptr [ecx],0）。两站都以 ecx=0xa8b238 进入。
- **字段偏移并集 11 项（含 +0）**：0x00 / 0x15C / 0x160 / 0x174 / 0x178 / 0x688 / 0x2840 / 0x284C / 0x292C / 0x3074 / 0x30D8；最大 +0x30D8 ⇒ 对象**下界** 0x30DC 字节。负偏移访问 [ecx-0x...] 计数 **0** ⇒ 0xa8b238 是对象**起点**。
- **独立佐证（direct-global 等于 this+off 的重合，6 项）**：+0x15C 对应 0xA8B394（直引 55）、+0x160 对应 0xA8B398（1）、+0x174 对应 0xA8B3AC（23）、+0x2840 对应 0xA8DA78（362）、+0x284C 对应 0xA8DA84（356）、+0x3074 对应 0xA8E2AC（9）。反控换同尺寸非对象窗口 0x812000..0x81A000：重合 **0** 项。注意 +0x30D8 对应 0xA8E310 直引 **0** 次，故 +0x30D8 只在 this 形式下被访问，direct-global 口径给不出它，这正是需要 this 口径的理由。
- **地址从不逃逸**：push 0xa8b238 计数 **0**、lea 含 0xa8b238 计数 **0** ⇒ 该单例只以「立即数基址 + ecx」形式使用，从不作为指针参数传入，也从不被存进别的对象。
- **0xa8b230 是另一个独立槽**：全语料 **1293** 处引用**全为 mov**（从无 cmp/push/add 等标量用法），其中 **1284** 处是 mov reg, dword ptr [0xa8b230]；27 个 this 方法内部亦有 **10** 处从 0xa8b230 取对象指针（ecx 4 / eax 6）⇒ 0xa8b230 指向的对象与本单例存在成员引用关系，二者不同一。
- **LoadOptionsClass 虚表实为 9 槽（R293 记 8 槽，本轮补第 9）**：0x7ED2E4 = [0x55A0D0, 0x559D60, 0x559E40, 0x559EB0, 0x559ED0, 0x55A050, 0x55A070, 0x55A090, **0x55A0B0**]；紧随其后 0x7ED308 = 0x805370 是**下一张表的 COL**（其 CHD 类名 .?AV?$DynamicVectorClass@PAVFileEntryClass@@@@），据此确立本表槽数恰 9。
- **后四槽是同构 stub**：0x55A050 / 0x55A070 / 0x55A090 / 0x55A0B0 均为 6 条 push 行号 → push 0x829F5C (D:\\ra2mdpost\\LoadDlg.CPP) → xor edx,edx → mov ecx,消息 → call 0x734E60 → ret；行号 0x4C0 / 0x4C6 / 0x4CC / 0x4D2；消息 0x829FA0=GUI:LoadMissionMenu、0x829FB4=GUI:SaveMissionMenu、0x829FC8=GUI:DeleteMissionMenu、0x829FE0=TXT_GAME_WAS_SAVED。
- **比较口径补充（R293 未计的新类）**：除 R293 已记的 cmp dword ptr [0xa8b238],IMM **130** 条（分布 {1:5,2:1,3:3,4:117,5:4}）与 cmp [0xa8b238],reg **50** 条外，另有 mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM 的读-比站点 **213** 条（分布 {1:10,2:8,3:60,4:92,5:43}）。两类立即数比较合计 **343** 条，值域并集仍为 {1,2,3,4,5}，**不存在与立即数 0 的比较**；而 30 个写站点中有 1 处写立即数 0（0x5EFDC3）⇒ 值 0 = 未设置/空，只有写侧证据、无比较侧消费。
- **写站点归属**：30 处 / 29 个宿主。Init.CPP 相位机 0x52D9A0..0x52E816 内 **16** 处（立即数写 0x52DD61 得 4、0x52DD7F 得 3、0x52E10F 得 5、0x52E3C6 得 3）；NullDlg.CPP 簇 0x5EF6AC..0x5EFDE3 内 **8** 处（唯一立即数写 0x5EFDC3 得 0）；载入路径 0x67E4BE 经 getter 0x6812D0 读 [obj+0x3F0] 后写入；另有 0x48CF45 / 0x77B532 / 0x77B562 / 0x77B585 / 0x77B5C9 五处寄存器写。
- **R293 口径复核**：cmp [0xa8b238],imm 为 130、cmp [0xa8b238],reg 为 50、立即数分布 {1:5,2:1,3:3,4:117,5:4}，三项本轮全部复现，逐位相同。
- **工具陷阱（已定量）**：fbody_tbl 走查会把尾调用 jmp 0x407150 并入本函数体，使 0x69BAB0 的 [ecx] 访问被误算成 3 站（混入 0x407150 / 0x407152 / 0x407157）；加地址必须落在 [entry-0x100, entry+0x2000] 的过滤后恢复 2 站。0x407150 本身是 mov eax,[ecx] / or al,1 / shl edx,0x10 / mov [ecx],eax / mov [ecx+8],edx / ret 的 6 条小函数，全镜像 **32** 处以 jmp 进入、**0** 处以 call 进入。
- **objdump 逐字节复核**：0x55DDA4..0x55DDC8 真字节 83 f8 03 / 74 05 / 83 f8 04 / 75 54 与 insn.tsv 解码一致（cmp eax,3 / je / cmp eax,4 / jne），确认 0x55DDAF 与 0x55DDB4 的 3/4 分支非解码产物。该分支真宿主为 **0x55D878**（0x55D877 ret 之后起，470 条，止 0x55DEDB）；入口无 call 调用者、无 4 字节常量引用、不在任何虚表中；0x55D5B6 / 0x55D7CE / 0x55D82E 三处 in-function 跳到 0x55D878 ⇒ 它是**函数内部块**而非独立入口（R294 执行卡 A 把它记为 0x55DACB 是错的）。
- **FACT_INDEX 升 V653 到 V654**（566686 B / sha 116dc637），五处同步重钉（facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256=f6987666、gate_runner.LEDGER、FACT_INDEX_CURRENT.md）。
- **复算合计 51 PASS / 0 FAIL**：m31_recalc 30 + m32_recalc_fix 13 + m35_final_recalc 8。m31 与 m32 合计 8 条 FAIL 全为本方判据写错（口径错 5 条、RTTI 字段偏移错 2 条、stub 断言形式错 1 条），已逐条改写为实算判据后转绿，明细见 EVIDENCE_R294.md。反控全过（wrong-base 计数 0、非对象窗口重合 0、0x407150 无 call 入边）。
- **基座与红线**：gamemd.exe sha256 73201cc0...f67476、insn.tsv 1392706 行；全程只读 insn.tsv，objdump 仅两个不超过 0x2C 字节的窗口，未对 .text 开 detail，无孤儿进程。
"""

new = src.decode('utf-8') + SEC
assert new.count('\r') == 1081, new.count('\r')
assert SEC.count('\r') == 0
open(P, 'wb').write(new.encode('utf-8'))
back = open(P, 'rb').read()
assert back.count(b'\r') == 1081, back.count(b'\r')
print("R14_COMMON %s -> %s ; LF %d -> %d ; CR=%d" % (
    old[:8], sha(P)[:8], old_lines, back.count(b'\n'), back.count(b'\r')))
