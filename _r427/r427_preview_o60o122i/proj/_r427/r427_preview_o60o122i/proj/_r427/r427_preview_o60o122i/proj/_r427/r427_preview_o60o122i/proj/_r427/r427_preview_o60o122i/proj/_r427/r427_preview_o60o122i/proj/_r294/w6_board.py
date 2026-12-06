import os, hashlib

BASE = 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
P = 'lead/next_re_20261117_r14/STATUS_BOARD.md'


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


src = open(P, 'rb').read()
assert src.count(b'\r') == 0
lf = src.count(b'\n')
old = sha(P)
bak = os.path.join(BASE, 'STATUS_BOARD.md.r294_round.bak')
fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(src)
assert sha(bak) == old

SEC = """
## R294（2026-12-02）· 0xa8b238 订正为「单例对象基址」：27 个成员方法实证 + GameType = +0x00 + 对象下界 0x30DC + LoadOptionsClass 补第 9 槽

- 本轮追问：0xa8b238 是标量全局还是对象基址。区分观察：this 调用形态（mov ecx,0xa8b238 后紧跟 call，且被调方法体内出现 [ecx+k]）只在该假设下存在；标量假设只需 [0xa8b238] 直接读写。
- 判定对象基址：mov ecx,0xa8b238 共 219 处，217 处后 1..7 条内紧跟 call，被调方法去重 27 个；反控 mov ecx,0xa8b237 计数 0。
- GameType = +0x00：ecx 未重定义前 [ecx] 访问恰 2 站 —— 0x69b173（宿主 0x69b170，mov eax,[ecx] / cmp eax,4；唯一调用者 0x684b53，且 0x684b45 先 mov eax,[0xa8b238] / cmp eax,ebp 命中才 mov ecx,0xa8b238 进入）与 0x69bae2（宿主 0x69bab0，cmp dword ptr [ecx],0）。
- 字段偏移并集 11 项：0x00 / 0x15c / 0x160 / 0x174 / 0x178 / 0x688 / 0x2840 / 0x284c / 0x292c / 0x3074 / 0x30d8 ⇒ 对象下界 0x30dc 字节；负偏移访问 0 ⇒ 0xa8b238 是对象起点。
- direct-global 重合佐证 6 项：+0x15c→0xa8b394（直引 55）、+0x160→0xa8b398（1）、+0x174→0xa8b3ac（23）、+0x2840→0xa8da78（362）、+0x284c→0xa8da84（356）、+0x3074→0xa8e2ac（9）；反控同尺寸非对象窗口 0x812000..0x81a000 重合 0。+0x30d8→0xa8e310 直引 0 ⇒ 该字段只有 this 口径可见。
- 地址不逃逸：push 0xa8b238 计数 0、lea 含之计数 0 ⇒ 单例只以「立即数基址 + ecx」使用，从不作指针参数传入，也不被存入别的对象。
- 0xa8b230 是独立指针槽：1293 处引用全为 mov（1284 为 mov reg,[0xa8b230]）；27 个 this 方法内 10 处从它取对象指针（ecx 4 / eax 6）⇒ 指向另一对象，与本单例不同一。
- LoadOptionsClass 虚表实为 9 槽（R293 记 8）：0x7ed2e4 = [0x55a0d0, 0x559d60, 0x559e40, 0x559eb0, 0x559ed0, 0x55a050, 0x55a070, 0x55a090, 0x55a0b0]；0x7ed308 = 0x805370 是下一张表的 COL（CHD 类名 .?AV?$DynamicVectorClass@PAVFileEntryClass@@@@），据此定槽数恰 9。后四槽为 4 个 6 条同构 stub（行号 0x4c0 / 0x4c6 / 0x4cc / 0x4d2；消息 GUI:LoadMissionMenu / SaveMissionMenu / DeleteMissionMenu / TXT_GAME_WAS_SAVED）。
- 比较口径补充（R293 未计）：除 cmp [0xa8b238],IMM 130（分布 {1:5,2:1,3:3,4:117,5:4}）与 cmp [0xa8b238],reg 50 外，另有 mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM **213**（{1:10,2:8,3:60,4:92,5:43}）；两类合计 343，值域并集 {1,2,3,4,5}，**无与立即数 0 的比较**；30 个写站点中 1 处写 0（0x5efdc3）⇒ 值 0 = 未设置/空（仅写侧证据）。
- 写站点归属：30 处 / 29 宿主 —— Init.CPP 相位机 0x52d9a0..0x52e816 内 16 处（立即数 0x52dd61 得 4、0x52dd7f 得 3、0x52e10f 得 5、0x52e3c6 得 3）；NullDlg.CPP 簇 0x5ef6ac..0x5efde3 内 8 处（唯一立即数 0x5efdc3 得 0）；载入路径 0x67e4be 经 getter 0x6812d0 读 [obj+0x3f0]；0x48cf45 / 0x77b532 / 0x77b562 / 0x77b585 / 0x77b5c9 五处寄存器写。
- R293 口径复核：cmp [0xa8b238],imm=130、cmp [0xa8b238],reg=50、立即数分布 {1:5,2:1,3:3,4:117,5:4} 三项本轮全部逐位复现。
- 工具陷阱（已定量）：fbody_tbl 把尾调用 jmp 0x407150 并入本函数体（0x407150 = mov eax,[ecx] / or al,1 / shl edx,0x10 / mov [ecx],eax / mov [ecx+8],edx / ret；全镜像 32 处 jmp 进入、0 处 call 进入），使 0x69bab0 的 [ecx] 站点误算为 3；加「地址落 [entry-0x100, entry+0x2000]」过滤后恢复 2。
- objdump 复核 0x55dda4..0x55ddc8 真字节 83 f8 03 / 74 05 / 83 f8 04 / 75 54 与 insn.tsv 一致；该 3/4 分支真宿主为 0x55d878（0x55d877 ret 后起，470 条，止 0x55dedb；无 call 调用者、无 4 字节常量引用、不在虚表中，0x55d5b6 / 0x55d7ce / 0x55d82e 三处 in-function 跳转进入）⇒ 函数内部块，执行卡 A 记为 0x55dacb 有误。
- 复算：m31_recalc 30/0 + m32_recalc_fix 13/0 + m35_final_recalc 8/0 = **51 PASS / 0 FAIL**；m31+m32 共 8 条中途 FAIL 全为本方判据写错（口径 5、RTTI 字段偏移 2、stub 断言形式 1），已逐条改写后转绿。反控全过。基座 gamemd.exe sha256 73201cc0...f67476、insn.tsv 1392706 行；只读 insn.tsv，objdump 仅两个不超过 0x2c 字节窗口，未对 .text 开 detail，无孤儿进程。
- 子代理：#1086 hy4flash-free/exec R294-A-GAMETYPE-VALUES（19 轮 / 4.63 min，交付 A_REPORT.md 与 a_probe.py / a_verify.py，10/0 自测）；主会话复算推翻其宿主地址 0x55dacb（真宿主 0x55d878 内部块）；#1084 hy4flash-free/exec R294-B-OBJ-LAYOUT 状态 cancelled，num_turns=0，[OVERTIME 实测 38.42' vs 预算 6.0']，无任何交付物（B 卡工作由主会话自行完成）。
- FACT_INDEX 升 V653→V654（566686 B / sha 116dc637），facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256（f6987666）、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉。三闸门 exit 0：check_disc（C19 116dc637/566686/V654、C20 三路一致）、facts_floors（D0..D10 全绿，master f6987666）、gate_runner（G1/G2/G3 全 ok）。
- 四件套：R14_COMMON 2.363（CR 1081，LF 20292→20311）、台账 §1416（CR 337，LF 52146→52166）、LEAD_LOCK SS（CR 137，LF 12259→12261）、看板第 294 轮（CR 0，232→249）。
- 未取得：① 27 个方法中仅 2 个触碰 +0x00，其余 10 个非零字段（0x15c/0x160/0x174/0x178/0x688/0x2840/0x284c/0x292c/0x3074/0x30d8）语义未定；② 对象真实 sizeof 未定（只证下界 0x30dc）；③ 0xa8b230 指向对象与本单例的成员关系方向未定；④ GameType 值 0 只有写侧证据、无比较侧消费。
"""

new = src.decode('utf-8') + SEC
assert SEC.count('\r') == 0
open(P, 'wb').write(new.encode('utf-8'))
back = open(P, 'rb').read()
assert back.count(b'\r') == 0
lines = back.count(b'\n')
print("STATUS_BOARD %s -> %s ; lines %d -> %d ; CR=%d" % (old[:8], sha(P)[:8], lf, lines, back.count(b'\r')))
assert lines <= 300, lines
