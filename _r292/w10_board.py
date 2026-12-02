import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
src=open(p,'rb').read(); old=sha(p)
assert src.count(b'\r')==0
lf=src.count(b'\n'); print("before: lf=%d bytes=%d cr=%d"%(lf,len(src),src.count(b'\r')))
b=os.path.join(BASE,'STATUS_BOARD.md.r292c_board.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
T=(
"\n## R292（2026-12-02）· 全局模式 0xa8b238 = Init.CPP 每局阶段状态量（0x52d9a0 真边界 0x11b7，订正 R291 的 0x52f3f0）+ 19 项相位表 0x52eb58 全解 + 三态字面量锚定 + 0x828140 = 人类玩家数 + 审计 #1078 十三条采纳\n\n"
"- 边界订正：`sub esp,0x110` 在 0x52d000..0x530000 唯一（0x52d9a0）；4 处配对 `add esp,0x110`（0x52e810/0x52e858/0x52e871/0x52eb51）全在体内；0x52eb57 ret；0x52eb58 起 5 张跳转表（19+6+5+5+5 dwords）160 字节；0x52ebf9..0x52ebff 七条 nop；0x52ec00 另一函数。⇒ 0x52d9a0..0x52eb57，0x11b7 字节，1148 条。反控：5 表 40 dword 去重 33 目标零落入表区间，函数内条件跳转目标亦零落入。\n"
"- 0xa8b238 写站点 30（5 立即数 + 25 寄存器，16 在体内）。立即数 0x52dd61<-4 / 0x52dd7f<-3 / 0x52e10f<-5 / 0x52e3c6<-3 / 0x5efdc3<-0。寄存器来源全回溯为 0（ebx 体内四处 `xor ebx,ebx`、edi 0x52e24a 后归零、ebp 在 0x77b2a0 内三处 `xor ebp,ebp`）⇒ 值集 {0,1,2,3,4,5}，无负值与 6。订正旧口径：16 处 `cmp [0xa8b238],ebp` 的 ebp 实测为 0，不是 -1。\n"
"- 相位表：0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`。idx3(esi=2)→0x52dd57 置 mode=4 且 ecx=2；idx4(esi=3)→0x52dd75 置 mode=3 且 ecx=1；idx12(esi=11)→0x52e10f 置 mode=5；idx17/18 共享 0x52e119。二次 0x52e161 `jmp [eax*4+0x52eba4]`（6 项 mode0..5）；三次 0x52e356 `jmp [eax*4+0x52ebd0]`（5 项 mode1..5）。\n"
"- 三态锚定：1 = 单人战役（0x5f0040/0x5f0690/0x5f0d60，NullDlg.CPP，5 站点）；2 = 联机/互联网（唯一 0x48cfdc 在 0x48ccc0，Conquer.CPP）；3 = 遭遇战单机（0x540075/0x68614c/0x693c1e，Scenario.CPP）；4 = 战役进行中（117 站点 / 69 函数最广，CampScor.cpp + Scenario.CPP）；5 = 联机局内（0x5d614f/0x67e3bd/0x67f72e/0x687b18，无 Init.cpp 类字面量）；0 = 空/未选，无立即数比较站点。体内字面量 INTRO×4、Loaded recording values for scenario : %s×2、Init.cpp - GAME_INTERNET、Return from WOL to play a %d player game、About to load a %d player game、Init.CPP×4；0x52e2cb 与 0x52e63b 读 0xa8da84 作玩家数。\n"
"- 0x53f1f0 = 人类玩家数唯一写者（`mov [0x828140],ecx` / ret），唯一两个调用点 0x52dd6b(ecx=2, mode4)、0x52dd89(ecx=1, mode3) ⇒ 战役 2 人、遭遇战单机 1 人。消费 ==1 五处（0x53ecfe/0x53ed3a/0x53ed7a/0x53ee05/0x53f108）、==2 两处（0x53ee7a/0x53ef6a）、0x53f200 直接 `cmp [0x828140],2`，无 ==3。宽度语义 0x53ecf8..0x53ed19：人数 1 用 dword 键，否则 word 键。\n"
"- 0x53ecb0 定性订正为通用十字节 0xFF 填充器（13 条 10×`mov byte [eax+k],cl`；64 调用点仅 31 处带 `lea ecx,[reg+0x28]`）；0x85 类指纹（push 0x85 后 0x40 字节内 lea+call）29/30 命中，唯一 0x5bacc0 其后写 `[ecx+0x1254]`。\n"
"- 跨家族审计 #1078（deepseek 只读）13 条：A1/A2/A3/A5/B1/B4/B5 CONFIRMED、A4/A6/B2/B3 PARTIAL、B6 REJECTED；m11_audit_recalc 18 PASS / 0 FAIL 全部复算采纳。A4 补 0x64c9c3 `test [0xa8d5f8],2` 门控；A6 订正 92 = mov 83 + cmp 9、68 = call 穿越 60 + mov 8（60 条非字段读）；B6 推翻 —— 0x85 字段至少到 +0x84（漏 +0x48/+0x49 byte 五站点全落 0x5c3ec0；+0x7f 为判空指针 0x5dcfa2 `mov edx,[eax+0x7f]` + `test edx,edx` + 0x831288 netdlg2.cpp / 0x831460 GUI:HostNoMap + call 0x734e60；+0x7c/+0x84 各一处虚调用 0x78a3f6 / 0x7a5457）；B3 补 +0x4b 全语料 30 写站点；B5 补 +0x73 三处立即数插入；B2 削弱（同族 0x5e1360 有 12 字节写回）。\n"
"- 复算：m01 16/5（5 FAIL 为本方判据写错，改正后全绿）、m02 16/0、m03 21/0、m04 19/2（A 报告口径不严谨）、m05 9/0、m06 22/0、m07 9/0、m08 18/0、m09 17/0、m10 27/0、m11 18/0；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。\n"
"- 子代理：#1076 hy4flash-free/exec R292-A-1EC-NAME 交付 A_REPORT.md、#1077 hy4flash-free/exec R292-B-DESC85 交付 B_REPORT.md、#1078 deepseek-v4.1-flash/audit R292-C-AUDIT 交付 C_AUDIT.md。三卡无 OVERTIME。\n"
"- FACT_INDEX 连升 V649→V650→V651（552522 B / sha 08093277），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 08093277/552522/V651、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 0454c11d）、gate_runner exit 0（G1/G2/G3 全 ok）。\n"
"- 四件套：R14_COMMON 2.360（CR 1081，LF 20221->20245）、台账 §1413（CR 337，LF 52075->52093）、LEAD_LOCK SP（CR 137，LF 12232->12254）、看板第 292 轮（CR 0，188->198）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。\n"
"- 未取得：① mode5 精确业务名；② mode3/mode4 的 1 人 vs 2 人直接证据（现为间接：0x53f1f0 的 ecx 取值与 CampScor.cpp 宿主归属）；③ 0xa8b238 初值来源（全语料无负值写入，静态不可区分）；④ 0x828140 是「人类玩家数」还是「非电脑玩家数」需动态验证；⑤ 0x85 描述符 +0x48/+0x49/+0x7f/+0x7c/+0x84 业务名。\n"
"- 下轮待办：R293 gamemd.exe 静态本体：(1)【最高】0x5ef240（读档失败回退 mode=0 的宿主）与 0x67e440（`call 0x6812d0` 返回值直写 mode）两条写路径，把 mode 的「谁改」与「谁读」分开；(2) mode5 的四处落点 0x5d6130/0x67d300/0x67e730/0x686b20 的调用上下文与字面量，定其业务名；(3) 0x85 描述符 +0x48/+0x49 byte 与 +0x7f/+0x7c/+0x84 指针的读写站点评级，补全字段表；(4) 0x52eb58 相位表中 idx5..8 与 idx14..16 六个未定性落点的字面量；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。\n"
)
nb=src+T.encode('utf-8')
open(p,'wb').write(nb)
back=open(p,'rb').read()
assert back==nb and back.count(b'\r')==0
print("after: lf=%d bytes=%d cr=%d sha %s -> %s"%(back.count(b'\n'),len(back),back.count(b'\r'),old[:8],sha(p)[:8]))
assert back.count(b'\n')<=300
