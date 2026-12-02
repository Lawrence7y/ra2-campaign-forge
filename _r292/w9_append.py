import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def bk(p,tag):
    b=os.path.join(BASE,os.path.basename(p)+'.r292c_'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return b
def app(p, text, tag, exp_cr, exp_lf):
    src=open(p,'rb').read(); old=sha(p)
    cr=src.count(b'\r'); lf=src.count(b'\n')
    assert cr==exp_cr, "%s cr=%d want %d"%(p,cr,exp_cr)
    b=bk(p,tag); assert sha(b)==old
    assert src.endswith(b'\n')
    nb=src+text.encode("utf-8")
    open(p,'wb').write(nb)
    back=open(p,'rb').read()
    assert back==nb
    assert back.count(b'\r')==exp_cr, "cr changed"
    print("%-46s %s -> %s  lf %d -> %d  cr=%d"%(os.path.basename(p),old[:8],sha(p)[:8],lf,back.count(b'\n'),back.count(b'\r')))
    return back.count(b'\n')

R14=(
"\n\n## 2.360 R292 模式全局 0xa8b238 与 Init.CPP 相位状态机 0x52d9a0 定案（含 5 张跳转表全解 / 三态字面量锚定 / 0x828140 人类玩家数 / 0x53ecb0 通用性订正）\n\n"
"**A 开局问题与判据.** 问：全局 dword 0xa8b238 在 Init.CPP 的 0x52d9a0 中承载什么，如何对应战役/遭遇战/联机三态。判据三条：① 0x52d9a0 是每局初始化函数（体内含 Init.CPP 字面量）；② 取值集合可由立即数写站点穷举且与字面量分支一一对应；③ 全语料读取方按取值形成不同语义簇。三条全命中。\n\n"
"**B 函数真实边界（订正 R291）.** R291 用「下一个 call 目标」当上界得 0x52f3f0，把 0x52ec00 之后的 11 个无关小函数吞进本函数。本轮改用栈调整配对 + 表位置：0x52d000..0x530000 内 `sub esp, 0x110` 仅 0x52d9a0 一处；配对 `add esp, 0x110` 共 4 处（0x52e810 / 0x52e858 / 0x52e871 / 0x52eb51）全在体内；0x52eb57 是 ret，0x52eb58 起为 5 张跳转表（19+6+5+5+5 dwords = 160 字节），0x52ebf9..0x52ebff 共 7 条 nop，0x52ec00 起是另一函数 `sub esp, 0x10`。⇒ 真边界 0x52d9a0..0x52eb57，长 0x11b7，1148 条指令。反控：5 张表共 40 个 dword（去重 33 个目标）无一落入表区间，函数内全部条件跳转目标亦无一落入。\n\n"
"**C 写站点穷举 30 处.** 5 处 mov 立即数：0x52dd61<-4、0x52dd7f<-3、0x52e10f<-5、0x52e3c6<-3、0x5efdc3<-0；25 处 mov 寄存器，其中 16 处在 0x52d9a0 体内。寄存器来源全部回溯：ebx 在该函数内 4 处写全为 `xor ebx,ebx`（0x52d9c4 / 0x52e0fe / 0x52e342 / 0x52e5e1）；edi 在 0x52e24a `mov edi,0xa8dc2c` 后归零；ebp 在 0x77b2a0 内由 0x77b35b / 0x77b39b / 0x77b51f 三处 `xor ebp,ebp` 归零。⇒ 实际写出值集 {0,1,2,3,4,5}，无负值、无 6。**订正**：此前把 16 处 `cmp [0xa8b238],ebp` 当 -1 读取证据，本轮实测 ebp 在这些上下文为 0，推翻。\n\n"
"**D 相位表 0x52eb58（索引 = esi+1）.** 0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`。19 项：idx0(esi=-1)→0x52dce8 无场景；idx1(esi=0)→0x52e446 共同收尾；idx2(esi=1)→0x52dd39 分配 0x100 缓冲载入存档；idx3(esi=2)→0x52dd57 **置 mode=4**（ecx=2）；idx4(esi=3)→0x52dd75 **置 mode=3**（ecx=1）；idx5(esi=4)→0x52dd93 载入 0x52d790 回调；idx6..8 →0x52ddab/0x52ddba/0x52e764；idx9(esi=8)→0x52df05；idx10(esi=9)→0x52e0be 递增 0xa8e7ac + call 0x52cb90；idx11(esi=10)→0x52e105；idx12(esi=11)→0x52e10f **置 mode=5**；idx13(esi=12)→0x52e446；idx14..16 →0x52de4c/0x52de72/0x52ded3；idx17/18(esi=16/17) 共享 0x52e119 汇合点。二次分派 0x52e158 `cmp eax,5` / `ja 0x52e344` / 0x52e161 `jmp [eax*4+0x52eba4]`（6 项按 mode 0..5）；三次 0x52e34a `lea eax,[ecx-1]` / `cmp eax,4` / 0x52e356 `jmp [eax*4+0x52ebd0]`（5 项 mode1..5，4 项落 0x52e5e3 仅 `cmp 4` 后继续）。\n\n"
"**E 模式与三态的字面量锚定.** mode1 = 单人战役：5 处 `cmp ...,1`（0x5f0049 / 0x5f0865 / 0x5f0951 / 0x5f0f35 / 0x5f1021）全落 0x5f0040 / 0x5f0690 / 0x5f0d60，三函数字面量均为 D:\\ra2mdpost\\NullDlg.CPP。mode2 = 联机/互联网：唯一站点 0x48cfdc 在 0x48ccc0，字面量 D:\\ra2mdpost\\Conquer.CPP。mode3 = 遭遇战单机：3 站点 0x540075 / 0x68614c / 0x693c1e，宿主 0x685dc0 字面量 Scenario.CPP。mode4 = 战役进行中：117 站点、69 个函数最广，含 0x46fb50（CampScor.cpp）与 0x685dc0（Scenario.CPP）。mode5 = 联机局内：4 站点 0x5d614f / 0x67e3bd / 0x67f72e / 0x687b18，均无 Init.cpp 类字面量。mode0 = 空/未选（0x5efdc3 读档失败回退），且 mode==0 无立即数比较站点。0x52d9a0 体内直接推送的锚点：INTRO 四处、Loaded recording values for scenario : %s 两处、Init.cpp - GAME_INTERNET、Return from WOL to play a %d player game、About to load a %d player game、D:\\ra2mdpost\\Init.CPP 四处断言；0x52e2cb 与 0x52e63b 两处都读 0xa8da84（场景房描述符 Count）作玩家数。\n\n"
"**F 0x53f1f0 / 0x828140 = 人类玩家数.** 0x53f1f0 全体 `mov dword ptr [0x828140],ecx` / `ret`，全语料唯一写者；唯一两个调用点 0x52dd6b（mode4 前 ecx=2）、0x52dd89（mode3 前 ecx=1）⇒ 战役=2 人、遭遇战单机=1 人。消费侧 8 处载入后比较：==1 共 5 处（0x53ecfe / 0x53ed3a / 0x53ed7a / 0x53ee05 / 0x53f108）、==2 共 2 处（0x53ee7a / 0x53ef6a），另有 0x53f200 直接 `cmp [0x828140],2`，无 ==3。宽度语义 0x53ecf8..0x53ed19：人数==1 走 dword 键（`mov edx,[ecx]` / `mov [eax],edx`），否则 word 键（`mov cx,[esp+0xc]` / `mov [eax],cx`）⇒ 该字段是 10 字节键的比较宽度开关。\n\n"
"**G 0x53ecb0 是通用十字节 0xFF 填充器（订正 R292-B 归属）.** 13 条：`mov eax,ecx` / `mov cl,0xff` / 10×`mov byte [eax+k],cl`(k=0..9) / `ret`。全语料 64 个直接调用点，仅 31 处调用点前 0x28 字节内有 `lea ecx,[reg+0x28]` ⇒ 非 0x85 描述符专有。0x85 类指纹（push 0x85 后 0x40 字节内同时出现 `lea ecx,[reg+0x28]` 与 `call 0x53ecb0`）：30 处 push 0x85 中 29 处命中，唯一未命中 0x5bacc0 其后是 `mov [ecx+0x1254]`（写 HouseClass 而非分配）。\n\n"
"**H 跨家族审计 #1078（deepseek 只读）13 条结论全部复算采纳.** A1/A2/A3/A5/B1/B4/B5 CONFIRMED；A4/A6/B2/B3 PARTIAL；B6 REJECTED。m11_audit_recalc 18 PASS / 0 FAIL。要点：① A4 补门控 —— 0x64c9f4 清零点除位于 EXIT（事件类型 0x13，6 站点）分支外，另受 0x64c9c3 `test byte ptr [0xa8d5f8],2` 门控；② A6 口径订正 —— +0x1EC 的 92 = mov 类 83 + cmp 类 9，dword 68 = 间接 call 穿越 60 + mov 类 8，68 里 60 条是 `call dword ptr [reg+0x1ec]` 虚调用而非字段读，不可合并称读站点；③ B6 推翻（最实质）—— 0x85 描述符字段至少延伸到 +0x84：漏字段 +0x48/+0x49 byte（0x5c401e / 0x5c3f96 / 0x5c400a / 0x5c4196 / 0x5c4282，五站点全落描述符体 0x5c3ec0），+0x7f 是判空后使用的 dword 指针（0x5dcf99→0x5dcf9f→0x5dcfa2 `mov edx,[eax+0x7f]`→0x5dcfa5 `test edx,edx`→0x5dcfa7 jne，否则 push 0x831288「D:\\ra2mdpost\\netdlg2.cpp」+ 0x831460「GUI:HostNoMap」后 call 0x734e60 走致命错误），另有 0x78a3f6 `call [eax+0x7c]` 与 0x7a5457 `call [edx+0x84]` 两处虚调用；④ B3 补全 +0x4b 全语料写站点 30 处；⑤ B5 补注 +0x73 另三处插入路径用立即数 -1（0x5bad67 / 0x5badff / 0x6ad69c）；⑥ B2 削弱 —— 同族 0x5e1360 有 12 字节写回（0x5e1366 / 0x5e136e / 0x5e1377），且「无 vtable ⇒ 非虚函数对象」是无效推理。\n\n"
"**I 复算与反控.** m01 16/5（5 FAIL 全本方判据写错，逐条改正后全绿）、m02_disp_bounds 16/0、m03_mode_semantics 21/0、m04_audit_recalc_A 19/2（2 FAIL 为 A 报告口径不严谨）→ m05_reads_dual 9/0 补齐、m06_b_recalc 22/0、m07_class_fingerprint 9/0、m08_mode_names 18/0、m09_phase_table 17/0、m10_final 27/0、m11_audit_recalc 18/0。反控全过：0xa8b238 无 6 / -1 / -2 立即数；0x828140 唯一写者；0x53ecb0 的 64 调用点中 33 处无 0x28 前缀；跳转表 40 个 dword 零落入表区间；描述符族对 esi 的 dword 写偏移仅 {0x4b,0x53,0x73}。基座 gamemd.exe sha256 73201cc0…f67476、insn.tsv 1392706 行；全程只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。\n\n"
"**J 子代理.** #1076 hy4flash-free/exec R292-A-1EC-NAME 交付 A_REPORT.md（+0x1EC 定名，判据 A/B 双成立）；#1077 hy4flash-free/exec R292-B-DESC85 交付 B_REPORT.md（0x85 字段表 +0x00..+0x7b）；#1078 deepseek-v4.1-flash/audit R292-C-AUDIT 交付 C_AUDIT.md（13 条裁决，6 条订正全部复算采纳）。三卡无 OVERTIME。\n\n"
"**K 未取得.** ① mode5 精确业务名（四处落点均无 Init.cpp 类字面量）；② mode3/mode4 的「1 人 vs 2 人」区分仍为间接证据（0x53f1f0 的 ecx 取值与 CampScor.cpp 宿主归属）；③ 0xa8b238 初值来源静态不可区分（全语料无负值写入）；④ 0x828140 是「人类玩家数」还是「非电脑玩家数」需动态验证；⑤ 0x85 描述符 +0x48/+0x49 与 +0x7f/+0x7c/+0x84 的业务名未定。"
)
app('lead/next_re_20261117_r14/R14_COMMON.md', R14, 'r14', 1081, 20221)

LED=(
"\n\n## §1413 · R292 模式全局 0xa8b238 与 Init.CPP 相位状态机 0x52d9a0（真边界 0x11b7 / 5 张跳转表 19+6+5+5+5 全解 / 三态字面量锚定 / 0x828140 = 人类玩家数 / 0x53ecb0 通用性订正 / 审计 13 条采纳）\n\n"
"0x52d9a0 的边界订正：R291 以「下一个 call 目标」得上界 0x52f3f0，把 11 个无关小函数并入；本轮用栈调整配对得真边界 0x52d9a0..0x52eb57（0x11b7 字节 / 1148 条），依据是 `sub esp,0x110` 在该区唯一、4 处配对 `add esp,0x110`（0x52e810 / 0x52e858 / 0x52e871 / 0x52eb51）全在体内、0x52eb57 为 ret、其后 5 张跳转表 160 字节 + 7 条 nop、0x52ec00 起另一函数。\n\n"
"0xa8b238 全语料写站点 30 处（5 立即数 + 25 寄存器，其中 16 处在体内），寄存器来源全部回溯为 0（ebx 四处 `xor ebx,ebx`、edi 归零、ebp 三处 `xor ebp,ebp`）⇒ 实际写出值集 {0,1,2,3,4,5}，无负值与 6。订正此前把 16 处 `cmp [0xa8b238],ebp` 当 -1 读证据的口径。\n\n"
"相位表 0x52eb58：0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`，19 项索引表；idx3(esi=2)→0x52dd57 置 mode=4 且 ecx=2、idx4(esi=3)→0x52dd75 置 mode=3 且 ecx=1、idx12(esi=11)→0x52e10f 置 mode=5、idx17/18 共享 0x52e119。二次 0x52e161 `jmp [eax*4+0x52eba4]`（6 项按 mode0..5）、三次 0x52e356 `jmp [eax*4+0x52ebd0]`（5 项 mode1..5）。\n\n"
"模式锚定：1 = 单人战役（0x5f0040 / 0x5f0690 / 0x5f0d60，字面量 NullDlg.CPP）；2 = 联机/互联网（0x48ccc0，Conquer.CPP）；3 = 遭遇战单机（0x53fa90 / 0x685dc0 / 0x693b70，Scenario.CPP）；4 = 战役进行中（117 站点 69 函数，CampScor.cpp + Scenario.CPP）；5 = 联机局内（4 站点）；0 = 空/未选且无立即数比较站点。\n\n"
"0x53f1f0 = 人类玩家数唯一写者（`mov [0x828140],ecx` / ret），两个调用点 0x52dd6b(ecx=2) 与 0x52dd89(ecx=1)；消费侧 ==1 五处、==2 两处、另有 0x53f200 直接 `cmp [0x828140],2`；宽度语义 0x53ecf8..0x53ed19 —— 人数 1 用 dword 键、否则 word 键。\n\n"
"0x53ecb0 定性订正为通用十字节 0xFF 填充器（64 调用点仅 31 处带 0x28 前缀）；0x85 类指纹 29/30 命中。\n\n"
"跨家族审计 #1078 十三条经 m11_audit_recalc 18 PASS / 0 FAIL 复算采纳，其中 B6 REJECTED 最实质：0x85 描述符字段至少延伸到 +0x84（漏 +0x48/+0x49 byte 五站点全落 0x5c3ec0；+0x7f 为判空后使用的 dword 指针 0x5dcfa2 `mov edx,[eax+0x7f]` + `test edx,edx` + GUI:HostNoMap 致命错误路径；+0x7c/+0x84 各一处虚调用）。A4 补 `test [0xa8d5f8],2`（0x64c9c3）门控；A6 订正 92/68 口径（dword 68 中 60 条为 call 虚调用位移）。\n\n"
"遗留：mode5 业务名、mode3/4 的 1 人 vs 2 人直接证据、0xa8b238 初值来源、0x828140 精确语义、描述符 +0x48/+0x49/+0x7f/+0x7c/+0x84 业务名。"
)
app('lead/GOAL_THREE_TARGETS_20261018.md', LED, 'ledger', 337, 52075)

LCK=(
"\n\n=== SEGMENT SP · R292（2026-12-02）· 全局模式 0xa8b238 = Init.CPP 每局阶段状态量（0x52d9a0 真边界 0x11b7 订正 R291 的 0x52f3f0）＋ 19 项相位表 0x52eb58 全解 ＋ 三态字面量锚定（mode1 NullDlg / mode2 Conquer / mode3 Scenario / mode4 CampScor）＋ 0x828140 = 人类玩家数（0x53f1f0 唯一写者）＋ 0x53ecb0 通用性订正 ＋ 审计 #1078 十三条采纳（含 B6 推翻：描述符字段至 +0x84）\n\n"
"**A · 开局问题与判据.** 问 0xa8b238 在 Init.CPP 0x52d9a0 中承载什么、如何对应三态。判据：函数含 Init.CPP 字面量；取值可由立即数写站点穷举并与字面量分支一一对应；读取方按取值形成语义簇。三条全命中。\n\n"
"**B · 边界订正.** `sub esp,0x110` 在 0x52d000..0x530000 唯一（0x52d9a0）；4 处配对 `add esp,0x110`（0x52e810 / 0x52e858 / 0x52e871 / 0x52eb51）全在 0x52d9a0..0x52eb58；0x52eb57 ret；0x52eb58 起 5 表 160 字节；0x52ebf9..0x52ebff 七条 nop；0x52ec00 另一函数 `sub esp,0x10`。⇒ 0x52d9a0..0x52eb57，0x11b7 字节，1148 条。反控：5 表 40 dword 去重 33 目标零落入 0x52eb58..0x52ebf8，函数内条件跳转目标亦零落入。\n\n"
"**C · 写站点 30（5 立即数 + 25 寄存器，16 在体内）.** 立即数：0x52dd61<-4 / 0x52dd7f<-3 / 0x52e10f<-5 / 0x52e3c6<-3 / 0x5efdc3<-0。寄存器来源全回溯为 0：ebx 体内四处 `xor ebx,ebx`（0x52d9c4 / 0x52e0fe / 0x52e342 / 0x52e5e1）；edi 0x52e24a 后归零；ebp 0x77b2a0 内三处 `xor ebp,ebp`（0x77b35b / 0x77b39b / 0x77b51f）。⇒ 值集 {0,1,2,3,4,5}；订正「ebp 多为 -1」的旧假设（16 处 `cmp ...,ebp` 的 ebp 实测为 0）。\n\n"
"**D · 相位表.** 0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`，19 项：0x52dce8 / 0x52e446 / 0x52dd39 / 0x52dd57 / 0x52dd75 / 0x52dd93 / 0x52ddab / 0x52ddba / 0x52e764 / 0x52df05 / 0x52e0be / 0x52e105 / 0x52e10f / 0x52e446 / 0x52de4c / 0x52de72 / 0x52ded3 / 0x52e119 / 0x52e119。二次 0x52e158 `cmp eax,5` / 0x52e161 `jmp [eax*4+0x52eba4]`；三次 0x52e34a `lea eax,[ecx-1]` / `cmp eax,4` / 0x52e356 `jmp [eax*4+0x52ebd0]`。\n\n"
"**E · 三态锚定.** 1 = 单人战役（0x5f0040 / 0x5f0690 / 0x5f0d60，NullDlg.CPP；5 站点）；2 = 联机/互联网（0x48cfdc 在 0x48ccc0，Conquer.CPP；1 站点）；3 = 遭遇战单机（0x540075 / 0x68614c / 0x693c1e，Scenario.CPP）；4 = 战役进行中（117 站点 / 69 函数，CampScor.cpp + Scenario.CPP）；5 = 联机局内（0x5d614f / 0x67e3bd / 0x67f72e / 0x687b18）；0 = 空/未选，无立即数比较站点。体内字面量：INTRO×4、Loaded recording values for scenario : %s×2、Init.cpp - GAME_INTERNET、Return from WOL to play a %d player game、About to load a %d player game、Init.CPP×4；0x52e2cb 与 0x52e63b 两处读 0xa8da84 作玩家数。\n\n"
"**F · 0x828140 = 人类玩家数.** 0x53f1f0 唯一写者（`mov [0x828140],ecx` / ret），唯一调用点 0x52dd6b(ecx=2, mode4) 与 0x52dd89(ecx=1, mode3)。消费：==1 五处（0x53ecfe / 0x53ed3a / 0x53ed7a / 0x53ee05 / 0x53f108）、==2 两处（0x53ee7a / 0x53ef6a）、0x53f200 直接 `cmp [0x828140],2`，无 ==3。0x53ecf8..0x53ed19 宽度语义：人数 1 → dword 键，否则 word 键。\n\n"
"**G · 0x53ecb0 与 0x85 指纹.** 0x53ecb0 = 通用十字节 0xFF 填充器（13 条，10×`mov byte [eax+k],cl`），64 调用点仅 31 处带 `lea ecx,[reg+0x28]` ⇒ 非描述符专有，订正 R292-B 归属表述。0x85 类别（push 0x85 后 0x40 字节内 `lea ecx,[reg+0x28]` + `call 0x53ecb0`）：29/30 命中，唯一 0x5bacc0 其后写 `[ecx+0x1254]`。\n\n"
"**H · 审计 #1078（deepseek 只读，13 条）.** A1/A2/A3/A5/B1/B4/B5 CONFIRMED；A4/A6/B2/B3 PARTIAL；B6 REJECTED。全部经 m11_audit_recalc 18 PASS / 0 FAIL 复算采纳：A4 补 0x64c9c3 `test [0xa8d5f8],2` 门控；A6 订正 92 = mov 83 + cmp 9，68 = call 穿越 60 + mov 8（60 条非字段读）；B6 推翻 —— 0x85 字段至少到 +0x84：漏 +0x48/+0x49 byte（0x5c401e / 0x5c3f96 / 0x5c400a / 0x5c4196 / 0x5c4282 全落 0x5c3ec0），+0x7f 为判空指针（0x5dcfa2 `mov edx,[eax+0x7f]` + `test edx,edx` + 0x831288 netdlg2.cpp / 0x831460 GUI:HostNoMap + call 0x734e60），+0x7c/+0x84 各一处虚调用（0x78a3f6 / 0x7a5457）；B3 补 +0x4b 全语料 30 写站点；B5 补 +0x73 三处立即数插入（0x5bad67 / 0x5badff / 0x6ad69c）；B2 削弱（同族 0x5e1360 有 12 字节写回）。\n\n"
"**I · 复算与门禁.** m01 16/5、m02 16/0、m03 21/0、m04 19/2、m05 9/0、m06 22/0、m07 9/0、m08 18/0、m09 17/0、m10 27/0、m11 18/0；反控全过。FACT_INDEX 连升 V649→V650→V651（552522 B / sha 08093277），facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 08093277/552522/V651、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 0454c11d）、gate_runner exit 0（G1/G2/G3 全 ok）。\n\n"
"**J · 未取得.** ① mode5 业务名；② mode3/4 的 1 人 vs 2 人直接证据；③ 0xa8b238 初值来源（全语料无负值写入）；④ 0x828140 精确语义需动态；⑤ 0x85 描述符 +0x48/+0x49/+0x7f/+0x7c/+0x84 业务名。"
)
app('lead/LEAD_LOCK', LCK, 'lock', 137, 12232)
