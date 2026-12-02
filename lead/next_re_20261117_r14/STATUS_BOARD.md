## R291（2026-12-02）· HouseClass +0x1ED = PlayerControl（载入 0x500bdd / 存档 0x5012e1 双向闭环）+ 0xa8da74 = 133 字节场景房描述符向量（订正 R290 口径）+ 0x50b730 为 0x50b6f0 兄弟谓词（139 调用点）

- 开局问题：HouseClass +0x1EC / +0x1ED 的业务名（R290 结转）。判据：载入成员把字面量 PlayerControl 的布尔读直接存进 +0x1ED，且存档成员从同一字节写出同名键，则 +0x1ED = PlayerControl 落点。两条全命中。
- 载入侧 0x500b40（函数内 D:\ra2mdpost\House.CPP）：0x500bbe push 0x824e28 = PlayerControl → 0x500bcf push 节名 → 0x500bd6 call 0x5295f0（三参布尔读，缺省 0x500bbc push 0）→ 0x500bdb test al,al → 0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。同函数键→字段：TechLevel 0x500b95 → 0x500bae [ebx+0x1d4]；Credits 0x500ba6 → 0x500bd0 [ebx+0x1dc]（×100 经 0x500bb9/0x500bc5 lea + 0x500bcc shl edx,2）。
- 存档侧 0x501210（132 条，唯一调用者 0x5011f3）：九键 Country/TechLevel/Credits/IQ/Edge/PlayerControl/Color/Allies/UIName。PlayerControl 行 0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed] → 0x5012ec push 0x824e28 → 0x5012f4 call 0x529560（三参布尔写）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 双向闭环。
- +0x1ED 五写站点全 byte：0x4f56eb ctor 清 / 0x500bdd INI 载入 / 0x50a5fb 清 / 0x68810f 建屋循环 1 强制置 1 / 0x68ad18 对 [0xa83d4c] 强制置 1。⇒ 权威初值来自 INI，建屋后被强制置 1，运行期语义收敛为「本局玩家控制房」。
- +0x1EC：6 byte（0x4f56e5 / 0x50a5f4 / 0x64c9f4 / 0x6880ad / 0x6881b1 / 0x68ad0c）+ 7 dword（0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5）。7 处 dword 全落非 HouseClass 函数（0x665650 分配 0x18c0 而非 0x160b8、字段到 0x18b8、无 +0x15ff4）⇒ 跨类偏移复用。
- 0x50a5c0 = 转电脑控制：读两标志 → 0x50a5f4 / 0x50a5fb 双清零 → 0x50a628 push 0x824fd8 字面量 Computer → 0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a（0x5f0180，含 NullDlg.CPP 字面量），紧随 0x5f02f8 的 0xa8da84 递减与数组左移 ⇒ 双清零是「把该房从玩家侧摘除」。
- 0x50b730（139 直接调用点）是 0x50b6f0（217）的兄弟谓词：模式非 0 时 0x50b73d jne 0x50b752 裸 ret，直接返回 byte[ecx+0x1ec] 本身；模式 0 时返回 (1ec||1ed) 布尔。体内 0 处 [0xa83d4c]，与 0x50b6f0 的指针同一性分支语义不同。
- 订正 R290：0xa8da74 是 133 字节场景房描述符向量（Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88）。插入 0x5b70ac push 0x85 → 0x5b70bb call 0x7c8e17 → 0x5b70e0 call 0x735060（0xa8b380 转宽名）→ 0x5b70ea [esi+0x4b]=[0xa8b3ac] → 0x5b70f3 [esi+0x53]=[0xa8b394] → 0x5b70f6 [esi+0x73]=-1 → 0x5b7130 call [edx+8] → 0x5b7140 Count++ → 0x5b714c [ecx+eax*4]=esi；析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d。建屋循环 1 遍历它：0x687f2d cmp [ecx+0x4b],-3 筛项、0x687f81 cmp [ebx+0x53],edx 取 +0x53 最小者（不是取第 0 项）、0x687fb4 读 +0x4b → 0x687fbd 查 HouseType 表 0xa83c9c（仅 2 写站点 0x4e6fe7/0x4e7047）→ 0x687fc3 call 0x4f54a0 构造 → 0x6880ad +0x1ec=1 → 0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷名。HouseClass 名册仍是 0xa80228（R290 直证不变）。
- 循环 2 终止（采纳审计订正）：0x688161 jge / 0x68816c je / 0x688175 je 三条落点 0x6882c2 是回边前缀（0x6882c2 add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d），上界是常量 8 槽，计数 0xa8b274 只决定空转次数。
- 复算：m14_verify 19 PASS/1 FAIL（FAIL 为本方判据写错，改 call 锚定口径后 m35_keys 5/0）、m21_census 逐站宽度归属、m27_audit_recalc 13/0、m34_final 17/0、m43_final2 13/1（FAIL 亦本方判据错，由此发现存档侧第二处 push 0x824e28）、m42/m44/m45/m46 存档侧 4/0。反控四条全过（0x50b6f0 体内不含 0xa8da78 / +0x1ef 不误命中 / +0x1ed 零 dword 写 / 0x5295f0 有 651 调用点）。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。
- 子代理：#1073 hy4flash-free/exec R291_B_1EC_LOOPS（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL）、#1072 hy4flash-free/exec R291_A_PLAYERCONTROL（预算内仅 a_probe.py，无报告，命题由主会话自证）、#1074 deepseek-v4.1-flash/audit R291_C_AUDIT（P1/P4 CONFIRMED、P2/P3 PARTIAL，两条订正已复算采纳）。三卡无 OVERTIME。
- 四件套：R14_COMMON 2.359（CR 1081，LF 20195->20221）、台账 §1412（CR 337，LF 52049->52075）、LEAD_LOCK SO（CR 137，LF 12206->12232）、看板第 291 轮（CR 0）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① +0x1EC 业务名（已排除「场景房标记」，需 0x68ad0c / 0x64c9f4 上下文）；② 0x1ee 六写者类归属；③ 133 字节描述符完整字段表（现仅 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73）；④ 0x4752ad 用 -1 当移位位数是否有意。
- 下轮待办：R292 gamemd.exe 静态本体：(1)【最高】0x52d9a0（0x48cfaa call，模式全局 0xa8b238 的分发器）与 0x52d159/0x52d195 的每局初始化序列，把模式值 0/3/4/5 与战役/遭遇战/联机三态对应起来；(2) 0x68ad0c 与 0x64c9f4 的调用上下文（前者在 0x689e90 读 Header/StartX/StartY 之后，后者在 0x64c380 的事件回放里），据此给 +0x1EC 定名；(3) 133 字节描述符 0x85 对象的完整字段表（0x4b 之后的 +0x53 / +0x73 语义、+0x28 子对象类型）；(4) 0x735060 宽名转换与 0xa8b380 / 0xa8b394 / 0xa8b3ac 三全局的写入侧；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。

## R292（2026-12-02）· 全局模式 0xa8b238 = Init.CPP 每局阶段状态量（0x52d9a0 真边界 0x11b7，订正 R291 的 0x52f3f0）+ 19 项相位表 0x52eb58 全解 + 三态字面量锚定 + 0x828140 = 人类玩家数 + 审计 #1078 十三条采纳

- 边界订正：`sub esp,0x110` 在 0x52d000..0x530000 唯一（0x52d9a0）；4 处配对 `add esp,0x110`（0x52e810/0x52e858/0x52e871/0x52eb51）全在体内；0x52eb57 ret；0x52eb58 起 5 张跳转表（19+6+5+5+5 dwords）160 字节；0x52ebf9..0x52ebff 七条 nop；0x52ec00 另一函数。⇒ 0x52d9a0..0x52eb57，0x11b7 字节，1148 条。反控：5 表 40 dword 去重 33 目标零落入表区间，函数内条件跳转目标亦零落入。
- 0xa8b238 写站点 30（5 立即数 + 25 寄存器，16 在体内）。立即数 0x52dd61<-4 / 0x52dd7f<-3 / 0x52e10f<-5 / 0x52e3c6<-3 / 0x5efdc3<-0。寄存器来源全回溯为 0（ebx 体内四处 `xor ebx,ebx`、edi 0x52e24a 后归零、ebp 在 0x77b2a0 内三处 `xor ebp,ebp`）⇒ 值集 {0,1,2,3,4,5}，无负值与 6。订正旧口径：16 处 `cmp [0xa8b238],ebp` 的 ebp 实测为 0，不是 -1。
- 相位表：0x52dcd5 `lea eax,[esi+1]` / 0x52dcd8 `cmp eax,0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4+0x52eb58]`。idx3(esi=2)→0x52dd57 置 mode=4 且 ecx=2；idx4(esi=3)→0x52dd75 置 mode=3 且 ecx=1；idx12(esi=11)→0x52e10f 置 mode=5；idx17/18 共享 0x52e119。二次 0x52e161 `jmp [eax*4+0x52eba4]`（6 项 mode0..5）；三次 0x52e356 `jmp [eax*4+0x52ebd0]`（5 项 mode1..5）。
- 三态锚定：1 = 单人战役（0x5f0040/0x5f0690/0x5f0d60，NullDlg.CPP，5 站点）；2 = 联机/互联网（唯一 0x48cfdc 在 0x48ccc0，Conquer.CPP）；3 = 遭遇战单机（0x540075/0x68614c/0x693c1e，Scenario.CPP）；4 = 战役进行中（117 站点 / 69 函数最广，CampScor.cpp + Scenario.CPP）；5 = 联机局内（0x5d614f/0x67e3bd/0x67f72e/0x687b18，无 Init.cpp 类字面量）；0 = 空/未选，无立即数比较站点。体内字面量 INTRO×4、Loaded recording values for scenario : %s×2、Init.cpp - GAME_INTERNET、Return from WOL to play a %d player game、About to load a %d player game、Init.CPP×4；0x52e2cb 与 0x52e63b 读 0xa8da84 作玩家数。
- 0x53f1f0 = 人类玩家数唯一写者（`mov [0x828140],ecx` / ret），唯一两个调用点 0x52dd6b(ecx=2, mode4)、0x52dd89(ecx=1, mode3) ⇒ 战役 2 人、遭遇战单机 1 人。消费 ==1 五处（0x53ecfe/0x53ed3a/0x53ed7a/0x53ee05/0x53f108）、==2 两处（0x53ee7a/0x53ef6a）、0x53f200 直接 `cmp [0x828140],2`，无 ==3。宽度语义 0x53ecf8..0x53ed19：人数 1 用 dword 键，否则 word 键。
- 0x53ecb0 定性订正为通用十字节 0xFF 填充器（13 条 10×`mov byte [eax+k],cl`；64 调用点仅 31 处带 `lea ecx,[reg+0x28]`）；0x85 类指纹（push 0x85 后 0x40 字节内 lea+call）29/30 命中，唯一 0x5bacc0 其后写 `[ecx+0x1254]`。
- 跨家族审计 #1078（deepseek 只读）13 条：A1/A2/A3/A5/B1/B4/B5 CONFIRMED、A4/A6/B2/B3 PARTIAL、B6 REJECTED；m11_audit_recalc 18 PASS / 0 FAIL 全部复算采纳。A4 补 0x64c9c3 `test [0xa8d5f8],2` 门控；A6 订正 92 = mov 83 + cmp 9、68 = call 穿越 60 + mov 8（60 条非字段读）；B6 推翻 —— 0x85 字段至少到 +0x84（漏 +0x48/+0x49 byte 五站点全落 0x5c3ec0；+0x7f 为判空指针 0x5dcfa2 `mov edx,[eax+0x7f]` + `test edx,edx` + 0x831288 netdlg2.cpp / 0x831460 GUI:HostNoMap + call 0x734e60；+0x7c/+0x84 各一处虚调用 0x78a3f6 / 0x7a5457）；B3 补 +0x4b 全语料 30 写站点；B5 补 +0x73 三处立即数插入；B2 削弱（同族 0x5e1360 有 12 字节写回）。
- 复算：m01 16/5（5 FAIL 为本方判据写错，改正后全绿）、m02 16/0、m03 21/0、m04 19/2（A 报告口径不严谨）、m05 9/0、m06 22/0、m07 9/0、m08 18/0、m09 17/0、m10 27/0、m11 18/0；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。
- 子代理：#1076 hy4flash-free/exec R292-A-1EC-NAME 交付 A_REPORT.md、#1077 hy4flash-free/exec R292-B-DESC85 交付 B_REPORT.md、#1078 deepseek-v4.1-flash/audit R292-C-AUDIT 交付 C_AUDIT.md。三卡无 OVERTIME。
- FACT_INDEX 连升 V649→V650→V651（552522 B / sha 08093277），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 08093277/552522/V651、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 0454c11d）、gate_runner exit 0（G1/G2/G3 全 ok）。
- 四件套：R14_COMMON 2.360（CR 1081，LF 20221->20245）、台账 §1413（CR 337，LF 52075->52093）、LEAD_LOCK SP（CR 137，LF 12232->12254）、看板第 292 轮（CR 0，188->204）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① mode5 精确业务名；② mode3/mode4 的 1 人 vs 2 人直接证据（现为间接：0x53f1f0 的 ecx 取值与 CampScor.cpp 宿主归属）；③ 0xa8b238 初值来源（全语料无负值写入，静态不可区分）；④ 0x828140 是「人类玩家数」还是「非电脑玩家数」需动态验证；⑤ 0x85 描述符 +0x48/+0x49/+0x7f/+0x7c/+0x84 业务名。
- 下轮待办：R293 gamemd.exe 静态本体：(1)【最高】0x5ef240（读档失败回退 mode=0 的宿主）与 0x67e440（`call 0x6812d0` 返回值直写 mode）两条写路径，把 mode 的「谁改」与「谁读」分开；(2) mode5 的四处落点 0x5d6130/0x67d300/0x67e730/0x686b20 的调用上下文与字面量，定其业务名；(3) 0x85 描述符 +0x48/+0x49 byte 与 +0x7f/+0x7c/+0x84 指针的读写站点评级，补全字段表；(4) 0x52eb58 相位表中 idx5..8 与 idx14..16 六个未定性落点的字面量；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。

## R293（2026-12-02）· 0xa8b238 定名 = 存档属性 GameType（+0x3F0 双向等价）+ 0x83D658 属性名表 13 项全解 + 载入器 0x681840 id→字段三组映射 + 0x682570 edi 间接写 + 载入/保存往返闭环

- 本轮追问：0xa8b238 的初值是每局现算还是从存档恢复。区分观察：若来自存档，必存在「存储 → 对象字段 → 全局」写路径且保存时以同 id 写回。
- 定名链三条：① 属性名表 0x83D658 共 13 项，id 0x66 → 0x83D6C0 的 UTF-16 串 GameType（同行 0x64 Scenario Number / 0x65 Campaign / 0x9 Version / 0x10 Internal Version / 0xc Start Time / 0xd Last Save Time / 0xa Play Time / 0x12 Executable Name / 0x4,0x8 Player Name,2 / 0x2 Scenario Description / 0x3 Player House）；表 13×8=104 字节，0x83D658+104=0x83D6C0 恰为字符串区起点；查找器 0x683000 线性扫描止于 0x83D6C0。② 载入器 0x681840 三组平行映射：0x64→[ebx+0x18C]、0x65→[ebx+0x188]、0x66→[ebx+0x3F0]（0x681B70/0x681B77/0x681B7C；另一变长路径 0x682103/0x68210C/0x68210F call 0x6824B0）。③ 0x682570 经 edi 间接写（0x682579 edi=[esp+0x2C] / 0x68258A mov [edi],0 / 0x6825F4 call [ecx+0xC] Read / 0x682621 mov [edi],edx）—— 本轮关键漏判点。
- 往返闭环：载入 0x67E440 顺序为 0x67E461 call 0x680FF0（构造清 +0x3F0）→ 0x67E4CA call 0x681840（写 +0x3F0）→ 0x67E4E3 getter → 0x67E4E8 mov [0xa8b238],eax；保存 0x67CEF0：0x67CFF8 读 mode → 0x67D005 push → 0x67D006 call 0x6812C0（setter，唯一调用点）；序列化 0x6812E0 在 0x68158D/0x681598 与 0x6817FB/0x681804 以 id 0x66 写出 [esi+0x3F0]。
- 推翻执行卡 A 的 L2（「0x67E4E8 只是构造零填的读回」）：A 未发现 0x682570 的 edi 间接写，且漏看 0x67E4CA 先于 0x67E4E3；L1 成立。m11_adjudicate 15 PASS / 0 FAIL。
- 类归属不断言：另 4 处 +0x3F0 写 0x6F2F7F/0x6F4393/0x6FF0F8/0x711DF8 的宿主同触 +0x3D8..+0x3FC 字段族（0x6F2B40 无块拷贝、非拷贝构造），字段族判据无区分力，记为「同族布局的更大对象」。
- insn.tsv 失步订正：0x680FF9 起 c7 80 … 被解成 .byte 序列；objdump 真值 `mov DWORD PTR [eax+0x188],0xFFFFFFFF`。全语料失步 15 段 / 37 行（长度仅 2..4），反控确认 30 个 mode 写站点与全部 0x3F0 引用无一落入失步区。
- 旁证：0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ +0x3F0 以 0 作「无」，与 mode0「空/未选」一致；0x559F9F（宿主 0x559ED0，115 条，唯一字面量 SAVEGAME.NET；0x559F60 是宿主内的一条 call 指令而非函数入口）把三个属性成组写入 [ebp+0x120]/[ebp+0x1A8]/[ebp+0x1B8]。
- 复算：m10_recalc 23 PASS / 0 FAIL、m11_adjudicate 15 PASS / 0 FAIL；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、objdump 仅两个 <=360 字节窗口、无孤儿进程。
- 子代理：#1080 hy4flash-free/exec R293-A-MODE-SRC 交付 A_REPORT.md（结论 L2，本轮被推翻）、#1081 hy4flash-free/exec R293-B-NULLDLG 交付 B_REPORT.md（真宿主 0x5EF4E0、0xa8db30 4 写点）、#1082 deepseek-v4.1-flash/audit R293-C-AUDIT 交付 C_AUDIT.md。
- FACT_INDEX 升 V651→V652（556658 B / sha a4a37190），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 a4a37190/556658/V652、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 296395a0）、gate_runner exit 0（G1/G2/G3 全 ok）。
- 未取得：① GameType 0..5 逐值业务名；② 0x67FD60 第二条载入路径的调用者；③ 序列化器两条写出分支（0x682B80 vs 0x682A90）的选择条件。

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

## R291（2026-12-02）· GameMode 整数闭环：单例 +0x04 与 MGM 容器 7 槽／RTTI 订正
- 问题与判据：承接 R294 单例 GameType=+0x00，追问 [MultiPlayer] GameMode 落点。E1 落对象 +0x04 且由 DynamicVectorClass<MultiplayerGameMode> 消费 vs E2 仅 INI 参数；判据为 push 0x83efd0/0x82642c 后整数读写入 [ebp+4] 且 ebp=ecx=this。两条命中 E1。
- 字面量闭包：0x83efd0 引用 6 处全 push（0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b）；反控 0x83efd1 / 0x83efcf = 0；call 相对位移 0x43b09d / 0x5ca3fd 排除。
- 落点链：0x6980cc mov ebp,ecx；0x698413/0x698418 压 GameMode/MultiPlayer；0x69840b push 1 缺省；0x698422 call 0x5276d0；0x698429 call 0x5d5f30；0x698430/0x69843a mov [ebp+4],eax = 单例 +0x04（新偏移）。A 卡「栈上临时」表述由主会话 objdump 真字节订正。
- RTTI 订正：vtable 0x7eed20 的 -1 槽 0x7eed1c = 0x806f28 是 CHD 指针（非 COL）；真 CHD 0x806f18 = [0,0,2,0x806f08]，BCA 两项为 DynamicVectorClass<MultiplayerGameMode> / VectorClass<MultiplayerGameMode>；真 COL 0x806f28 = [0,0,0,0x8307f0,0x806f18]。
- 虚表 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；0x806f58 是下一张表 COL；反控 0x7ee390 = VectorClass<PAUNodeNameType>。0x5d5f30 调用者 16 / 0x5d5e10 调用者 15。
- 字段 +0x28 读侧闭合（cmp [eax+0x28],ecx；0x697f10 回写 GameMode INI），但静态 INI→+0x28 写桥不足，明确记为未取得。
- 子代理：#1092 hy4flash-free/exec R291-A-GAMEMODE-LIT（A_REPORT.md 13/0）、#1093 hy4flash-free/exec R291-B-MGM-VTABLE（B_REPORT.md 14/0）、#1094 deepseek-v4.1-flash/audit R291-C-AUDIT（回收中，结论以主会话复算为准）。
- 证据 _r291/EVIDENCE_R291B.md；objdump 三窗口合计 190 字节；未开 detail、无孤儿进程；三闸门收口前 exit 0。

- 同轮审计补订（#1094，35 轮 / 21.88 分 / [OVERTIME]，截断于命题 3）：撤回「vtable[-1]=CHD 指针」与「GameMode 整数直接落 +0x04」两处措辞。复算确认 0x806f28 是标准 COL（+0xc TD 0x8307f0、+0x10 CHD 0x806f18）、0x7eed1c 指向该 COL；0x698430/0x69843a 存的是 0x5d5f30/0x5d5e10 查得的 MultiplayerGameMode*，整数只作查找键（0xa8b23c 174 引用 / 140 处 mov ecx / 34+33 处读 [ecx]；四个 0x6980c0 调用点均先 mov ecx,0xa8b238）。净结论：单例 +0x04 = GameMode 查表指针，E1 修正版成立、E2 排除；虚表 7 槽与下一表 COL 0x806f58 边界不变。审计结论 1-3 条由主会话逐条复算采纳，4-7 条因截断未交付。
## R295（2026-12-02）· MultiplayerGameMode +0x28 可证写站点 0（非栈写 367 为未定型上界）+ GameMode 五宿主不同源（仅 0x697f10 有查表链）+ 审计 #1098
- 开局问题：+0x28 有无可证静态写站点？另五处 GameMode 字面量宿主是否走同一单例/查表链？判据为写类助记符加元素指针可证、宿主四列取证（函数边界/ecx 来源/查表链/调用者）。
- A 卡 #1096 hy4flash-free/exec 30/80 轮：cardA.py/cardA.txt；全语料 +0x28 写类 2385（非栈 367）、读源 3628、cmp 97、lea 1203；0x5d5f30/0x5d5e10 体内写 0；容器 0xabfda0 Items 0xabfda4/Count 0xabfdb0/Capacity 0xabfdb4，82 处写全落 header、7 槽操作函数体非栈 +0x28 写 0；16 调用者 ecx 最近来源 [0xa8b250]=5/[0xa8b23c]=0/其它=11；裁决 H2（无可证写站点，不断言必然无写）。
- B 卡 #1097 hy4flash-free/exec 27/80 轮：cardB.py/cardB.txt；五宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源；仅 0x697f10 有 call 0x5d5e10 且 ecx 来自外部 ebx=[esp+0x1c]；0x6991b1 走 0x6991bb ecx=0x8870c0 + 0x6991c0 call 0x5275c0 不经查表；裁决 H2。
- 主会话复算：#1096/#1097 核心断言 22/22 PASS；字节 394828/8b4028/8b4604/8b4828/b9c0708800/e8fbe3e8ff；GameMode 字面量 6、反控 0；call 0x5d5f30=16、0x5d5e10=15；insn.tsv 3677ef4c，gamemd.exe 73201cc0。证据 _r295/EVIDENCE_R295.md。审计 #1098 deepseek/audit 回收中，结论以主会话复算为准。
- 四件套与归档：R14_COMMON 2.365（CR 1081）、台账 §1418（CR 337）、LEAD_LOCK VV（CR 137）、看板本轮（CR 0）；开BOARD_ARCHIVE 追加最早两段（R288/R289，37 行），看板 265→228，归档 CR 2952 未变；四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 下轮待办：继续静态本体——① 对 367 条非栈 +0x28 写按调用图/对象工厂缩小类型归属，优先查 0xabfda0 容器元素构造路径与 7 槽函数直接调用者；② 五宿主语义类名从 RTTI/字面量旁证定名；③ 次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；④ 台账 F24/F29 正文精度跨家族审计。禁止元审计待办。

## R296 (2026-12-02) · 静态本体：367 条 +0x28 非栈写仍无类型归属，五宿主部分定名

#1100 hy4flash-free/exec 16/80 轮 H2，#1101 hy4flash-free/exec 11/80 轮 H1（降级表述），#1102 deepseek/audit 27/50 轮 [OVERTIME] 交付，复算采纳 6/35 单位订正、16 条缩放变址订正与 1+1 假阳性订正。主会话双卡复算 2385/367/2018；CCFileClass 六槽为 vfuncs 归属而非逐槽函数名。证据 _r296/EVIDENCE_R296.md。

## R297 (2026-12-02) · 静态本体：0xabfda0 元素构造链首次定位，+0x28 写站点仍为 0

#1104 hy4flash-free/exec 33/80 轮 [OVERTIME]，#1105 hy4flash-free/exec 35/80 轮，#1106 deepseek/audit 后台回收中。首次静态证明容器元素构造链：0x5d79d0 间接 call → 0x5d7b4d mov [eax],edx → 0x5d7c10 mov [eax+esi*4+4],edx → 0x5d7c14 inc Count，对象初始化 0x5d86d0 写 vtable 0x7eed40 + Items/Count/Capacity + allocator thunk；45 处容器头写。但 +0x28 仍只有读/比较，写站点 0，裁决 H2_by_strict_criterion。七槽函数直接调用者 0、无唯一语义，H2。主会话复算 98/6/0/0、虚表全槽、链指令原文全 PASS；insn.tsv 3677ef4c，gamemd.exe 73201cc0。证据 _r297/EVIDENCE_R297.md。

## R298 (2026-12-02) · 静态本体：call [edx+4] 来源 H2 与 slot1 定名 operator==

卡1108 hy4flash-free/exec 14/80 轮、卡1109 hy4flash-free/exec 14/80 轮均无 OVERTIME，卡1110 deepseek/audit 回收中。0x5d79d0 的 edx 静态不可收敛到唯一虚表对象，[edx+4] 不可解析为唯一函数（已排除函数内虚表直赋 edx，函数内 mov edi,0x7eed20 与 edx 不同源）。虚表 0x7eed20 slot1 0x5d8550 定名为 DynamicVectorClass 相等比较 operator==（ret 4，两 ret 出口，无 call/无 +0x28/无 allocator 命中），R297 以来七槽首次确定函数体语义，独立排除 slot1 是元素工厂。主会话复算语料 3677ef4c/exe 73201cc0/sym 4446f4f6，PE 小窗口逐条一致，订正 edx 写口径 18、函数边界 0x5d7590/472、B 卡首 ret 漏 false 分支，均不影响裁决。证据 _r291/r291b/EVIDENCE_R291B.md。未取得：+0x28 写站点、间接调用目标、31 调用者子系统名。

补订：卡1110 deepseek/audit 20/50 轮 [OVERTIME] P6 截断，主会话复算采纳四点（A卡T5指标口径、T3栈槽链假失败可补证、B卡边界31条、LCS为固定序言样板），H2 与 operator== 裁决不变；证据 _r291/r291b/EVIDENCE_R291B.md 已补订。
## R292 (2026-12-02) · 静态本体：0x7b5230 构造路径排除；slot2 深拷贝赋值 / slot0 初始化重置定名

卡1112 hy4flash-free/exec 23/80 轮 H2（call [edx+4] 目标不可收敛，+0x28 写站点仍 0），卡1113 hy4flash-free/exec 22/80 轮（slot2 H1 字面/语义深拷贝，slot0 H3 主证据但 Capacity 未写），卡1114 deepseek/audit 回收中。0x7b5230 是字符串构造例程，108 条中 imm 内存写 4 条全为 0、虚表写 0；0xabfda0 29 条引用、+0x28 写 0。slot2 0x5d8730 73 条含 2 allocator call 与 1 间接 call [edx+0xc]，slot0 0x5d8900 24 条写 vtable 0x7eed40 与 Items/Count/flag 清零、Capacity 未写。三槽直接调用者均 0。主会话复算 sha 3677ef4c/73201cc0/4446f4f6，PE 小窗口逐字节一致，未开整段 detail。证据 _r292/slot_semantics/EVIDENCE_R292.md。

补订：卡1114 deepseek/audit 18 轮 [OVERTIME]，主会话复算采纳 +0x28 写口径订正：0x5d58ec fstp qword ptr [0xabfdc8] 是绝对地址 0xabfda0+0x28 的真实标量写（qword 覆盖 +0x2c），卡1112 字面 +0x28 写 0 结论过窄；Q2 降级 INCONCLUSIVE，指针型 +0x28 写仍 0，Q1 与 slot2/slot0 定名不变。
## R293 (2026-12-02) · 静态本体：虚表 slot3/5/6/4 正向定名；0xabfda0 +0x28 标量化裁决

卡1116 hy4flash-free/exec 16/80 轮 +0x28 H2（写站点唯一 0x5d58ec fstp，无指针写），卡1117 hy4flash-free/exec 18/80 轮 slot3/5/6/4 定名，卡1118 deepseek/audit result 回传 killed、报告文件落盘。slot3 0x5d8110 清空/释放式 reset（19 条、1 allocator call、写 +4/+8/+0xd/+0x10），slot5 0x5d8140 地址转下标（非 size getter），slot6 0x5d8160 operator[]，slot4 0x5d87e0 find/index-of。四槽直接 call 0。0xabfdc8 字面 2 命中（写 fstp 唯一），叶子函数 0x5d58e0 做 ÷60（0x7eed08=60.0），审计降级 H1 为未发现、+0xc 为 unknown-byte。主会话复算 29+12 项 PASS，语料 sha 3677ef4c/exe 73201cc0，未开整段 detail。证据 _r293/EVIDENCE_R293.md。


## R291D (2026-12-02) · 静态本体：0xabfda0 +0x28 全函数体复检仍无指针写；RTTI COL 归属链 PE 字节层不闭合

卡1120 hy4flash-free/exec 15/80 轮、卡1121 hy4flash-free/exec 17/80 轮均无 OVERTIME；卡1122 deepseek/audit 回收中。10 处基址载入的完整函数体内 [reg+0x28] 写 0；0x5d58ec 为绝对地址 fstp qword 速率换算写、非对象成员。0x806f28 起 20 字节首 dword 为 0 非标准 COL，0x8307f0 指向 DynamicVectorClass<MultiplayerGameMode> 名字串；标准 COL 0x806ef0 与 -1 槽目标无 PE 字节链接。主会话独立复算 28/28 PASS，正控/反控全过，未开整段 detail。证据 _r291/r291d/EVIDENCE_R291D.md。

## R291D 补订 (2026-12-02) · 卡1122 审计截断于 P4，主会话复算 20/20 PASS：采纳读计数订正，驳回 P6 推翻

卡1122 deepseek 19 轮 [OVERTIME 14.98 分] P5..P8 未交付。源侧 +0x28 读漏计 12（0/1/1/1/9/0），T4 硬编码 NO 作废；ctor 最大 +0x14、对象 0x18、+0x28 越界 0x10 加固 H2。审计称 0x806f28 是标准 COL，实测 sig=0/pTD 在 +0xC 驳回；标准 COL 0x806ef0 无到虚表链接。H2 不变。证据 _r291/r291d/audit_adjudication.txt。


## R291E · 第 291 轮（静态本体）

- 派卡：1124 hy4flash-free/exec 55/80 轮 call edx+4 收敛性（H2 有界六元目标集：0x5d7590 入参 edx 经栈槽 -0xb0，6 调用者虚表常量解析 6 个 slot+4 .text 目标，ff5204 全语料 187 处）；1125 hy4flash-free/exec 34/80 轮 RTTI COL 结构链（0x806f28 sig=0/+C=0x8307f0，0x10 步长六节点，三条指针边，无操作数级代码引用，INCONCLUSIVE，正控失败）。
- 主会话独立复算：exe/tsv sha 一致、6/6 slot+4 重算、187 次调用计数与唯一地址、节点字段/引用/指针边全 PASS；证据 _r291/r291e/EVIDENCE_R291E.md（76 行/CR0/反引号0）。未开整段 detail，无孤儿。
- 四件套：R14 §2.373 / 台账 §1426 / LEAD_LOCK AAE / 看板 R291E；CR 1081/337/137/0 全绿。

## R291E 审计后补订（card1126 落盘）

- 审计卡1126 result cancelled（0 轮，35.12 分，OVERTIME），但 audit.txt 于 15:16 落盘；主会话独立复算 P1..P8：P5/P7 原述撤回、P8 证据强度上调、P3 地址笔误修正。
- 订正：0x806f38 是 COL 0x806f28 的 +0x10 pCHD 字段（非独立节点），间隔 0x18/0x10×4；dword[0x806f28+0x10]=0x806f18、dword[0x806f58+0x10]=0x806f48；vtable 0x7eed20 [-1] 槽 0x7eed1c=0x806f28；pTD 0x8307f0 内联名 .?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@；结构已确证 MSVC RTTI，运行时比较静态不可判定。
- 四件套订正条目：R14 §2.374 / 台账 §1427 / LEAD_LOCK AAF / 看板本条；CR 1081/337/137/0 保持，证据 _r291/r291e/EVIDENCE_R291E.md（89 行/CR0/反引号0）。

## R291（2026-12-02）· 六 Initializer 虚表 RTTI 归属与六种游戏模式工厂闭合
- 问题与判据：承 0x5d79d0 的六元目标集，H1 为六种 MultiplayerGameMode Initializer 的同签名 Create 工厂，H2 为无关类；判据为 RTTI 链闭合、symbols.json 三重一致、六目标同构且构造函数安装对应模式虚表。H1 命中。
- RTTI 链：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 依次属 Initializer<MultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative>，pTD 0x830b40/0x830af8/0x830ab0/0x830a68/0x830a28/0x830b88。
- 工厂：六目标 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 同构 push size/new 0x7c8e17/六参/构造/ret 0x18，前五 size 0x40、末 0x344；六构造函数分别安装 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424/0x7ee27c 游戏模式对象虚表。
- 控制：虚表常量引用点 0x5d7d45..0x5d7e1c 在六个 call 0x5d7590 前 0x15；ff5204 全语料 187；0x5d8110 排除；pTD 操作数 0 次不等于运行时不用。
- 子代理：卡 1128/1129 hy4flash-free/exec 12/15 轮无 OVERTIME；主会话复算 37/37 + 6/6；证据 _r291/r291f/EVIDENCE_R291F.md；未开整段 detail，无孤儿进程。
- 未取得：六参数 C++ 类型、运行时选择逻辑、typeid/dynamic_cast 比较点。

## R291G 静态本体：+0x28 沿共享基类闭合 + 六工厂非互斥裁决
- 六构造函数体内对象基址 +0x28 写 0 条；各调用共享基类 0x5d5b60，后者 0x5d5bba mov dword ptr [esi+0x28], edx（字节 895628，PE 偏移 0x1d5bba 原始 895628e8ceea）是唯一对象写，edx 来自入口 +0x10 参数。
- 六工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 至六构造函数路由 6/6；构造函数内 H1 排除。
- 0x5d7ce0 六调用 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36 与六虚表常量写点 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c 对齐；call 区条件跳 0、间接跳 0、跳表 0，互斥开关排除，直线顺序初始化成立。
- 正控锚点 6/6、路由 6/6、detail/TSV 120/120；反控错位 dword、错误起点 5 常量、外部窗口 0 跳表通过。
- 卡 1132 实跑 22/80 轮、卡 1133 实跑 13/80 轮，wait 相对 1 分预算下限有 OVERTIME 提示但相对 80 轮未超时。主会话复算 lead_recalc.txt，证据 _r291/r291g/EVIDENCE_R291G.md。
- 未取得：参数 C++ 类型、运行期值、0xabfd70 与 0xabfdb0 设置方、最终消费模式、typeid/dynamic_cast 点。
## R291H（2026-12-02）· 七构造路径 + 共享基类 +0x28 入口参数栈深 + 0xabfd70/0xabfdb0 自写自读
- 开局问题：工厂第 4 栈参数来源与两全局写入方；判据为工厂体内直接调用、栈深推算、全文本引用与错位地址。
- 卡面前提证伪：六工厂体内直接 call 0x5d5b60 为 0；全库 7 条全在构造体内：0x5c0df3/0x5c6173/0x5ca653/0x5cb3c3/0x5c5d03/0x5c1494/0x5c9403；第 7 构造 0x5c9403 装虚表 0x7ee5f4（RTTI 未核验）。
- +0x28 源链：0x5d5bba mov [esi+0x28],edx；0x5d5bad mov edx,[esp+0x94]；按 sub esp,0x6c + 4 保存寄存器 + 1 push 栈深推算为入口 +0x10（第 4 栈参数）；原始 7 字节 895628e8ceea1d。七构造该参数均为入口实参，无栈局部/全局/常量，C++ 类型未定。
- 全局：0xabfd70 33 引用（17 写）、0xabfdb0 29 引用（17 写或增），错位 0xabfd71/0xabfdb1 零命中；0x5d7ce0 自写 0x5d7cfd 自读 0x5d7d1a，H1 成立；订正 0xabfdb0 为标量计数（0x5d7c14 inc dword ptr），元素数组来自 0x5d5ac0 对象 +4。
- 子代理：卡 1136/1137 hy4flash-free/exec 实跑 19/18 轮交付 cardA.py/cardA.txt（438 行）与 cardB.py/cardB.txt（397 行）；主会话 lead_recalc.py 62/62 PASS。证据 _r291/r291h/EVIDENCE_R291H.md。
- 未取得：第 7 构造 RTTI 归属、第 4 参数 C++ 类型、运行期值、0xabfd70 其余写入方语义。
## R291I（2026-12-02）· 第7构造虚表 0x7ee5f4 的 RTTI 归属与工厂来源
- 开局问题：0x5c93e0 所装虚表 0x7ee5f4 是否第七 Initializer，工厂来源为何；判据为 vftable-4/COL/pTD 名串与 PE/JSON 三源一致。
- RTTI：vftable[-1]=0x8063f8，COL+0xc=0x82fce8，pTD+0xc=Megawealth@@；symbols.json 单类命中 Megawealth，bases=[Megawealth, MultiplayerGameMode]，vfunc_count=52，前7槽与 PE 逐字一致；六 Initializer 均为 Initializer 名串且 vfunc_count=2。裁决 H2：0x7ee5f4 属 Megawealth，非第七 Initializer。
- 字节订正：0x5c9403 是 call 0x5d5b60，0x5c9408 mov [esi],0x7ee5f4 才安装虚表；同虚表另在 0x5c9420/0x5c9443 安装；错位 0x7ee5f5 引用为 0。
- 工厂：三路扫描对 0x5c93e0 直接 call 为 0，六 Initializer 工厂 push 0x40×5+0x344/call 0x7c8e17/ret 0x18 同构，0x5c93e0 无同构工厂（H2）；slot0 0x5c9440 静态直接 call 为 0，运行期落点不可静态判定。
- 子代理：卡 1140/1141 hy4flash-free/exec 实跑 17/35 轮交付 cardA/B；卡 1142 deepseek/audit 超 11 分无 audit.txt，按精确 PID 终止，未交付。主会话 lead_recalc.py 30/30 PASS。证据 _r291/r291i/EVIDENCE_R291I.md。
- 未取得：调用方对象类型/new size、运行期虚调用落点、0x5c9420/0x5c9443 所属函数、第4参数 C++ 类型与运行期值。


## R291J（2026-12-02）· Megawealth 构造/析构三件套闭合 + 两处窗口越界订正
- 问题与判据：承 R291I，0x5c9420/0x5c9443 是否属构造/析构三件套。0x5c9443 在 call 0x5d5d20 + delete 标志 + ret 4 函数体、0x5c9420 写虚表后 jmp 0x5d5d20、slot0=0x5c9440 三判据字节全中，H1 成立。
- 字节：0x5c9403 call 0x5d5b60 → 0x5c9408 装 0x7ee5f4 → ret 0x18；0x5c9420 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（位移实算）；0x5c9440 函数体 12 条，0x5c9461 c2 04 00 ret 4，0x5c9456 call operator delete。
- 引用闭包：slot0 JSON/PE 一致、三路直接 call 0；0x5d5d20 共 13 引用（6 jmp + 7 call）全复算；错位地址引用全 0。cardB 前五槽独立检验支持 slot0 唯一虚析构、六 Initializer 对照不重审。
- 审计订正：task 1146 deepseek 26 轮 [OVERTIME 10.42min vs 8min]，38 PASS/4 FAIL/3 UNDETERMINED；cardA 41 条函数体与 cardB slot1/2 ret 4 均为定长窗口越界，主会话 9/9 复算订正。0x5c9420 语义降级为静态推断，不写运行时事实。
- 子代理：卡 1144/1145 hy4flash-free/exec 实跑 17/16 轮，交付 cardA 313 行 8/8 自测、cardB 274 行；主会话 lead_recalc.py 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。
- 未取得：调用方类型/new size、运行期虚调用落点、第4参数类型、其余 12 引用站点类族归属。

## R291K（2026-12-02）· 52 槽 census 逐字闭合 + 0x5c9420 静态不可达定性
- 问题与判据：52 槽终止符口径是否逐槽等于 JSON、0x5c9420 静态可达否；52 PE dword 全等、slot1/2 各 2 条、slot0 唯一 call 0x5d5d20、四路引用全 0 且对照 0x5d5d20=13。双 H1。
- census：52/52 逐字相等、唯一 52、错位 0x7ee5f5 全不等；slot0=12 条 ret 4、slot1/2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0；入口重叠 0（尾部共享 ret 为别名）；slot1 定长 43 条 vs 终止符 2 条差 41；988 类 vfuncs 13204 条，50/52 VA 共享，独占 0x5c9440/0x5c9430。
- stub：0x5c9420 四路引用全 0、错位全 0；审计三通道（任意对齐 E8/E9、0F 8x、thunk 入口 dword）主会话复算亦全 0。c701f4e57e00e9 jmp 0x5d5d20 位移实算；0x5c9411 ret 0x18 后 12 nop。静态不可达不等于运行时不可达，禁止升格为运行时事实。
- 子代理：卡 1148/1149 hy4flash-free/exec 实跑 25/22 轮，交付 cardA 288/172 行 20/20、cardB 375/244 行 24/24；卡 1150 deepseek/audit 15 轮 audit.txt 163 行 12/12 PASS；主会话 lead_recalc.py 42/42 PASS，无 OVERTIME。
- 口径注记：naive_consecutive_order_overlap 9（卡/审计）vs 12（主会话 body-end 口径），vtable 槽序非地址单调，仅诊断不影响判定。
- 未取得：动态可达性须 win-main；构造 0x5c93e0 调用方/new size；0x5d5d20 其余 12 站点类族分组；次优先门禁与台账项。

## R291L（2026-12-02）· 0x5d5d20 十三站类族闭合（六对 + 一向量循环）+ 0x5c93e0 静态调用方不可恢复
- 问题与判据：13 站是否六 Initializer 加 Megawealth 成对、0x5c93e0 静态调用方与尺寸可否恢复；逐站虚表安装加形态分类、四通道零命中。结论 H0 与 H1。
- 六对：MultiplayerBattle 0x7ee184 0x5c0e16/0x5c0fe9；FreeForAll 0x7ee424 0x5c5d26/0x5c5e49；MultiplayerManBattle 0x7ee50c 0x5c6196/0x5c61a9；Megawealth 0x7ee5f4 0x5c9426/0x5c9449；MultiplayerSiege 0x7ee6fc 0x5ca676/0x5cabd9；UnholyAlliance 0x7ee814 0x5cb3e6/0x5cb549。每对 jmp stub 加标量虚析构。
- 第 13 站 0x5c179a 在函数 0x5c163f 至 0x5c17a2 向量循环，邻近 0x7ee3b0/0x7e4db8/0x7ee390 属 VectorClass 三族，call 前写 [edi+0x58],0x7ee390，非 Initializer 对。错位反控全 0。
- 0x5c93e0 四通道全零、错位全零、敏感性对照成立；函数体 20 条唯一 call 0x5d5b60、装 0x7ee5f4、ret 0x18、无分配尺寸。静态不可恢复，须 win-main，禁止升格。
- 子代理：卡 1151 task 1152 hy4 实跑 12 轮、卡 1152 task 1153 hy4 实跑 6 轮、卡 1153 task 1154 deepseek 审计卡 1154 未交付、主会话 12/12 替代；主会话 lead_recalc.py 29/29 PASS。
- 未取得：运行期对象分配点、第 4 参数 C++ 类型、0x5c179a 向量元素类型、动态条目须 win-main；次优先门禁与台账业务项。

## R291M（2026-12-02）· 第 13 站惯用法唯一性 + 三虚表 VectorClass 族归属
- 两问：0x5c179a 是否可复用 VectorClass 析构惯用法、0x7ee390/0x7ee3b0/0x7e4db8 是否同族；判据为前置安装形态加循环归属、JSON 类加 PE 槽逐字比对。结论 H0 与 H1。
- 七直接 call 中六标量虚析构用 mov [esi],IMM 紧邻安装，唯一 0x5c179a 在前 37 字节 0x5c1775 写 mov [edi+0x58],0x7ee390，位于 MPCooperative 析构循环 0x5c163f 至 0x5c17a2 出口后，无标量析构尾。错位反控 0。
- 三虚表分别属 VectorClass of PAUNodeNameType、CoopCampaignClass、H，各 7 槽 PE 全等、RTTI 一致、无目标槽命中；404 VectorClass 类、395 个 7 槽。同族虚表但不同调用点惯用法。
- 子代理：卡 1157 task 1160 hy4 实跑 31 轮 22/28（FAIL 为 H0 自检否证）、卡 1158 task 1161 hy4 实跑 8 轮 32/32、卡 1159 task 1162 deepseek/audit 130 行 8 PASS/3 FAIL；审计 FAIL 经主会话复算成立并订正，主会话 48/48 PASS。
- 未取得：运行期对象分配点、容器来源与元素数量、三虚表运行期实例、0x5c93e0 动态落点须 win-main；次优先门禁与台账业务项。

## R291N（2026-12-02）· 0x5d5d20 七站点类族映射 + 共享析构尾代码定性
- 两问：七直接 call 是否七函数七虚表七类一一对应、0x5d5d20 是否隐藏虚槽或共享尾代码；判据为 ret 边界安装加三通道零命中。结论 H1 与 H0。
- 七站点 0x5c0fe9/0x5c5e49/0x5c61a9/0x5c9449/0x5cabd9/0x5cb549/0x5c179a 分别映射六个 MultiplayerGameMode 派生类与 VectorClass of CoopCampaignClass，七函数七虚表七类全异每类一 call；另六 jmp。反控八错位全 0。
- 13204 vfunc、954 PE 虚表槽、七类三层 RTTI 基类链均无 005D5D20；函数体 55 指令、3 间接 call、首装 0x7eed60 后遍历元素调虚析构，为共享尾代码。0x7eed60 措辞纠正为 vtable_va 一项而非 vfunc。
- 子代理：卡 task 1161 hy4 实跑 6 轮 24/24 H1、task 1162 hy4 实跑 11 轮 22/22 H0、task 1163 deepseek 审计 13.28 分 OVERTIME 11 PASS/1 FAIL；唯一 FAIL cardB.py 反引号已备份修复。主会话 22/22 PASS。
- 未取得：运行期对象分配点、工厂链、VectorClass 元素实例、六 jmp stub 上下文须 win-main；次优先门禁与台账业务项。

## R291O（2026-12-02）· 共享析构尾字段归属 + 三安装路径
- 两问：0x5d5d20 遍历何对象集合、三处 0x7eed60 安装是否同链；判据为字段字节、虚表 JSON/PE、函数边界与安装后签名。
- 字段：+0xc/+0x18 为 vector-like 指针数组与计数，逐元素调 slot0；+8 子对象调 slot3 后重装 0x7eee54=VectorClass<MultiplayerTeam *>；+0x38 属 CCINIClass，0x7e1af4 JSON 精确命名，安装 0x5d5c23/0x5d6826。
- 三路径：0x7eed60 安装 0x5d5be1/0x5d5d29/0x5d7f26，三函数签名两两不同；0x5d5d20 13 引用 7 call/6 jmp；共享上游静态不可判。
- 订正：cardA C5/+8 计数与 cardB 0x7edf60 负控误报经审计与主会话复算订正；cardA.py 反引号已备份修复。卡 task 1165/1166/1167 实跑 14/25/28 轮，两执行卡与审计卡均 OVERTIME；主会话 42/42 PASS。证据 _r291/r291o/EVIDENCE_R291O.md。
- 未取得：元素类型/运行期实例、分配点/new size、动态落点须 win-main；次优先门禁与台账业务项。
## R291P（2026-12-02）· CCINIClass +0x38 两路径 + +8 VectorClass 字段实证
- 两问：+0x38 两安装是否同路径、+8 子对象 slot3 落点能否静态固定；判据为函数边界/入口引用/调用目标/字段写序列与 vtable 构造安装/调用重装先后。
- 两路径：0x5d5c23 属 0x5d5b60..0x5d5d1d 构造路径（7 入口/17 调用），0x5d6826 属 0x5d67b0..0x5d688d 条件惰性路径（2 入口/8 调用）；0x7c8e17 有 2832 条 call。
- +8：构造装 0x7eee34 slot3=0x5d80b0，0x5d5d56 间接 slot3 调用早于 0x5d5d89 重装 0x7eee54 slot3=0x5d83e0，落点动态不可固定；0x7eee54 store 4 处，0x5c0e50/0x5d7f20 直接分支 0。
- 订正：审计 D1 动态落点断言与 L1 最近 ret 0x5d67a2 经主会话复算成立并订正；task 1169/1170 hy4flash-free 实跑 51/31 轮、task 1171 deepseek 实跑 43 轮均 OVERTIME；主会话 37/37 PASS。证据 _r291/r291p/EVIDENCE_R291P.md。
- 未取得：运行期分配点、new size、对象实例、动态落点须 win-main；次优先门禁与台账业务项。


## R292P（2026-12-02）· +0x38 写站点订正 + 0x7c8e17 分配器包装与 cdecl 实参清理
- 两问：+0x38 两 vptr 安装之外写站点与惰性判空上游、0x7c8e17 边界与实参约定能否静态分 cdecl/stdcall。判据为区间内 [reg+0x38] 存储、call/jmp 双证、最近 ret、callee ret 形态与调用点栈调整。
- 订正：0x5d5c23/0x5d6826 是 mov [reg],0x7e1af4 vptr slot0 安装非 +0x38 存储；真 +0x38 写四站点 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839。构造 7 调用方、惰性 2 调用方双证；惰性门控 0x5d67b7 xor ebx,ebx → 0x5d67bd cmp [edi+0x38],ebx → 0x5d67c0 jne 0x5d6885。
- 0x7c8e17 六指令 6a01ff742408e8200600005959c3 转调 0x7c9442（堆分配包装含 0x7c946e/0x7d06e8）；两调用点 callee 裸 ret + caller add esp,4 ⇒ 单次实参 cdecl caller-clean；完整栈平衡静态不可闭合。push 0x58 后 6 内 call 共 11 对含 0x5d67c9；0x7c8e18/0x7e1af5 错址 0。
- 子代理：task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME 8 CONFIRMED/2 PARTIAL/0 REFUTED。审计两条 PARTIAL 与 cardB E5 imm32 误报 0 经主会话复算成立并订正（cardB 重跑 32/32 PASS）。主会话 72 项全 PASS。开局看板 262 行先归档 R289/R290 两段至 BOARD_ARCHIVE，降至 228 行，CR 0/2952 保持。证据 _r292/r292p/EVIDENCE_R292P.md。
- 未取得：0x58 运行期值/分配地址/源码类名须 win-main；次优先门禁 C16b unpinned 10 节重钉（check_disc exit 1 历史欠账）、C11/C7；台账 F24/F29/F23/F35。

## R293P（2026-12-02）· 0x7c8e17 调用点形态全表 + 0x7c9442 分配链边界
- 两问：2832 调用点静态实参形态与分配链边界；判据为 TSV/PE 双证、8 指令窗口与最近 ret。
- 精确 call 双证 2832；imm8=1062/imm32=544/register=1143/none=83；11 push 0x58 全恢复但紧邻仅 10，0x48be97 隔 mov；0x5d5bd9 距 call 9 条指令，全表 6a58=12。
- 四边界 0x7c8e24/0x7c946d/0x7c94bb/0x7d06ff；0x7c946a 非边界；0x7c9442 拒绝 0xffffffe1..0xffffffff，eax 零且 flag 非零才回退 0x7d06e8。
- 子代理 1177/1178 实跑 20/14 轮无 OVERTIME，1179 审计失败 OVERTIME，1180 重派 38 轮成功标 OVERTIME；审计 14 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 44+13 PASS/0 FAIL。
- 未取得：其余 2821 调用点语义、运行期 size/分配地址/间接落点须 win-main；门禁 C16b unpinned 11 节、C11/C7；台账 F24/F29/F23/F35。
