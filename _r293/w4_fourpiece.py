import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def backup(path,tag):
    src=open(path,'rb').read(); old=sha(path)
    b=os.path.join(BASE,os.path.basename(path)+'.'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    return old,src

def append(path,tag,text,cr_expect,trailing_nl=True):
    old,src=backup(path,tag)
    assert src.count(b'\r')==cr_expect,(path,src.count(b'\r'),cr_expect)
    t=src.decode('utf-8')
    if not t.endswith('\n'): t+='\n'
    t+=text
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read()
    assert back.count(b'\r')==cr_expect,(back.count(b'\r'),cr_expect)
    assert back.count(b'\n')>src.count(b'\n')
    print("%-58s %s -> %s  CR=%d LF=%d->%d bytes %d->%d"%(
        os.path.basename(path),old[:8],sha(path)[:8],back.count(b'\r'),
        src.count(b'\n'),back.count(b'\n'),len(src),len(back)))

COMMON=(
"\n## 2.361 【R293，2026-12-02】0xa8b238 定名：不是「Init.CPP 阶段状态量」，是存档属性 GameType（+0x3F0 双向等价）\n\n"
"**A 结论（推翻 R292 的 F60 归属表述，F60 事实本体保留为「初始化缺省/分支选择」）.** 全局 dword 0xa8b238 的真源是 MS 结构化存储属性集里的 **GameType** 属性，载体是存档对象字段 **+0x3F0**。三条独立链：\n\n"
"1. **属性名表 0x83D658**：13 个 (id, wchar_t*) 对，逐项解出 —— id 0x2 Scenario Description(0x83D7F8) / 0x3 Player House(0x83D7DC) / 0x9 Version(0x83D7CC) / 0x10 Internal Version(0x83D7A8) / 0xc Start Time(0x83D790) / 0xd Last Save Time(0x83D770) / 0xa Play Time(0x83D75C) / 0x12 Executable Name(0x83D73C) / 0x4 Player Name(0x83D724) / 0x8 Player Name2(0x83D708) / 0x64 Scenario Number(0x83D6E8) / 0x65 Campaign(0x83D6D4) / 0x66 **GameType**(0x83D6C0)。表尾 0x83D6C0 正是字符串区起点（表 13×8=104 字节，0x83D658+104=0x83D6C0，整数级吻合）。查找器 0x683000 = 线性扫描：0x683002 mov eax,0x83D658 / 0x683007 cmp dword [eax],ecx / 0x683009 je / 0x68300B add eax,8 / 0x68300E inc edx / 0x68300F cmp eax,0x83D6C0 / 0x683014 jl / 0x683016 xor eax,eax（未命中返回 0）/ 0x683019 mov eax,[edx*8+0x83D65C]（取 nameptr）。\n\n"
"2. **载入器 0x681840 把 id 映射到对象字段**（同一函数内三组平行证据）：id 0x64 → [ebx+0x18C]（0x681AF8 lea ecx / 0x681AFF push 0x64 / 0x681B04 call 0x682570）；id 0x65 → [ebx+0x188]（0x681B34 lea edx / 0x681B3B push 0x65 / 0x681B40 call 0x682570）；id 0x66 → **[ebx+0x3F0]**（0x681B70 lea edx / 0x681B77 push 0x66 / 0x681B7C call 0x682570；另一条变长路径 0x682103 lea edx / 0x68210C push 0x66 / 0x68210F call 0x6824B0）。其余 id 0xc/0xd/0xa → +0x3D8/+0x3E8/+0x3E0 走 0x682D30，id 0x10/0x12 走 0x682570/0x6822F0/0x682150 写栈缓冲。\n\n"
"3. **0x682570 经 edi 间接写目标（R293 关键漏判点）**：函数体 0x682570..0x682638，0x682579 mov edi,[esp+0x2C]（第 3 参数 = 目标指针）、0x68258A `mov dword ptr [edi],0` 预置、0x68259A call [ecx+0x10]（IPropertyStorage 元数据）、0x6825F4 call [ecx+0xC]（Read）、0x682621 `mov dword ptr [edi],edx` 把读回值写进目标。⇒ 载入器确实把存储里的 GameType 写进对象 +0x3F0，不是「只读不写」。\n\n"
"**B 往返闭环（LOADING GAME → SAVING GAME）.**\n"
"- 载入 0x67E440：0x67E461 call 0x680FF0（构造，0x681009 `mov DWORD PTR [eax+0x3F0],ecx` 且 ecx=0 清零）→ 0x67E4CA call 0x681840（载入，写回 +0x3F0）→ 0x67E4E3 call 0x6812D0（getter `mov eax,[ecx+0x3F0]`）→ 0x67E4E8 `mov [0xa8b238],eax`。顺序是**先清零、再载入、后读回**，所以 0x67E4E8 拿到的是存档值。\n"
"- 保存 0x67CEF0：0x67CFF8 `mov edx,[0xa8b238]` → 0x67D005 push edx → 0x67D006 call 0x6812C0（setter `mov [ecx+0x3F0],eax` / ret 4，全语料唯一调用点）。\n"
"- 序列化 0x6812E0（唯一调用者 0x67D055）：0x68158D `mov edx,[esi+0x3F0]` + 0x681598 push 0x66（走 0x682B80）；0x6817FB `mov edx,[esi+0x3F0]` + 0x681804 push 0x66（走 0x682A90）。⇒ 写出与读入同一 id、同一字段。\n\n"
"**C 推翻执行卡 A 的 L2.** A 报称 0x67E4E8 只是构造函数零填的读回（L2）；实测两处硬错：① A 未发现 0x682570 的 edi 间接写，因而把 id 0x66 → +0x3F0 判成「写栈缓冲」；② 执行顺序 0x67E4CA（载入）在 0x67E4E3（getter）之前，构造清零不可能是最终值。故 L1（存储读入值覆盖）成立。m11_adjudicate 15 PASS / 0 FAIL。\n\n"
"**D 类归属不作断言.** 全语料对 +0x3F0 的写共 5 处：0x6812C4（本类唯一）、0x6F2F7F、0x6F4393、0x6FF0F8、0x711DF8。后四处的宿主函数同样触及字段族 {+0x3D8,+0x3DC,+0x3E0,+0x3E4,+0x3EC,+0x3F0,+0x3F4,+0x3F5,+0x3F8,+0x3FC}，用「字段族重合」作判据无法把它们与本类区分（0x6F2B40 无块拷贝、有 2 个调用者，也不是拷贝构造）。⇒ 记录为「同族布局的更大对象」，不写成「别的类」。\n\n"
"**E 0x680FF0 构造函数真语义（objdump 校正 insn.tsv 失步）.** insn.tsv 在 0x680FF9 起把字节 c7 80 88 01 00 00 ff ff ff ff 解成 .byte/.byte/mov/add/.byte×3/dec...，与真指令错位。objdump 真值：0x680FF4 mov [eax],ecx / 0x680FF6 mov [eax+4],ecx / 0x680FF9 `mov DWORD PTR [eax+0x188],0xFFFFFFFF` / 0x681003 mov [eax+0x18C],ecx / 0x681009 mov [eax+0x3F0],ecx / word [eax+8] / word [eax+0x108] / byte [eax+0x190] / byte [eax+0x294] / byte [eax+0x2D4] / dword +0x3D8/+0x3DC/+0x3E0/+0x3E4/+0x3E8/+0x3EC，0x681050 ret。\n"
"全语料此类失步共 **15 段**（长度仅 2/3/4），累计 **37 行**；反控：30 个 mode 写站点、全部 0x3F0 引用、全部 0x83D6xx 引用**无一**落在失步区内。\n\n"
"**F 支持性旁证.** 0x43E174 `mov eax,[ebp+0x3F0]` / 0x43E17A test eax,eax / 0x43E17C je / 0x43E17E `fld [ebp+0x3EC]` ⇒ +0x3F0 以 0 作「无」判据，与 mode=0「空/未选」语义一致。0x559F9F（getter 的另一个调用者，位于 SUN.EXE 相关宿主 0x559F60）把 getter 结果写 [ebp+0x1B8]，同一函数 0x559F86 此前把 0x681140 结果写 [ebp+0x120]、0x559F99 把 0x681120 结果写 [ebp+0x1A8] ⇒ 三个属性成组落到该对象的相邻字段。\n\n"
"**G 未取得.** ① GameType 的 0..5 逐值业务名（静态只证「mode ≡ +0x3F0 ≡ GameType 属性」，证不了哪个数字对应哪种对局形态）；② 第二条载入路径 0x67FD60 内部 0x67FD84 call 0x681840 不写 mode，其调用者未定；③ 序列化器两条写出分支（0x68158x 走 0x682B80 vs 0x6817Fx 走 0x682A90）的选择条件未定。\n"
)

LEDGER=(
"\n## §1414 · R293 0xa8b238 定名 = 存档属性 GameType（属性名表 0x83D658 / 载入器 0x681840 / 0x682570 edi 间接写 / 载入-保存往返闭环），推翻执行卡 A 的 L2\n\n"
"**追问（本轮唯一主题）.** R292 已把 0xa8b238 的值集收到 {0..5} 并断言「Init.CPP 每局阶段状态量」，但没有回答「谁把它从 0 改成非 0」。本轮问：这个全局的初值是不是每局现算的，还是从存档里恢复的。\n\n"
"**能区分两种解释的观察.** 若初值来自存档，则必存在一条「存储 → 某对象字段 → 全局」的写路径，且该字段在保存时被同 id 写回；若初值由 Init.CPP 现算，则全部写点都应落在 0x52D9A0 一族内，且不存在跨进程可复现的同名字段。R293 实测命中前者。\n\n"
"**证据 1：属性名表.** 0x83D658 起 13 个 (id, nameptr)，id 0x66 → UTF-16 串 GameType（0x83D6C0）。同表 id 0x64 Scenario Number、0x65 Campaign、0x9 Version、0x10 Internal Version、0xc Start Time、0xd Last Save Time、0xa Play Time、0x12 Executable Name、0x4/0x8 Player Name/Player Name2、0x2 Scenario Description、0x3 Player House。表 13×8=104 字节，0x83D658+104=0x83D6C0 恰为字符串区起点（算术自洽，非巧合）。查找器 0x683000 用 cmp [eax],ecx / add eax,8 / inc edx / cmp eax,0x83D6C0 线性扫描，未命中返回 0。\n\n"
"**证据 2：载入器字段映射（三组平行）.** 0x681840 体内：id 0x64 → [ebx+0x18C]（0x681AF8/0x681AFF/0x681B04）、id 0x65 → [ebx+0x188]（0x681B34/0x681B3B/0x681B40）、id 0x66 → [ebx+0x3F0]（0x681B70/0x681B77/0x681B7C，另 0x682103/0x68210C/0x68210F 变长路径）。三组都是 lea dest / push id / call helper 的同一形态，故 id→字段的对应不是单点巧合。\n\n"
"**证据 3：helper 真的写目标（此前漏判）.** 0x682570：0x682579 mov edi,[esp+0x2C]（第 3 参 = dest）、0x68258A mov dword [edi],0、0x68259A call [ecx+0x10]、0x6825F4 call [ecx+0xC]（IPropertyStorage::Read）、0x682621 mov dword [edi],edx。⇒ 载入路径把存储值写进 +0x3F0。\n\n"
"**证据 4：往返.** 载入 0x67E440 顺序 0x67E461 call 0x680FF0（构造清零 +0x3F0）→ 0x67E4CA call 0x681840（载入写 +0x3F0）→ 0x67E4E3 call 0x6812D0（getter）→ 0x67E4E8 mov [0xa8b238],eax。保存 0x67CEF0：0x67CFF8 mov edx,[0xa8b238] → 0x67D005 push edx → 0x67D006 call 0x6812C0（setter mov [ecx+0x3F0],eax，全语料唯一调用点）。序列化 0x6812E0 在 0x68158D/0x681598 与 0x6817FB/0x681804 两处把 [esi+0x3F0] 以 id 0x66 写出。\n\n"
"**结论.** 0xa8b238 ≡ 存档对象 +0x3F0 ≡ 结构化存储属性 GameType（id 0x66）。R292「Init.CPP 每局阶段状态量」保留为**初始化缺省与分支选择**语义，不再是字段身份的表述。执行卡 A 的 L2（「0x67E4E8 只是构造函数零填的读回」）被推翻，L1（存储读入值覆盖）成立 —— 依据是 A 未发现 0x682570 的 edi 间接写、且漏看了 0x67E4CA 先于 0x67E4E3 的执行顺序。\n\n"
"**附带订正.** ① 0x680FF0 构造函数：objdump 显示 0x680FF9 处 `mov DWORD PTR [eax+0x188],0xFFFFFFFF`，insn.tsv 在该点失步（c7 80 ... 被解成 .byte）。全语料失步 15 段 / 37 行，长度仅 2..4；反控确认 30 个 mode 写站点与全部 0x3F0 引用无一落入失步区。② 0x6F2F7F / 0x6F4393 / 0x6FF0F8 / 0x711DF8 四处 +0x3F0 写不能判为「别的类」—— 其宿主同样触及 +0x3D8..+0x3FC 字段族，字段族判据无区分力；0x6F2B40 既非拷贝构造也无块拷贝。\n\n"
"**复算.** m10_recalc 23 PASS / 0 FAIL（属性表 13 项 / 表尾算术 / id→字段三组 / edi 间接写 / mode 往返四点 / 唯一性反控）；m11_adjudicate 15 PASS / 0 FAIL（执行顺序、edi 写、id 0x66 双目标、序列化双写出、L2 否证）。基座 gamemd.exe sha256 73201CC0…F67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、objdump 仅用两个 <=360 字节窗口、无孤儿进程。\n\n"
"**未取得.** ① GameType 0..5 逐值业务名；② 0x67FD60 第二条载入路径的调用者；③ 序列化器两条写出分支的选择条件。\n"
)

LOCK=(
"\n**SQ · R293 模式全局定名.** 0xa8b238 ≡ 存档对象 +0x3F0 ≡ 结构化存储属性 GameType（id 0x66）。属性名表 0x83D658 共 13 项 (id, wchar_t*)，0x66→0x83D6C0 \"GameType\"；表 13×8=104 字节，0x83D658+104=0x83D6C0 为字符串区起点；查找器 0x683000 线性扫描 cmp [eax],ecx / add eax,8 / inc edx / cmp eax,0x83D6C0。载入器 0x681840 的 id→字段映射三组平行：0x64→[ebx+0x18C]（0x681AF8/0x681AFF/0x681B04）、0x65→[ebx+0x188]（0x681B34/0x681B3B/0x681B40）、0x66→[ebx+0x3F0]（0x681B70/0x681B77/0x681B7C；变长路径 0x682103/0x68210C/0x68210F call 0x6824B0）。helper 0x682570 经 edi 间接写：0x682579 edi=[esp+0x2C]（第 3 参 dest）、0x68258A mov [edi],0、0x6825F4 call [ecx+0xC]（IPropertyStorage::Read）、0x682621 mov [edi],edx ⇒ 载入确实写 +0x3F0。往返：载入 0x67E440 顺序 0x67E461 call 0x680FF0（构造，0x681009 mov [eax+0x3F0],ecx 清零）→ 0x67E4CA call 0x681840（写 +0x3F0）→ 0x67E4E3 call 0x6812D0（getter）→ 0x67E4E8 mov [0xa8b238],eax；保存 0x67CEF0：0x67CFF8 mov edx,[0xa8b238] → 0x67D005 push edx → 0x67D006 call 0x6812C0（setter，全语料唯一调用点）；序列化 0x6812E0（唯一调用者 0x67D055）在 0x68158D/0x681598 与 0x6817FB/0x681804 两处以 id 0x66 写出 [esi+0x3F0]。**推翻执行卡 A 的 L2**：A 漏掉 0x682570 的 edi 间接写，且未看 0x67E4CA 先于 0x67E4E3；L1 成立。类归属不断言：另 4 处 +0x3F0 写 0x6F2F7F/0x6F4393/0x6FF0F8/0x711DF8 的宿主同触 +0x3D8..+0x3FC 字段族，字段族判据无区分力，记为「同族布局的更大对象」。0x680FF0 构造：insn.tsv 在 0x680FF9 失步，objdump 真值 `mov DWORD PTR [eax+0x188],0xFFFFFFFF`；全语料失步 15 段 / 37 行（长度 2..4），反控确认 30 个 mode 写站点与全部 0x3F0 引用无一落入。旁证 0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ 0 作「无」判据，与 mode0「空/未选」一致。复算 m10 23/0、m11 15/0。\n"
)

BOARD=(
"\n## R293（2026-12-02）· 0xa8b238 定名 = 存档属性 GameType（+0x3F0 双向等价）+ 0x83D658 属性名表 13 项全解 + 载入器 0x681840 id→字段三组映射 + 0x682570 edi 间接写 + 载入/保存往返闭环\n\n"
"- 本轮追问：0xa8b238 的初值是每局现算还是从存档恢复。区分观察：若来自存档，必存在「存储 → 对象字段 → 全局」写路径且保存时以同 id 写回。\n"
"- 定名链三条：① 属性名表 0x83D658 共 13 项，id 0x66 → 0x83D6C0 的 UTF-16 串 GameType（同行 0x64 Scenario Number / 0x65 Campaign / 0x9 Version / 0x10 Internal Version / 0xc Start Time / 0xd Last Save Time / 0xa Play Time / 0x12 Executable Name / 0x4,0x8 Player Name,2 / 0x2 Scenario Description / 0x3 Player House）；表 13×8=104 字节，0x83D658+104=0x83D6C0 恰为字符串区起点；查找器 0x683000 线性扫描止于 0x83D6C0。② 载入器 0x681840 三组平行映射：0x64→[ebx+0x18C]、0x65→[ebx+0x188]、0x66→[ebx+0x3F0]（0x681B70/0x681B77/0x681B7C；另一变长路径 0x682103/0x68210C/0x68210F call 0x6824B0）。③ 0x682570 经 edi 间接写（0x682579 edi=[esp+0x2C] / 0x68258A mov [edi],0 / 0x6825F4 call [ecx+0xC] Read / 0x682621 mov [edi],edx）—— 本轮关键漏判点。\n"
"- 往返闭环：载入 0x67E440 顺序为 0x67E461 call 0x680FF0（构造清 +0x3F0）→ 0x67E4CA call 0x681840（写 +0x3F0）→ 0x67E4E3 getter → 0x67E4E8 mov [0xa8b238],eax；保存 0x67CEF0：0x67CFF8 读 mode → 0x67D005 push → 0x67D006 call 0x6812C0（setter，唯一调用点）；序列化 0x6812E0 在 0x68158D/0x681598 与 0x6817FB/0x681804 以 id 0x66 写出 [esi+0x3F0]。\n"
"- 推翻执行卡 A 的 L2（「0x67E4E8 只是构造零填的读回」）：A 未发现 0x682570 的 edi 间接写，且漏看 0x67E4CA 先于 0x67E4E3；L1 成立。m11_adjudicate 15 PASS / 0 FAIL。\n"
"- 类归属不断言：另 4 处 +0x3F0 写 0x6F2F7F/0x6F4393/0x6FF0F8/0x711DF8 的宿主同触 +0x3D8..+0x3FC 字段族（0x6F2B40 无块拷贝、非拷贝构造），字段族判据无区分力，记为「同族布局的更大对象」。\n"
"- insn.tsv 失步订正：0x680FF9 起 c7 80 … 被解成 .byte 序列；objdump 真值 `mov DWORD PTR [eax+0x188],0xFFFFFFFF`。全语料失步 15 段 / 37 行（长度仅 2..4），反控确认 30 个 mode 写站点与全部 0x3F0 引用无一落入失步区。\n"
"- 旁证：0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ +0x3F0 以 0 作「无」，与 mode0「空/未选」一致；0x559F9F（宿主 0x559F60，SUN.EXE 段）把三个属性成组写入 [ebp+0x120]/[ebp+0x1A8]/[ebp+0x1B8]。\n"
"- 复算：m10_recalc 23 PASS / 0 FAIL、m11_adjudicate 15 PASS / 0 FAIL；反控全过。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、objdump 仅两个 <=360 字节窗口、无孤儿进程。\n"
"- 子代理：#1080 hy4flash-free/exec R293-A-MODE-SRC 交付 A_REPORT.md（结论 L2，本轮被推翻）、#1081 hy4flash-free/exec R293-B-NULLDLG 交付 B_REPORT.md（真宿主 0x5EF4E0、0xa8db30 4 写点）、#1082 deepseek-v4.1-flash/audit R293-C-AUDIT 交付 C_AUDIT.md。\n"
"- FACT_INDEX 升 V651→V652（556658 B / sha a4a37190），facts_floors 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/MASTER_SHA256、gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉；check_disc exit 0（C19 a4a37190/556658/V652、C20 三路一致）、facts_floors exit 0（D0..D10 全绿，master 296395a0）、gate_runner exit 0（G1/G2/G3 全 ok）。\n"
"- 未取得：① GameType 0..5 逐值业务名；② 0x67FD60 第二条载入路径的调用者；③ 序列化器两条写出分支（0x682B80 vs 0x682A90）的选择条件。\n"
)

append('lead/next_re_20261117_r14/R14_COMMON.md','r293_common',COMMON,1081)
append('lead/GOAL_THREE_TARGETS_20261018.md','r293_ledger',LEDGER,337)
append('lead/LEAD_LOCK','r293_lock',LOCK,137)
append('lead/next_re_20261117_r14/STATUS_BOARD.md','r293_board',BOARD,0)
PY
