# -*- coding: utf-8 -*-
"""R229 p3：GOAL §1287 / LEAD_LOCK QZG / STATUS_BOARD 第 229 轮（各自独占备份 + 前态断言 + 一次性写入 + 回读）"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'; TIER=ROOT+'/lead/next_re_20261117_r14'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'; LOCK=ROOT+'/lead/LEAD_LOCK'; BOARD=TIER+'/STATUS_BOARD.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r229_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

GOAL_APP = """
## §1287 · R229（2026-11-29）· obj+0xa4 = char[0x50] 名字缓冲（0x408080 + 0x407860 双站点互证）+ 0x407860 = three-stream 初始化器（Audio Stream + 三函数指针槽 +0xb0/+0xb8/+0xbc）+ 0x7c91d0 = strncpy 家族（181 条 / 4 出口）+ 0x4dc760 三段链宿主仍未取得

- **目标一（gamemd.exe 静态本体，R228 待办①的写侧关闭、读侧仍开放）**：
  1. 【`0x408080` 定案】入口边界 `0x408076 ret` + `0x408077..0x40807f` **9×90**；函数体恰 **11 条 / 0x1e B**，`ret` @`0x40809d`，后接 `90 90`。序列：`push esi` / `mov esi,ecx` / `push 0x50` / `push edx` / `lea eax,[esi+0xa4]` / `push eax` / `call 0x7c91d0` / `add esp,0xc` / `mov byte [esi+0xf3],0` / `pop esi` / `ret`。体内 vftable 安装 **0** 处、**不属任何 vftable 槽**。
  2. 【`obj+0xa4 = char[0x50]` 新取得】`lea eax,[esi+0xa4]` + `push 0x50` + `call 0x7c91d0`（上界 0x50）；`0x408095 mov byte [esi+0xf3],0` 而 **0xa4+0x50=0xf4** ⇒ `+0xf3` 是缓冲**末字节**（截断后补 NUL）。另一站点 `0x407922 lea edx,[ebx+0xa4]` 同偏移互证 ⇒ R227/R228 的「对象带 +0xa4」升级为「带一块有上界的字符名缓冲」。
  3. 【`0x407860` = three-stream 初始化器】对象尺寸 **0x1b58**（`0x40787d`），分配 `push 0xf8` + `call 0x7c8e17`，`0x4078b1 rep stosd` 清 **0x3e** 个 dword；体内 vftable 立即数 **0** 处、**不在任何 vftable 槽** ⇒ 非构造器。`0x407918..0x407940`：`mov edi,0x8162c8`（**Audio Stream**）+ 手写 strlen（`83c9ff`/`33c0`/`f2ae`/`f7d1`/`2bf9`）+ DWORD/BYTE 两段拷贝（`c1e902`/`f3a5`/`8bc8`/`83e103`/`f3a4`）把串拷进 **`obj+0xa4`**。`0x407949 [eax+0xc0]=ebx`（子对象回指宿主）；`0x407952/5f/6c` 三条 `mov [reg+0xb0/+0xb8/+0xbc],0x4079c0/0x407a30/0x407a60`，宿主来自 `mov reg,[ebx+0x14]` ⇒ 三函数指针落 **`obj+0x14` 子对象**，**不是 vftable**（三目标前驱无合式 COL）。`0x407a30` 与 `0x407a60` **同 5 条前缀**（仅 jcc 目标差）= 同一判据两分支。到达面**对齐 4 处** `0x5bc8cd`/`0x72072b`/`0x7522fb`/`0x752ae6`，`e8` 暴力口径**同 4 址**。
  4. 【`0x7c91d0` = strncpy 家族】**181 条**，末条 `0x7c9377 ret 0x10`，`0x7c937a` 起 **4×CC** 填充；**4 个 ret 站** `0x7c9229`/`0x7c9258`/`0x7c92cd`/`0x7c9377`。首条 `mov ecx,[esp+0xc]`（第 3 参计数）、`test ecx,ecx`+`je 0x7c9253`（count==0 直接返回 dst）、`mov esi,[esp+0x14]`（src）/`mov edi,[esp+0x10]`（dst）、**逐 dword 拷** `0x7c9259 mov [edi],edx`+`add edi,4`+`dec ecx`+`je 0x7c9210`、体内**无任何 rep movs 前缀**（反控）、两条「拷完补齐」出口 `0x7c924b mov byte [edi],al` 与 `0x7c9259`+`0x7c9261 mov edx,0x7efefeff` 对齐探测（MSVC 3 字节 NUL 填充惯用法）。体内直接 call **0** 条。对齐 call 到达 **163** 处。
  5. 【`0x4dc760` 三段链】**11 条 / 两出口**（R228 m5 首个 ret 截断属自错）：`+0x5d4` → `+0x24` → `byte +0xf2` 全真时返回常量 **1.0**（`0x7e1718` double 实测 1.0），否则 `0x4dc77e fld qword [ecx+0x530]`（6 字节 `dd 81 30 05 00 00`）返回 fallback ⇒ 「可选覆盖 + 1.0 缺省」。到达面**对齐 3 处** `0x42b50e`/`0x42bec3`/`0x42c2ba`，`e8` 口径同 3 址；不在任何 vftable 槽。
  6. 【`byte+0xf2` 写入者全量】byte 宽度写站点**恰 2 处** `0x6f07d9`（TeamTypeClass ctor `0x6f06e0`）/`0x6f138b`（TeamTypeClass INI 读 `0x6f108a`）；word 宽度 1 处 `0x5de397`（`[esp+0xf2]` 栈缓冲）。**反控**：TeamTypeClass ctor 体内 `[reg+0x24]` 访问 **0** 处 ⇒ 三段链中间对象**不是** TeamTypeClass ⇒ 「`+0xf2` 即 AvoidThreats」**不能由 offset 相同推出**。
  7. 【`0x408080` 调用语义】三处前置均 `mov ecx,eax`（`8bc8`）+ `mov edx,imm32`：`0x720737→0x844750`（**Music Stream**）/ `0x75230a→0x84667c`（**EVA Stream**）/ `0x752af5→0x846688`（**Taunt Stream**）；调用后立即 `mov edx,[0x87e744]`/`[0x87e740]` + `mov ecx,[0xb1d4cc]` + `call 0x407b40`，再 `[0x87e754]`/`[0x87e750]` + `call 0x407b50`（三处同构）⇒ `0x408080(streamObj,name)` = 设 stream 名，对应 Music/EVA/Taunt 三条流，`0x407860` 装第四条 **Audio Stream**。反控 `0x8162c8="Audio Stream"` 不属上列三串。
  8. 【`+0x530` 双口径第三次复现】站点 **33** 条，既有 `fld qword [reg+0x530]`（double）也有 `mov [reg+0x530],0x3f19999a`（float 0.6）⇒ **同偏移跨类禁互代**。
- **判据**：`_r229/` m1..m23 + `x1_exec`/`x2_exec` 执行员产物；结论套件 **`m23_final_suite.py` 60 断言 / 0 FAIL**（S0 4 + S1 7 + S2 6 + S3 14 + S4 8 + S5 7 + S6 7 + S7 4 + S8 3）。
- **跨家族（§2.12 规则 D 复算）**：exec `#607`（hy4，25 回合 / 3.22′，无 OVERTIME）X1/X3/X4/X5 一致；X1 多算 2 条、X3 少算 2 条均因定尾判据差异，经 m23「ret 后接 90/CC 或命中已知入口」定尾后为 **11/11**；其 X2「口径 A=0、B=3」正确指出**线性扫描失步**，主会话用同一 `ALIGNED` 表复算为 **3** 且与暴力口径同址（失步不影响 call 目标表），故采信 3。exec `#610`（hy4）T2.2 独立复算 `[reg],imm32` 仅 3 处且**均判非 vftable**，与主会话一致；其 T3.2 把 `0x407860` 的 level-1 调用者判为含 `MouseClass`/`TiberiumClass`/`VoxClass` 的巨型函数（`0x5bc6ca`/`0x720594`/`0x75276e`），与「`0x407860` 是 `0x408080` 的 this 生产者之一」不冲突，但**不可反过来当宿主类**（其体内 vftable 立即数 0 处）。
- **自错 6 条 0 进结论**：E1 `IDX` 用 `{a:k for k,a in enumerate(INS)}`（`a` 是四元组）致全 KeyError；E2 `body()` 在首个 `ret` 截断（`0x408080` 记 46 条、`0x4dc760` 记 123 条）；E3 回溯从 `ret` 直跳而不跳 NOP；E4 `m16` C6 把 `mov edx,0x844750` 的 imm32 写反为 `50 74 84 00`（实际 `50 47 84 00`）；E5 `m20` 四条凭猜测写字节串（改判据为解码后比对 mnemonic/op_str 全通过）；E6 `m23` 把 `rep movsd` 与索引当应然（实测无 rep movs、`test` 在 `b7[2]`）。
- **门禁实跑**：`check_disc`（canonical，GATE_VER=R166）**exit 0**（live checks 31、C16 末节 236 pinned）；`facts_floors` **exit 0**（D10 sha 91024a48 / 341650 B）；`gate_runner` **exit 0**（G1=G2=G3=ok）。**如实登记**：`lead/next_re_20261117_r14_real/check_disc.py`（R102 期旧副本）同目录跑出 **2 FAIL**（C10 self GATE_VER、C11 frozen registry sha 因 R137 后新增类未更新），**非 canonical、不进结论**，作为「哪份是当前版」盲区实证样本记入待办。
- **未取得**：①`0x4dc760` 三段链**中间对象**的类（byte+0xf2 写入者仅 TeamTypeClass 两处且其 ctor 无 `+0x24`）；②`0x4dc760` 宿主（`+0x5d4`/`+0x530` 双字段）的类；③`0x408080`/`0x407860` 宿主类名（两者均无 vftable 安装）；④`obj+0x14` 子对象（`+0xb0/+0xb8/+0xbc`）的类与三回调语义；⑤`+0x0c` 守卫字节置位者（R228 遗留）。
"""

LOCK_APP = """
## QZG · R229（2026-11-29）· obj+0xa4 = char[0x50] 名字缓冲；0x407860 = three-stream 初始化器；0x7c91d0 = strncpy 家族；0x4dc760 三段链宿主仍未取得

**QZG1. 🔴 `0x408080` 定案（11 条 / 0x1e B）.** 入口 `0x408076 ret` + `0x408077..0x40807f` **9×90**；体 `push esi` / `mov esi,ecx` / `push 0x50` / `push edx` / `lea eax,[esi+0xa4]` / `push eax` / `call 0x7c91d0` / `add esp,0xc` / `mov byte [esi+0xf3],0` / `pop esi` / `ret`，`ret` @`0x40809d` 后接 `90 90`；首字节 `56 8b f1 6a 50`。体内 vftable 安装 **0** 处、**不属任何 vftable 槽**（槽目标 6692 个中无此址）。

**QZG2. 🔴 `obj+0xa4 = char[0x50]`（新取得字段形状）.** 三事实合成：①`push 0x50` 是副本上界；②`0x408095 mov byte [esi+0xf3],0`，而 **0xa4+0x50=0xf4** ⇒ `+0xf3` 是缓冲**末字节**（截断补 NUL）；③`0x407922 lea edx,[ebx+0xa4]` 另一站点同 disp 0xa4。⇒ R227/R228「对象带 +0xa4」升级为「带一块 0x50 字节有上界的字符名缓冲」，`0x408080` = 把 `edx` 串安全拷入并强制末字节 NUL。

**QZG3. 🔴 `0x407860` = three-stream 初始化器（新取得）.** 尺寸 **0x1b58**（`0x40787d`）、分配 `push 0xf8`+`call 0x7c8e17`、`0x4078b1 rep stosd` 清 **0x3e** dword；体内 vftable 立即数 **0**、不在任何 vftable 槽 ⇒ 非构造器。`0x407918 mov edi,0x8162c8`（**Audio Stream**）→ 手写 strlen（`83c9ff`/`33c0`/`f2ae`/`f7d1`/`2bf9`）→ `mov esi,edi`/`mov edi,edx`（`edx=[ebx+0xa4]`）→ `shr ecx,2`/`rep movsd`/`mov ecx,eax`/`and ecx,3`/`rep movsb`（`c1e902`/`f3a5`/`8bc8`/`83e103`/`f3a4`）⇒ 拷进 `obj+0xa4`。`0x407949 mov [eax+0xc0],ebx`（子对象回指宿主）；`0x407952/5f/6c` 三条 `mov [reg+0xb0/+0xb8/+0xbc],0x4079c0/0x407a30/0x407a60`，宿主来自 `0x40794f/5c/69 mov reg,[ebx+0x14]` ⇒ 三槽落 **`obj+0x14` 子对象 +0xb0/+0xb8/+0xbc**，**非 vftable**（三目标前驱无合式 COL，均在 `.text`）。`0x407a30` 与 `0x407a60` **同 5 条前缀**（`push esi`/`mov esi,[ecx+0xc0]`/`test byte [esi+0xc],3`/`je`/`call 0x4093b0`，仅 jcc 目标差）= 同一判据两分支。到达面**对齐 4 处** `0x5bc8cd`/`0x72072b`/`0x7522fb`/`0x752ae6`，`e8` 暴力**同 4 址**。

**QZG4. 🔴 `0x7c91d0` = strncpy 家族（新取得）.** **181 条**，末条 `0x7c9377 ret 0x10`，`0x7c937a` 起 **4×CC** 填充；**4 个 ret 站** `0x7c9229`/`0x7c9258`/`0x7c92cd`/`0x7c9377`。判据：①首条 `mov ecx,[esp+0xc]`=第 3 参计数；②`test ecx,ecx`+`je 0x7c9253`（count==0 返回 dst）；③`mov esi,[esp+0x14]`（src）/`mov edi,[esp+0x10]`（dst）；④**逐 dword 拷** `0x7c9259 mov [edi],edx`+`add edi,4`+`dec ecx`+`je 0x7c9210`，体内**无任何 rep movs 前缀**；⑤两条补齐出口 `0x7c924b mov byte [edi],al` 与 `0x7c9261 mov edx,0x7efefeff` 对齐探测（MSVC 3 字节 NUL 填充惯用法）。体内直接 call **0** ⇒ 纯字节循环。对齐 call 到达 **163** 处。

**QZG5. 🟡 `0x4dc760` 三段链（两出口订正）.** **11 条** `[0x4dc760,0x4dc785)`：`mov eax,[ecx+0x5d4]`/`test`/`je 0x4dc77e`/`mov eax,[eax+0x24]`/`mov dl,byte [eax+0xf2]`/`test dl,dl`/`je 0x4dc77e`/`fld qword [0x7e1718]`/`ret`/`0x4dc77e fld qword [ecx+0x530]`/`ret`。全真返回常量 **1.0**（`0x7e1718` double 实测 1.0），否则 fallback `[ecx+0x530]`（6 字节 `dd 81 30 05 00 00`）⇒「可选覆盖 + 1.0 缺省」。到达面对齐 3 处 `0x42b50e`/`0x42bec3`/`0x42c2ba`、`e8` 同 3；不在任何 vftable 槽。**R228 m5 在首个 ret 截断（9 条）属自错**。

**QZG6. 🔴 `byte+0xf2` 写入者全量 + 反控.** byte 宽度写站点**恰 2 处**：`0x6f07d9`（TeamTypeClass ctor `0x6f06e0`）/`0x6f138b`（TeamTypeClass INI 读 `0x6f108a`）；word 宽度 1 处 `0x5de397`（`[esp+0xf2]` 栈缓冲，非对象字段）。**反控**：TeamTypeClass ctor 体内 `[reg+0x24]` 访问 **0** 处 ⇒ 三段链中间对象**不是** TeamTypeClass ⇒「`+0xf2` 即 TeamTypeClass::AvoidThreats」**不能由 offset 相同推出**，必须先定中间对象类。

**QZG7. 🟡 `0x408080` 调用语义（三者同构）.** 前置均 `mov ecx,eax`（`8bc8`）+ `mov edx,imm32`：`0x720737→0x844750`（**Music Stream**）、`0x75230a→0x84667c`（**EVA Stream**）、`0x752af5→0x846688`（**Taunt Stream**）；调用后立即 `mov edx,[0x87e744]`/`[0x87e740]`+`mov ecx,[0xb1d4cc]`+`call 0x407b40`，再 `[0x87e754]`/`[0x87e750]`+`call 0x407b50`。⇒ `0x408080(streamObj,name)` = 设 stream 名（Music/EVA/Taunt 三条流），`0x407860` 装第四条 **Audio Stream**。反控 `0x8162c8="Audio Stream"` 不属三串。`0x8162c8` 与 `0x844750`/`0x84667c`/`0x846688` 四者互不相同（4 条流名）。

**QZG8. 🟡 `+0x530` 双口径第三次复现.** 站点 **33** 条，既有 `fld qword [reg+0x530]`（double）也有 `mov [reg+0x530],0x3f19999a`（float 0.6）⇒ **同偏移跨类禁互代**（与 R228 QZF7 的 `+0xf2/+0xf3` 同族结论，第三次独立复现）。

**QZG9. 🟡 跨家族与自错.** exec `#607`（hy4，25 回合 / 3.22′，无 OVERTIME）X1/X3/X4/X5 与主会话一致；其 X1 多算 2 条、X3 少算 2 条皆因定尾判据差异，m23 按「ret 后接 90/CC 或命中已知入口」定尾后为 **11/11**；其 X2 报「口径 A=0、口径 B=3」正确指出**线性扫描失步**，主会话用同一 `ALIGNED` 表复算得 **3** 且与暴力口径同址（失步只影响指令流连续性、不影响已解码 call 的目标表），故采信 3 而非 0。exec `#610`（hy4）T2.2 独立复算 `[reg],imm32` 仅 3 处且**均判非 vftable**（`0x4079c0`/`0x407a30`/`0x407a60`），与主会话一致；其 T3.2 把 `0x407860` 的 level-1 调用者判为含 `MouseClass`/`TiberiumClass`/`VoxClass` 的巨型函数（`0x5bc6ca`/`0x720594`/`0x75276e`），**与「`0x407860` 是 `0x408080` 的 this 生产者之一」不冲突**（同一初始化器被多条流共用），但**不可反过来当作 `0x407860` 的宿主类**（其体内 vftable 立即数 0 处）。审计 `#612`（deepseek，只读 12 条断言 + 3 问）**未在本轮预算内回收产物**（`_r229/a1_audit.txt` 未生成、`wait_subagents` 两次超时），故**本轮无审计员结论可复算**，如实登记为 OVERTIME/未回收。
自错 6 条 **0 进结论**：E1 `IDX` 写成 `{a:k for k,a in enumerate(INS)}`（`a` 是四元组）致 `0x408080`/`0x4dc760` 全 KeyError，改 `{i[0]:k ...}` 恢复；E2 `body()` 在首个 `ret` 截断（`0x408080` 记 46 条含后两个函数、`0x4dc760` 记 123 条），定尾判据改「ret 后 nop/cc/命中已知入口」后得 **11/11**；E3 回溯从 `ret` 直跳而不跳 NOP，得 `0x408077`（NOP 区）当起点；E4 `m16` C6 把 `mov edx,0x844750` 的 imm32 小端写成 `50 74 84 00`（实际 `50 47 84 00`）；E5 `m20` 四条**凭猜测写字节串**（`8d 9b` vs 实测 `8d 93`、`or ecx,-1` 的 `83 c9 ff` 切分、ModRM reg 位、`[eax+0xc0]`），改为解码后比对 `mnemonic`/`op_str` 后全通过；E6 `m23` S4-5/S4-7 把 `rep movsd` 与 `b7[1..2]` 索引当应然（实测无 rep movs、`test` 在 `b7[2]`）。另 `m14_vt2.py` 后台被 kill 未落文件，其用途已由 m23 S3-8/S3-11 覆盖。

**QZG10. ⚪ 收口与门禁.** R14_COMMON **§2.237** CR 保持 **1081**（2027427→2038863 B，sha d3d2dfd5→30ab17dd）；GOAL **§1287** CR 保持 **337**；本段 **QZG** CR 保持 **137**；STATUS_BOARD 第 229 轮 CR 保持 **0**（开局 **260 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，ARCH CR 保持 **2952**（1574270→1589299 B），归档后 **232 行**，追加后 ≤300）。门禁三段实跑 **exit 0**：`check_disc`（canonical `lead/next_re_20261117_r14/check_disc.py`，GATE_VER=R166）live checks **31**、C16 末节 **236** pinned；`facts_floors` D10 sha `91024a48…`/341650 B 一致；`gate_runner` G1=G2=G3=ok。**如实登记**：`lead/next_re_20261117_r14_real/check_disc.py`（R102 期旧副本，GATE_VER=R102）同目录跑出 **2 FAIL**（C10 self GATE_VER 认定 R166≠R102、C11 frozen registry sha 因 R137 后新增类未更新），**非 canonical、不进结论**，作为「哪份是当前版」盲区实证样本记入待办。

**QZG11. ⚪ 未取得.** ①`0x4dc760` 三段链**中间对象**（`[[ecx+0x5d4]+0x24]`）的类 —— `byte+0xf2` 写入者只有 TeamTypeClass 两处、而其 ctor 体内无 `+0x24`，故中间对象**不是** TeamTypeClass；②`0x4dc760` 宿主对象（`+0x5d4`/`+0x530` 双字段）的类；③`0x408080`/`0x407860` 的**宿主类名**（两者均无 vftable 安装，`0x408080` 的 this 由三条不同调用链提供）；④`obj+0x14` 所指子对象（`+0xb0/+0xb8/+0xbc` 三函数指针槽宿主）的类与三回调语义；⑤`+0x0c` 守卫字节置位者（R228 遗留）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""

BOARD_APP = """
## 🟢 R17 第 229 轮（2026-11-29）· obj+0xa4 = char[0x50] 名字缓冲（0x408080 与 0x407860 双站点互证）+ 0x407860 = three-stream 初始化器（Audio Stream 拷入 + 三函数指针槽 +0xb0/+0xb8/+0xbc）+ 0x7c91d0 = strncpy 家族（181 条 / 4 出口）+ 0x4dc760 三段链两出口订正

**取得（新事实 5 条 + 订正 2 条）.** ①🔴 **`0x408080` 定案（R228 待办①写侧关闭）**：入口 `0x408076 ret` + `0x408077..0x40807f` **9×90**；体恰 **11 条 / 0x1e B**，`ret` @`0x40809d` 后接 `90 90`；序列 `push esi`/`mov esi,ecx`/`push 0x50`/`push edx`/`lea eax,[esi+0xa4]`/`push eax`/`call 0x7c91d0`/`add esp,0xc`/`mov byte [esi+0xf3],0`/`pop esi`/`ret`；首字节 `56 8b f1 6a 50`；体内 vftable 安装 **0**、不属任何 vftable 槽。
②🔴 **`obj+0xa4 = char[0x50]`（新取得）**：`push 0x50` 为上界；`0x408095 mov byte [esi+0xf3],0` 且 **0xa4+0x50=0xf4** ⇒ `+0xf3` 是缓冲**末字节**（截断补 NUL）；`0x407922 lea edx,[ebx+0xa4]` 同 disp 0xa4 另一站点互证 ⇒ R227/R228 的「对象带 +0xa4」升级为「0x50 字节有上界的字符名缓冲」。
③🔴 **`0x407860` = three-stream 初始化器**：尺寸 **0x1b58**、分配 `push 0xf8`+`call 0x7c8e17`、`rep stosd` 清 **0x3e** dword；体内 vftable 立即数 **0**、不在任何 vftable 槽 ⇒ 非构造器。`0x407918 mov edi,0x8162c8`（**Audio Stream**）→ 手写 strlen（`83c9ff`/`33c0`/`f2ae`/`f7d1`/`2bf9`）→ DWORD/BYTE 两段拷贝（`c1e902`/`f3a5`/`8bc8`/`83e103`/`f3a4`）→ 拷进 **`obj+0xa4`**；`0x407949 [eax+0xc0]=ebx`；`0x407952/5f/6c` 三条 `mov [reg+0xb0/+0xb8/+0xbc],0x4079c0/0x407a30/0x407a60`，宿主来自 `mov reg,[ebx+0x14]` ⇒ 三槽落 **`obj+0x14` 子对象**、**非 vftable**；`0x407a30` 与 `0x407a60` 同 5 条前缀（仅 jcc 目标差）；到达面**对齐 4 处** `0x5bc8cd`/`0x72072b`/`0x7522fb`/`0x752ae6`，`e8` 暴力同 4 址。
④🔴 **`0x7c91d0` = strncpy 家族**：**181 条**、末条 `0x7c9377 ret 0x10`、`0x7c937a` 起 **4×CC**；**4 ret 站** `0x7c9229`/`0x7c9258`/`0x7c92cd`/`0x7c9377`；首条 `mov ecx,[esp+0xc]`（count）、`test ecx,ecx`+`je 0x7c9253`（count==0 返 dst）、**逐 dword 拷** `0x7c9259 mov [edi],edx`+`add edi,4`+`dec ecx`+`je 0x7c9210`（体内**无 rep movs**）、两条补齐出口 `0x7c924b mov byte [edi],al` 与 `0x7c9261 mov edx,0x7efefeff` 对齐探测；体内直接 call **0**；对齐 call 到达 **163** 处。
⑤🔴 **`0x408080` 调用语义（三者同构）**：前置 `mov ecx,eax`（`8bc8`）+ `mov edx,imm32` ⇒ `0x720737→0x844750`（**Music Stream**）/`0x75230a→0x84667c`（**EVA Stream**）/`0x752af5→0x846688`（**Taunt Stream**）；调用后立即 `mov edx,[0x87e744/740]`+`mov ecx,[0xb1d4cc]`+`call 0x407b40`，再 `[0x87e754/750]`+`call 0x407b50` ⇒ `0x408080(streamObj,name)` 设 stream 名；`0x407860` 装第四条 **Audio Stream**；反控 `0x8162c8="Audio Stream"` 不属三串。
⑥🟡 **`0x4dc760` 两出口订正**：**11 条** `[0x4dc760,0x4dc785)`，全真返回常量 **1.0**（`0x7e1718` double 实测 1.0），否则 `0x4dc77e fld qword [ecx+0x530]`（6 字节 `dd 81 30 05 00 00`）⇒「可选覆盖 + 1.0 缺省」；到达面对齐 3 处 `0x42b50e`/`0x42bec3`/`0x42c2ba`、`e8` 同 3；不在任何 vftable 槽。R228 m5 首个 ret 截断（9 条）属自错。
⑦🟡 **`byte+0xf2` 写入者全量**：byte 宽度**恰 2 处** `0x6f07d9`（TeamTypeClass ctor）/`0x6f138b`（TeamTypeClass INI 读）；word 宽度 1 处 `0x5de397`（栈缓冲）。**反控**：TeamTypeClass ctor 体内 `[reg+0x24]` 访问 **0** 处 ⇒ 三段链中间对象**不是** TeamTypeClass ⇒「`+0xf2`=AvoidThreats」不能由 offset 相同推出。`+0x530` 站点 **33** 条并存 double/float（`0x3f19999a`）两口径 ⇒ 同偏移跨类禁互代（第三次复现）。

**判据**：`_r229/` m1..m23 + `x1_exec`/`x2_exec`；结论套件 **`m23_final_suite.py` 60 断言 / 0 FAIL**（S0 4 + S1 7 + S2 6 + S3 14 + S4 8 + S5 7 + S6 7 + S7 4 + S8 3）。

**跨家族（§2.12 规则 D 复算）**：exec `#607`（hy4，25 回合 / 3.22′，无 OVERTIME）X1/X3/X4/X5 一致；X1 多算 2 条、X3 少算 2 条皆因定尾判据，经 m23「ret 后接 90/CC 或命中已知入口」定尾后 **11/11**；其 X2「口径 A=0、B=3」正确指出**线性扫描失步**，主会话用同一 `ALIGNED` 表复算得 **3** 且与暴力口径同址（失步不影响 call 目标表），采信 3。exec `#610`（hy4）T2.2 独立复算 `[reg],imm32` 仅 3 处且**均非 vftable**，与主会话一致；其 T3.2 把 `0x407860` level-1 调用者判为含 `MouseClass`/`TiberiumClass`/`VoxClass` 的巨型函数（`0x5bc6ca`/`0x720594`/`0x75276e`），与「`0x407860` 是 `0x408080` 的 this 生产者之一」不冲突，但**不可当宿主类**（其体内 vftable 立即数 0 处）。审计 `#612`（deepseek 只读）**未在本轮预算内回收产物**（`_r229/a1_audit.txt` 未生成、`wait_subagents` 两次超时）⇒ 本轮无审计员结论可复算，如实登记。
**自错 6 条 0 进结论**：E1 `IDX` 用 `{a:k for k,a in enumerate(INS)}`（`a` 为四元组）致全 KeyError；E2 `body()` 首个 `ret` 截断（`0x408080` 记 46 条、`0x4dc760` 记 123 条）；E3 回溯从 `ret` 直跳不跳 NOP（得 `0x408077` 当起点）；E4 C6 把 `mov edx,0x844750` 的 imm32 写反为 `50 74 84 00`（实际 `50 47 84 00`）；E5 `m20` 四条凭猜测写字节串（改判据为解码比对 mnemonic/op_str 后全通过）；E6 `m23` 把 `rep movsd` 与 `b7[1..2]` 索引当应然（实测无 rep movs、`test` 在 `b7[2]`）。

**收口**：R14_COMMON **§2.237** CR 保持 **1081**（2027427→2038863 B）；GOAL **§1287** CR 保持 **337**；LEAD_LOCK **QZG** CR 保持 **137**；STATUS_BOARD 第 229 轮 CR 保持 **0**（开局 **260 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，归档 CR 保持 **2952**（1574270→1589299 B），归档后 **232 行**）。
门禁三段实跑 exit 0：`check_disc`（canonical，GATE_VER=R166）live checks **31**、C16 末节 **236** pinned；`facts_floors` D10 sha `91024a48…`/341650 B；`gate_runner` G1=G2=G3=ok。**如实登记**：`next_re_20261117_r14_real/check_disc.py`（R102 期旧副本）跑出 **2 FAIL**（C10 self GATE_VER、C11 frozen sha 未随新类更新），非 canonical、不进结论。
"""

# ---- GOAL ----
g,dstg=bak(GOAL,'S1287')
ck('G1 GOAL 备份独占',os.path.exists(dstg),dstg)
ck('G2 GOAL CR==337',g.count(b'\r')==337,g.count(b'\r'))
ck('G3 GOAL 字节 5530930',len(g)==5530930,len(g))
ck('G4 GOAL sha 前缀 8e66cb4e',hashlib.sha256(g).hexdigest().startswith('8e66cb4e'),hashlib.sha256(g).hexdigest()[:16])
ck('G5 GOAL 追加段无 CR','\r' not in GOAL_APP)
gs=g.decode('utf-8')
ck('G6 GOAL 旧末节 §1286 且无 §1287','## §1286 · R228' in gs and '## §1287' not in gs)
# ---- LOCK ----
l,dstl=bak(LOCK,'QZG')
ck('L1 LOCK 备份独占',os.path.exists(dstl),dstl)
ck('L2 LOCK CR==137',l.count(b'\r')==137,l.count(b'\r'))
ck('L3 LOCK 字节 1577398',len(l)==1577398,len(l))
ck('L4 LOCK sha 前缀 598a6f55',hashlib.sha256(l).hexdigest().startswith('598a6f55'),hashlib.sha256(l).hexdigest()[:16])
ck('L5 LOCK 追加段无 CR','\r' not in LOCK_APP)
ls=l.decode('utf-8')
ck('L6 LOCK 旧末段 QZF 且无 QZG','## QZF · R228' in ls and '## QZG' not in ls)
# ---- BOARD ----
b,dstb=bak(BOARD,'R229')
ck('B1 BOARD 备份独占',os.path.exists(dstb),dstb)
ck('B2 BOARD CR==0',b.count(b'\r')==0,b.count(b'\r'))
ck('B3 BOARD 归档后 232 行',b.count(b'\n')==232,b.count(b'\n'))
ck('B4 BOARD 追加段无 CR','\r' not in BOARD_APP)
bs=b.decode('utf-8')
ck('B5 BOARD 末段为第 228 轮且无第 229 轮','第 228 轮' in bs.split('## ')[-1] and '第 229 轮' not in bs)
if fails: print('[ABORT]',fails); raise SystemExit(1)
ng=(gs+GOAL_APP).encode('utf-8'); nl=(ls+LOCK_APP).encode('utf-8')
nb=(bs.rstrip('\n')+BOARD_APP).encode('utf-8')
open(GOAL,'wb').write(ng); open(LOCK,'wb').write(nl); open(BOARD,'wb').write(nb)
g2=open(GOAL,'rb').read(); l2=open(LOCK,'rb').read(); b2=open(BOARD,'rb').read()
ck('G7 回读 GOAL CR==337',g2.count(b'\r')==337,g2.count(b'\r'))
ck('G8 回读 GOAL 含 §1287',b'## \xc2\xa71287' in g2 or '## §1287'.encode() in g2)
ck('G9 回读 GOAL sha==预期',hashlib.sha256(g2).hexdigest()==hashlib.sha256(ng).hexdigest())
ck('L7 回读 LOCK CR==137',l2.count(b'\r')==137,l2.count(b'\r'))
ck('L8 回读 LOCK 含 QZG',b'## QZG' in l2)
ck('L9 回读 LOCK sha==预期',hashlib.sha256(l2).hexdigest()==hashlib.sha256(nl).hexdigest())
ck('B6 回读 BOARD CR==0',b2.count(b'\r')==0,b2.count(b'\r'))
ck('B7 回读 BOARD 行数 <=300',b2.count(b'\n')<=300,b2.count(b'\n'))
ck('B8 回读 BOARD 含第 229 轮', '第 229 轮'.encode() in b2)
ck('B9 回读 BOARD sha==预期',hashlib.sha256(b2).hexdigest()==hashlib.sha256(nb).hexdigest())
print('[WROTE] GOAL %d->%d B sha=%s'%(len(g),len(ng),hashlib.sha256(ng).hexdigest()[:16]))
print('[WROTE] LOCK %d->%d B sha=%s'%(len(l),len(nl),hashlib.sha256(nl).hexdigest()[:16]))
print('[WROTE] BOARD %d->%d B lines=%d sha=%s'%(len(b),len(nb),nb.count(b'\n'),hashlib.sha256(nb).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
