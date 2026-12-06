# -*- coding: utf-8 -*-
"""R230 四件套落盘：R14 §2.238 / GOAL §1288 / LEAD_LOCK QZH / STATUS_BOARD 第 230 轮
纪律：R17_LEAD_BASELINE wx 独占备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验"""
import os, hashlib
BASE = '/home/t628/projects/ra2-campaign-forge/lead'
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
TARGETS = {
 'R14':   (os.path.join(BASE, 'next_re_20261117_r14/R14_COMMON.md'), '30ab17dd', 1081, 16311, 2038863),
 'GOAL':  (os.path.join(BASE, 'GOAL_THREE_TARGETS_20261018.md'),     '1cd22bad', 337, 49425, 5537917),
 'LOCK':  (os.path.join(BASE, 'LEAD_LOCK'),                          '2ed3f62e', 137, 9195, 1586247),
 'BOARD': (os.path.join(BASE, 'next_re_20261117_r14/STATUS_BOARD.md'), None,     0,   249, 77700),
}

R14 = """
## 2.238 · R230（2026-11-29）· obj+0x14 子对象溯源 = 0x4036c0 工厂（0x4035f0 池分配 + 0x402440 激活）· 三回调语义定案（0x4079c0 尺寸重算 / 0x407a30 ≡ 0x407a60 计时打点复制体）· 0x409360 + 0x4093c0 + 0x4093f0 = QPC/timeGetTime 双实现计时抽象层 · 0x407860 分配尺寸订正为 0xf8（0x1b58 是默认容量参数）

**一 · obj+0x14 子对象溯源（R229 待办④前半：结构闭合、命名开放）.** `0x4078c9 call 0x4036c0` → `0x4078ce mov dword ptr [ebx+0x14],eax`，故 `0x407860` 的 `+0x14` 子对象由 `0x4036c0` 工厂产出。工厂体 15 条 `[0x4036c0,0x4036e2)`：`push esi` / `push edi` / `mov edi,edx` / `mov edx,1` / `call 0x4035f0` / `mov esi,eax` / `test esi,esi` / `je 0x4036dd` / `mov edx,edi` / `mov ecx,esi` / `call 0x402440` / `mov eax,esi` / `pop edi` / `pop esi` / `ret`。到达面 3 口径同址：工厂 1 处 = `0x4078c9`（e8 暴力 / 线性对齐 / ALIGNED 表）；`0x402440` 1 处 = `0x4036d8`（工厂内）；`0x4035f0` 2 处 = `0x4036c9`（工厂内）+ `0x405b68`。

**二 · 0x4035f0 = 池分配器（72 条 `[0x4035f0,0x4036ba)`）.** `sub esp,0xc` / `mov ebx,edx` / `cmp ebx,-1`（−1 归一为 1）/ `mov edi,0x7f`（上限）/ `add ecx,0xf8`（请求尺寸 + 0xf8 头）/ `or esi,-1`（最小差初值）/ `call 0x4073c0`（取链首；体 9 条，含 `cmp eax,[eax+8]` 自环校验，失败返回 0）/ 主循环 `cmp dword [eax+0xc],ebx` 匹配键 → `test byte [eax+0xa4],0x15` 标志分两路（`test ... ,1` 走 `[eax+0xa0]` 上限择优；否则走 `[eax+0xdc]` 差值 `cmp ebx,0x666` 阈值择优）→ `call 0x4073e0`（下一节点，与 `0x4073c0` 同体 9 条）推进 → 出口 `mov eax,[esp+0x18]`。体内触及 ecx 的只有 `add ecx,0xf8` 一处（此后 ecx 全被覆盖为 `[eax+0xa0]`/`eax`）⇒ ecx 是 this 而非尺寸。

**三 · 0x402440 = 对象激活函数（24 条 `[0x402440,0x402497)`，非 ctor）.** `push esi` / `mov esi,ecx` / `mov eax,[esi+0xd4]` / `mov dword [esi+0xc],edx`（存键，工厂传入 1）/ `call dword [eax+0x28]` / `test byte [esi+0xa4],5` / 条件 `call dword [edx+0x10]` / `call dword [eax+0x2c]` / `mov eax,[esi+0xbc]` 非空则 `call eax` / `mov dword [esi+0x168],0` / `or dword [esi+0xa4],8`。关键：`0x402440` 体内 vftable 立即数安装 0 处，`0x4036c0` 亦 0 处，并且两者的全部调用者中带 vftable 安装者 0 个 ⇒ 三个函数全都依赖 `[esi+0xd4]` 处已存在的虚表工作，`obj+0x14` 子对象的类名仍未取得（结构闭合、命名开放）。

**四 · 三回调语义定案（R229 待办④后半关闭）.** 三槽装载点 `0x407952`/`0x40795f`/`0x40796c`，imm32 位于指令首 +6：`c7 81 b0000000 c0794000` / `c7 82 b8000000 307a4000` / `c7 80 bc000000 607a4000` ⇒ `0x4079c0`/`0x407a30`/`0x407a60`。三址在 .text 的 imm32 各恰 1 次（`0x407958`/`0x407965`/`0x407972`），均不属任何 vftable 槽。①`0x4079c0`（27 条）= 尺寸重算回调：`mov edi,ecx` / `mov esi,[edi+0xc0]`（反查 owner）/ `mov edx,[esi+0x90]` / `mov ecx,[esi+0x38]` / `call 0x4091c0` / `call 0x409310` / 取 `[esi+0xa0]` 与 `[[esi+0x38]+8]` 比较后钳制 `[esi+0x90]` / 写 owner `+0x174`/`+0x178` = 钳制值、`+0x170` = `[[esi+0x38]+4]` / 返回 0。②`0x407a30`（14 条 / 0x2e B）与 `0x407a60`（14 条 / 0x2e B）是字节级同源复制体：逐字节比较仅 `+0xe` 一字节不同（rel32 低字节 6e vs 3e，其余 0x2d B 全同），两体 call 目标同为 `0x4093b0`；体为 `mov esi,[ecx+0xc0]` / `test byte [esi+0xc],3` / 条件 `call 0x4093b0` → `mov [esi+0x20],eax` + `mov [esi+0x24],edx`（64 位毫秒时间戳对）/ `and al,0xf8` 清位 / `mov [esi+0x80],0` / 返回 0。③回指：`0x407949 mov [eax+0xc0],ebx`（[sub+0xc0] = obj）。

**五 · 计时抽象层（新取得）.** `0x4093b0`（7 条）= 函数指针转发器：`mov eax,[0x87e848]` / `test eax,eax` / `je 0x4093bb` / `jmp eax` / `xor eax,eax` / `xor edx,edx` / `ret`（槽为空则返回 (0,0)）。槽的两处写站属一次性初始化块 `0x409360`：`sub esp,8` → `lea eax,[esp]` → `call [0x7e11d8]`（IAT QueryPerformanceFrequency）→ `test eax,eax` / `je 0x4093a1`；成功支路压 `0,0x3e8,freq_hi,freq_lo` → `call 0x7c92d0`（70 条 64 位无符号除，含 neg/sbb 补偿）→ 商写 `[0x87e828]`、余写 `[0x87e82c]`（= ticks per ms）→ `mov dword [0x87e848],0x4093c0`；失败支路 `mov dword [0x87e848],0x4093f0`。`0x4093c0`（15 条）= QPC 实现：`sub esp,8` / `lea eax,[esp]` / `call [0x7e11d4]`（IAT QueryPerformanceCounter）/ 读 `[0x87e82c]`+`[0x87e828]` / `call 0x7c92d0` ⇒ 计数器 ÷ ticks-per-ms = 毫秒。`0x4093f0`（40 条）= timeGetTime 回退实现：`mov ebp,[0x7e1530]`（IAT timeGetTime）+ `call ebp` / 与旧值比较，回绕则 `inc edi` / 进位写回 `[0x7e1764]`(高) + `[0x7e1760]`(低) / 出口 `mov eax,[0x816320]` + `mov edx,[0x816324]`（.data 相邻 dword，初值 0 / 1）。IAT 实测锚点：`0x7e11d4`=QueryPerformanceCounter、`0x7e11d8`=QueryPerformanceFrequency、`0x7e1530`=timeGetTime、`0x7e11e8`=EnterCriticalSection、`0x7e11ec`=LeaveCriticalSection、`0x7e11e0`=CloseHandle、`0x7e11e4`=DeleteCriticalSection；导入表 372 条，`0x87e848`/`0x87e728`/`0x816320` 非 IAT。

**六 · 0x407860 尺寸口径订正（R229 ③的尺寸句）.** R229 记「对象尺寸 0x1b58」，实测分配请求是 `0x40789c push 0xf8`（0xf8 = 248 B），`0x1b58` 是 `0x40787d mov eax,0x1b58` 的默认容量参数：`0x407876 mov esi,[esp+0x18]` 取请求值，经 `0x407882 ja 0x40789c` / `0x407888 cmp ecx,ebp` + `0x40788a jbe 0x407896` / `0x407892 cmp ecx,eax` + `0x407894 jae 0x40789c` 四路判定后 `0x407896 mov [esp+0x18],eax` + `0x40789a xor esi,esi` 回落默认值 ⇒ 钳制结果写 `[ebx+0x18]`（`0x4078f9`）、原请求写 `[ebx+0x1c]`（`0x4078fc`）。0xf8 对象字段写 7 处：`+0x10`/`+0x14`/`+0x18`/`+0x1c`/`+0x30`/`+0x80`/`+0x88`。函数体 109 条 `[0x407860,0x4079bb)`、3 个 ret 立即数均 8（`0x407872`/`0x40798e`/`0x4079b8`）、`rep stosd` 清 0x3e dword = 0xf8 B（与分配尺寸自洽）。体内 call 10 条：`0x7c8e17`(分配) / `0x4072d0` / `0x4036c0`(子对象工厂) / `0x4084e0` / `0x4085a0` / `0x4087f0` / `0x407a90` / `[0x7e11e8]`(EnterCriticalSection) / `0x407440`(链表插入) / `[0x7e11ec]`(LeaveCriticalSection)。`0x1b58` 在 .text 的 imm32 仅 `0x40787e` 一处（另一处 `0x84a248` 在 .data）。

**七 · 0x4072d0 定性（订正本轮自错 E3）.** `0x4072d0` 体恰 4 条 / 0xd 字节：`mov dword [ecx],ecx` / `mov dword [ecx+4],ecx` / `mov dword [ecx+8],0` / `ret`，字节 `89 09 89 49 04 c7 41 08 00 00 00 00 c3`；不安装 vftable（体内无任何镜像地址常量），是自引用链表哨兵头初始化（同类 `0x4072c0` 三槽都指自身）。到达面 15 处。R230 早期脚本曾据 `0x4078b8 call 0x4072d0` 误判它是 obj+0x14 生产者，实为 `0x407860` 在自己的 `+0x0` 处建哨兵头（`mov ecx,ebx` 传入的就是 `0x407860` 的 this）。

**八 · 跨家族（§2.12 规则 D 全复算）.** exec `#614`（hy4，11 回合 / 4.0 分钟，无 OVERTIME）四条结论：T1 四到达点 this 一律「来自前序调用返回值」（类别 C，4/4）——主会话复算一致（`0x5bc8c6`/`0x720724`/`0x7522f4`/`0x752adf` 均为 `call 0x407010`，即 `mov eax,[0x87e728]` 的全局池单例 getter）；T2 三 imm32 字符串为 Music Stream / EVA Stream / Taunt Stream——复算一致，且其指出真正的 `call 0x408080` 在锚点 +7 正确（`0x72073e`/`0x752311`/`0x752afc`）；T4 `[reg+0xb0/b8/bc]` 间接 call 分别 41/21/65 条——复算一致（对照 `[reg+0xc4]` = 31 条）；`0x7c8e17` 定性「非 inline memset/memcpy 展开体、读 eax 作尺寸」——复算一致（体 6 条：`push 1`/`push [esp+8]`/`call 0x7c9442`/`pop`/`pop`/`ret`）。审计 `#615`（deepseek，10 回合 / 2.87 分钟，无 OVERTIME）12 条断言 11 TRUE / 1 FALSE：FALSE 为 A2——其判「每处前 2 条指令均为 `mov ecx,eax` 与 `call 0x407010`」的字面顺序不成立（实测一律 `call 0x407010 → mov ecx,eax → call 0x407860`），并明确指出这是主会话卡面措辞错；主会话复算确认审计员正确，按顺序口径订正（`m11` S3-1 以此断言通过）。其另指出 A3 说「首 8 字节」却列 9 字节（`51 53 55 33 ed 89 4c 24 08` 共 9 B）——措辞错、字节对，一并订正。其 Q1/Q2/Q3 三问（`0x4072d0` 4 条不装 vftable、IAT 372 条且 `0x87e848` 不在其中、`0x407860` 体内 call 10 条）主会话全部复算一致。

**九 · 本轮自错 6 条（0 进结论）.** E1 `m3` T1-1 假定 `0x407a30`/`0x407a60` 的 rel32 四字节都不同，实际差值 0x30 只改低字节（6e→3e），断言应为「差异仅 +0xe 一字节」；E2 `m3` T2 直接用指令首地址读 imm32，而 `c7 81 disp32 imm32` 的 imm 在指令首 +6，改 `dwh` 后三条全通过；E3 `m3` 把 `0x4072d0` 当 obj+0x14 生产者（实际是哨兵头初始化，真正生产者是 `0x4036c0` 工厂）；E4 `m4` T3-1 断言漏 `& 0xffffffff`（rel32 加法在 Python 无溢出）致假 FAIL；E5 `m2` T3-1 用 `push 0x1b58` 找分配站得 0 命中，实际形态是 `mov eax,0x1b58`；E6 `m11` S5-2 把 `c7 05 addr imm32` 的 imm 位置写成指令首、S5-5 用 `[-6:-4]` 切片取出口致假 FAIL，改「解码后按 op_str 匹配」后全通过。

**十 · 判据.** `_r230/` 取证脚本 m1..m14（m1_recon / m2_class / m3_sub14 / m4_factory / m5_deep / m6_full / m7_iat / m8_recheck / m9_sem / m10_factory_users / m11_final / m12_pool / m13_qpc / m14_timer）+ 子代理产物 x1_exec.txt（440 行）/ a1_audit.txt（292 行，末行 AUDIT_DONE）。结论套件 `m11_final.py` 62 断言 / 0 FAIL（S0 5 + S1 6 + S2 10 + S3 3 + S4 7 + S5 5 + S6 3 + S7 4 + S8 16 + S9 4，其中 S9 四条为负样本反控），`m14_timer.py` 11 断言 / 0 FAIL。全段线性扫描一律 `md.disasm_lite()`（INS = 1394186 条），无整段 detail=True。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

**未取得**：① obj+0x14 子对象的类名（结构已闭合：`+0xc` 键、`+0xd4` 虚表、`+0xa4` 标志、`+0x168`，但镜像内无任何 vftable 安装点）；② `0x4035f0` 池的宿主类型（`add ecx,0xf8` 头、0x7f 上限、0x666 阈值三项常量语义）；③ `0x4093f0` 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主结构（非 IAT，疑似 CRT 的 64 位计时器对）；④ `0x4dc760` 三段链中间对象与宿主的类（R229 遗留）；⑤ `+0x0c` 守卫字节置位者（R228 遗留）。
"""

GOAL = """
## §1288 · R230（2026-11-29）· obj+0x14 子对象溯源 = 0x4036c0 工厂（0x4035f0 池分配 + 0x402440 激活）+ 三回调语义定案（0x4079c0 尺寸重算 / 0x407a30 ≡ 0x407a60 计时打点复制体）+ 计时抽象层 QPC/timeGetTime 双实现（0x409360 初始化 + 0x4093c0 / 0x4093f0）+ 0x407860 分配尺寸订正为 0xf8

- **目标一（gamemd.exe 静态本体，R229 待办③④推进）**：
  1. 【obj+0x14 子对象 = 0x4036c0 工厂产物】`0x4078c9 call 0x4036c0` → `0x4078ce mov [ebx+0x14],eax`。工厂 15 条：`mov edx,1` + `call 0x4035f0`（池分配）+ `call 0x402440`（激活）。`0x4035f0` 体 72 条含 `add ecx,0xf8`（头尺寸）、`mov edi,0x7f`（上限）、`0x666` 阈值、链表遍历 `0x4073c0`/`0x4073e0`。`0x402440` 体 24 条：`mov [esi+0xc],edx` 存键、`mov eax,[esi+0xd4]` 取虚表、`call [eax+0x28]`/`[edx+0x10]`/`[eax+0x2c]`/`[esi+0xbc]`、`or dword [esi+0xa4],8`。到达面：工厂 1 处（0x4078c9）、`0x402440` 1 处（0x4036d8）、`0x4035f0` 2 处（0x4036c9 / 0x405b68）。三函数体内 vftable 安装 0 处、调用者亦 0 处 ⇒ 类名仍未取得（结构闭合、命名开放）。
  2. 【三回调语义定案】三槽装载 `0x407952`/`0x40795f`/`0x40796c`（imm32 在指令首 +6，字节 `c7 81 b0000000 c0794000` 等），imm32 在 .text 各恰 1 次（0x407958 / 0x407965 / 0x407972），三址均不属任何 vftable 槽。`0x4079c0`（27 条）= 尺寸重算：`mov esi,[edi+0xc0]` 反查 owner、`call 0x4091c0`/`0x409310` 后钳制 `[esi+0x90]`、写 owner `+0x170`/`+0x174`/`+0x178`。`0x407a30` 与 `0x407a60` 各 14 条 / 0x2e B，逐字节仅 +0xe 一字节不同、call 目标同为 `0x4093b0`；体为 `test byte [esi+0xc],3` + 时间戳对 `[esi+0x20]`/`[esi+0x24]` + `and al,0xf8` + `[esi+0x80]=0`。三回调经 `0x407949 mov [eax+0xc0],ebx` 回指 owner。
  3. 【计时抽象层新取得】`0x4093b0`（7 条）= `jmp [0x87e848]` 转发器，槽空返回 (0,0)。`0x409360` 一次性初始化：`call [0x7e11d8]`(QueryPerformanceFrequency) → 成功则压 0 / 0x3e8 / freq_hi / freq_lo + `call 0x7c92d0`（70 条 64 位无符号除）算 ticks-per-ms 存 `[0x87e828]`/`[0x87e82c]` 并装 `0x4093c0`；失败装 `0x4093f0`。`0x4093c0`（15 条）= QPC 计数器 ÷ ticks-per-ms = ms；`0x4093f0`（40 条）= `call ebp`（`[0x7e1530]`=timeGetTime）+ 回绕进位到 `[0x7e1764]`/`[0x7e1760]`，出口 `[0x816320]`/`[0x816324]`（.data 相邻 dword，初值 0/1）。IAT 372 条，锚点 `0x7e11d4`=QPC、`0x7e11d8`=QPF、`0x7e1530`=timeGetTime、`0x7e11e8`=EnterCriticalSection、`0x7e11ec`=LeaveCriticalSection、`0x7e11e0`=CloseHandle、`0x7e11e4`=DeleteCriticalSection。
  4. 【0x407860 尺寸口径订正】分配请求为 `0x40789c push 0xf8`（0xf8 B），`0x1b58` 是 `0x40787d mov eax,0x1b58` 的默认容量参数（四路 ja/jbe/jae 判定后 `0x407896 mov [esp+0x18],eax` 回落），钳制值写 `[ebx+0x18]`、原请求写 `[ebx+0x1c]`。体 109 条、3 个 ret 8、`rep stosd` 清 0x3e dword = 0xf8 B（与分配自洽）、字段写 7 处 +0x10/+0x14/+0x18/+0x1c/+0x30/+0x80/+0x88、体内 call 10 条。
  5. 【0x4072d0 定性】4 条 / 0xd B 自引用链表哨兵头（`mov [ecx],ecx` / `[ecx+4],ecx` / `[ecx+8],0` / `ret`），不装 vftable，到达 15 处；非 obj+0x14 生产者（本轮自错 E3 订正）。
- **目标二（门禁）**：本轮未投；`check_disc`（canonical，GATE_VER=R166）实跑 exit 0、live checks 31、C16 末节 236 pinned、C19 91024a48/341650/R17_R131_FACTINDEX_V609、C20 三路 realpath 一致。
- **目标三（台账）**：本轮未投；F23/F35 grade 裁定与 V560 CSV 引号转义裁定仍挂起（coverage.tsv / function_atlas.tsv 不可读 ⇒ 禁预估回填）。
- **跨家族（§2.12 规则 D）**：exec `#614`（hy4，11 回合 / 4.0 分钟，无 OVERTIME）四条结论复算一致（四到达点 this 类别 C 4/4、三字符串 Music/EVA/Taunt Stream、`[reg+0xb0/b8/bc]` = 41/21/65、`0x7c8e17` 非 inline 展开体）；审计 `#615`（deepseek，10 回合 / 2.87 分钟，无 OVERTIME）11 TRUE / 1 FALSE，FALSE 为 A2（主会话卡面把 `call 0x407010 → mov ecx,eax → call 0x407860` 的顺序写成「前 2 条均为 mov/call」），复算确认审计员正确并已订正；另指出 A3「首 8 字节」实列 9 字节（措辞错、字节对）。三问 Q1/Q2/Q3 复算一致。
- **判据**：`_r230/m1..m14` 14 个脚本；结论套件 `m11_final.py` 62 断言 / 0 FAIL（S0 5 + S1 6 + S2 10 + S3 3 + S4 7 + S5 5 + S6 3 + S7 4 + S8 16 + S9 4 反控）、`m14_timer.py` 11 断言 / 0 FAIL。INS = 1394186 条（md.disasm_lite() 全段，无整段 detail=True）。
- **自错 6 条（0 进结论）**：E1 rel32 差值只改低字节（误判四字节全变）；E2 `c7 81 disp32 imm32` 的 imm 在指令首 +6（误用指令首地址读）；E3 `0x4072d0` 误判为 obj+0x14 生产者；E4 rel32 断言漏 `& 0xffffffff`；E5 用 `push 0x1b58` 找分配站得 0 命中（实为 `mov eax,0x1b58`）；E6 `c7 05 addr imm32` imm 位置与 `[-6:-4]` 切片致假 FAIL。
- **未取得**：① obj+0x14 子对象类名（无 vftable 安装点）；② `0x4035f0` 池宿主类型（0xf8 头 / 0x7f 上限 / 0x666 三常量语义）；③ `0x4093f0` 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主结构（非 IAT，疑似 CRT 计时器对）；④ `0x4dc760` 三段链中间对象与宿主类（R229 遗留）；⑤ `+0x0c` 守卫字节置位者（R228 遗留）。
"""

LOCK = """
**QZH1. 🔴 obj+0x14 子对象 = 0x4036c0 工厂产物（R229 待办④前半：结构闭合、命名开放）.** `0x4078c9 call 0x4036c0` → `0x4078ce mov dword ptr [ebx+0x14],eax`。工厂 `0x4036c0` 15 条 `[0x4036c0,0x4036e2)`：`push esi` / `push edi` / `mov edi,edx` / `mov edx,1` / `call 0x4035f0` / `mov esi,eax` / `test esi,esi` / `je 0x4036dd` / `mov edx,edi` / `mov ecx,esi` / `call 0x402440` / `mov eax,esi` / `pop edi` / `pop esi` / `ret`。到达面：工厂 1 处 `0x4078c9`（e8 暴力 / 线性对齐 / ALIGNED 三口径同址）、`0x402440` 1 处 `0x4036d8`、`0x4035f0` 2 处 `0x4036c9` + `0x405b68`。

**QZH2. 🔴 0x4035f0 = 池分配器（72 条 `[0x4035f0,0x4036ba)`）.** `cmp ebx,-1` → 归一 1；`mov edi,0x7f` 上限；`add ecx,0xf8`（请求尺寸 + 0xf8 头）；`or esi,-1`；`call 0x4073c0`（取链首，体 9 条含 `cmp eax,[eax+8]` 自环校验）；主循环 `cmp [eax+0xc],ebx` 匹配键 + `test byte [eax+0xa4],0x15` 标志判定 + `cmp ecx,edi` / `[eax+0xdc]` 差值 `cmp ebx,0x666` 阈值择优；`call 0x4073e0`（下一节点，与 `0x4073c0` 同体 9 条）推进；出口 `mov eax,[esp+0x18]`。体内触及 ecx 的仅 `add ecx,0xf8` 一处，此后 ecx 全被覆盖 ⇒ ecx 是 this 而非尺寸。

**QZH3. 🔴 0x402440 = 对象激活函数（24 条 `[0x402440,0x402497)`，非 ctor）.** `push esi` / `mov esi,ecx` / `mov eax,[esi+0xd4]` / `mov [esi+0xc],edx`（存键，工厂传 1）/ `call [eax+0x28]` / `test byte [esi+0xa4],5` / 条件 `call [edx+0x10]` / `call [eax+0x2c]` / `mov eax,[esi+0xbc]` 非空则 `call eax` / `mov [esi+0x168],0` / `or dword [esi+0xa4],8`。体内 vftable 立即数安装 0 处；`0x4036c0` 亦 0 处；两者全部调用者中带 vftable 安装者 0 个 ⇒ 三函数全依赖 `[esi+0xd4]` 处已存在的虚表 ⇒ 子对象类名仍未取得。

**QZH4. 🔴 三回调语义定案（R229 待办④后半关闭）.** 槽装载 `0x407952`/`0x40795f`/`0x40796c`，imm32 在指令首 +6，字节 `c7 81 b0000000 c0794000` / `c7 82 b8000000 307a4000` / `c7 80 bc000000 607a4000`；三址 imm32 在 .text 各恰 1 次（0x407958 / 0x407965 / 0x407972），均不属任何 vftable 槽。①`0x4079c0`（27 条）= 尺寸重算回调：`mov esi,[edi+0xc0]` 反查 owner、`mov edx,[esi+0x90]`、`mov ecx,[esi+0x38]` + `call 0x4091c0` + `call 0x409310`、`cmp eax,[ecx+8]` 后钳制 `[esi+0x90]`、写 owner +0x174/+0x178 = 钳制值、+0x170 = `[[esi+0x38]+4]`、返回 0。②`0x407a30` 与 `0x407a60` 各 14 条 / 0x2e B，逐字节仅 +0xe 一字节不同（rel32 低字节 6e vs 3e，其余 0x2d B 全同），两体 call 目标同为 `0x4093b0` ⇒ 字节级同源复制体；体为 `mov esi,[ecx+0xc0]` / `test byte [esi+0xc],3` / 条件 `call 0x4093b0` → `mov [esi+0x20],eax` + `mov [esi+0x24],edx`（64 位时间戳对）/ `and al,0xf8` / `mov [esi+0x80],0` / 返回 0。③回指：`0x407949 mov [eax+0xc0],ebx`。

**QZH5. 🔴 计时抽象层（新取得）.** `0x4093b0`（7 条）= 转发器 `mov eax,[0x87e848]` / `test eax,eax` / `je` / `jmp eax` / `xor eax,eax` / `xor edx,edx` / `ret`（槽 0 则返回 (0,0)）。`0x409360` 一次性初始化：`call [0x7e11d8]`(QueryPerformanceFrequency) → `test`/`je`；成功支路压 0 / 0x3e8 / freq_hi / freq_lo + `call 0x7c92d0`（70 条 64 位无符号除，含 neg/sbb）⇒ 商→`[0x87e828]`、余→`[0x87e82c]`（ticks per ms），`mov dword [0x87e848],0x4093c0`；失败支路 `mov dword [0x87e848],0x4093f0`。`0x4093c0`（15 条）= QPC 实现：`call [0x7e11d4]`(QueryPerformanceCounter) + 读 ticks-per-ms + `call 0x7c92d0` ⇒ 毫秒。`0x4093f0`（40 条）= timeGetTime 回退：`mov ebp,[0x7e1530]`(timeGetTime) + `call ebp`、回绕 `inc edi`、进位写 `[0x7e1764]`/`[0x7e1760]`、出口 `mov eax,[0x816320]` + `mov edx,[0x816324]`（.data 相邻 dword，初值 0/1）。IAT 372 条；`0x7e11e8`=EnterCriticalSection、`0x7e11ec`=LeaveCriticalSection、`0x7e11e0`=CloseHandle、`0x7e11e4`=DeleteCriticalSection、`0x7e11d4`=QPC、`0x7e11d8`=QPF、`0x7e1530`=timeGetTime；`0x87e848`/`0x87e728`/`0x816320` 非 IAT。

**QZH6. 🟡 0x407860 尺寸口径订正（R229 QZG 的「对象尺寸 0x1b58」句）.** 实测分配请求 `0x40789c push 0xf8`（0xf8 = 248 B）；`0x1b58` 是 `0x40787d mov eax,0x1b58` 的默认容量参数：`0x407876 mov esi,[esp+0x18]` → 四路 `ja 0x40789c` / `jbe 0x407896` / `jae 0x40789c` 判定 → `0x407896 mov [esp+0x18],eax` + `xor esi,esi` 回落；钳制值写 `[ebx+0x18]`（0x4078f9）、原请求写 `[ebx+0x1c]`（0x4078fc）。体 109 条 `[0x407860,0x4079bb)`、3 个 ret 8（0x407872 / 0x40798e / 0x4079b8）、`rep stosd` 清 0x3e dword = 0xf8 B（与分配自洽）、字段写 7 处 +0x10/+0x14/+0x18/+0x1c/+0x30/+0x80/+0x88、体内 call 10 条（0x7c8e17 / 0x4072d0 / 0x4036c0 / 0x4084e0 / 0x4085a0 / 0x4087f0 / 0x407a90 / [0x7e11e8] / 0x407440 / [0x7e11ec]）。`0x1b58` 在 .text 的 imm32 仅 0x40787e 一处。

**QZH7. 🟡 0x4072d0 定性（本轮自错 E3 订正）.** 4 条 / 0xd B：`mov [ecx],ecx` / `mov [ecx+4],ecx` / `mov [ecx+8],0` / `ret`，字节 `8909894904c7410800000000c3`；不装 vftable；到达 15 处；是自引用链表哨兵头初始化（同类 `0x4072c0` 三槽都指自身），非 obj+0x14 生产者。

**QZH8. 🟡 0x407860 四个 this 生产者调用点（audit#615 A2 订正的顺序口径）.** 四到达点 0x5bc8cd / 0x72072b / 0x7522fb / 0x752ae6，每处指令序列一律 `call 0x407010` → `mov ecx,eax` → `call 0x407860`（前序锚点 0x5bc8c6 / 0x720724 / 0x7522f4 / 0x752adf）。`0x407010` 体恰 2 条：`mov eax,dword ptr [0x87e728]` + `ret`（全局池单例 getter）。返回值落点：0x5bc8da→`[edx*4+0xabf114]` 数组槽、0x720732→`[ebx+0x2c]`、0x752302→`[0xb1d4cc]`、0x752aed→`[0xb1d4d8]`。

**QZH9. 🟡 跨家族（§2.12 规则 D 全复算）.** exec `#614`（hy4，11 回合 / 4.0 分钟，无 OVERTIME）四条：四到达点 this 一律「前序调用返回值」（类别 C 4/4）——复算一致；三 imm32 字符串 Music Stream / EVA Stream / Taunt Stream、`call 0x408080` 在锚点 +7——复算一致；`[reg+0xb0/b8/bc]` 间接 call 41/21/65 条（对照 `[reg+0xc4]`=31）——复算一致；`0x7c8e17`（6 条 push 1 / push [esp+8] / call 0x7c9442 / pop / pop / ret）「非 inline memset/memcpy 展开体」——复算一致。审计 `#615`（deepseek，10 回合 / 2.87 分钟，无 OVERTIME）11 TRUE / 1 FALSE：FALSE = A2，其判「每处前 2 条指令均为 mov ecx,eax 与 call 0x407010」的字面顺序不成立（实测 call 0x407010 → mov ecx,eax → call 0x407860），并明指这是主会话卡面措辞错；主会话复算确认审计员正确，`m11` S3-1 改按顺序口径断言并通过；其另指出 A3 称「首 8 字节」实列 9 字节（51 53 55 33 ed 89 4c 24 08）——措辞错、字节对。三问 Q1（0x4072d0 4 条不装 vftable）/ Q2（IAT 372 条、0x87e848 不在其中）/ Q3（0x407860 体内 call 10 条）主会话全部复算一致。

**QZH10. ⚪ 收口与门禁.** R14_COMMON §2.238 CR 保持 1081；GOAL §1288 CR 保持 337；本段 QZH CR 保持 137；STATUS_BOARD 第 230 轮 CR 保持 0（开局 249 行 < 260，不触发归档，ARCH CR 保持 2952）。门禁 `check_disc`（canonical，GATE_VER=R166）实跑 exit 0（live checks 31、C16 末节 236 pinned、C19 91024a48/341650/R17_R131_FACTINDEX_V609、C20 三路 realpath 一致）。CR 全绿，无孤儿进程。

**QZH11. ⚪ 未取得.** ① obj+0x14 子对象类名（+0xc 键 / +0xd4 虚表 / +0xa4 标志 / +0x168 已闭合，镜像内 vftable 安装 0 处）；② 0x4035f0 池宿主类型（0xf8 头 / 0x7f 上限 / 0x666 阈值三常量语义）；③ 0x4093f0 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主结构（非 IAT，疑似 CRT 64 位计时器对）；④ 0x4dc760 三段链中间对象与宿主类（R229 遗留）；⑤ +0x0c 守卫字节置位者（R228 遗留）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""

BOARD = """
## 🟢 R17 第 230 轮（2026-11-29）· obj+0x14 子对象溯源 = 0x4036c0 工厂（0x4035f0 池分配 + 0x402440 激活）+ 三回调语义定案 + 计时抽象层 QPC/timeGetTime 双实现 + 0x407860 分配尺寸订正为 0xf8

**取得（新事实 5 条 + 订正 2 条）.** ①🔴 **obj+0x14 子对象 = 0x4036c0 工厂产物（R229 待办④前半：结构闭合、命名开放）**：`0x4078c9 call 0x4036c0` → `0x4078ce mov [ebx+0x14],eax`；工厂 15 条 = `mov edx,1` + `call 0x4035f0`（池分配）+ `call 0x402440`（激活）；到达面 工厂 1 处 0x4078c9（三口径同址）、0x402440 1 处 0x4036d8、0x4035f0 2 处 0x4036c9 + 0x405b68。三函数体内 vftable 安装 0 处、调用者亦 0 处 ⇒ 类名仍未取得。
②🔴 **0x4035f0 = 池分配器（72 条）**：`add ecx,0xf8`（+0xf8 头）、`mov edi,0x7f` 上限、`test byte [eax+0xa4],0x15` 标志、`cmp ebx,0x666` 阈值、链表 0x4073c0 / 0x4073e0（各 9 条，含 `cmp eax,[eax+8]` 自环校验）；ecx 只做 `add ecx,0xf8` 后不再作尺寸 ⇒ ecx = this。
③🔴 **三回调语义定案（R229 待办④后半关闭）**：槽装载 0x407952 / 0x40795f / 0x40796c（imm32 在指令首 +6，`c7 81 b0000000 c0794000` 等），三 imm32 在 .text 各恰 1 次、均不属任何 vftable 槽。0x4079c0（27 条）= 尺寸重算（`[edi+0xc0]` 反查 owner → 0x4091c0 / 0x409310 钳制 `[esi+0x90]` → 写 owner +0x170/+0x174/+0x178）；0x407a30 ≡ 0x407a60（各 14 条 / 0x2e B，逐字节仅 +0xe 一字节不同、call 同指 0x4093b0）= 计时打点（`test byte [esi+0xc],3` → 时间戳对 `[esi+0x20]`/`[esi+0x24]` → `and al,0xf8` → `[esi+0x80]=0`）。
④🔴 **计时抽象层（新取得）**：0x4093b0 = `jmp [0x87e848]` 转发器（槽空返回 (0,0)）；0x409360 一次性初始化按 `[0x7e11d8]`(QueryPerformanceFrequency) 成败装 0x4093c0（QPC→ms，15 条，`call [0x7e11d4]`）或 0x4093f0（timeGetTime 回退，40 条，`mov ebp,[0x7e1530]` + 回绕进位 `[0x7e1764]`/`[0x7e1760]`，出口 `[0x816320]`/`[0x816324]` 初值 0/1）；ticks-per-ms 由 0x7c92d0（70 条 64 位无符号除，含 neg/sbb）算得存 `[0x87e828]`/`[0x87e82c]`。IAT 372 条七锚点已实测。
⑤🔴 **0x402440 = 激活函数（24 条，非 ctor）**：`mov [esi+0xc],edx` 存键、`mov eax,[esi+0xd4]` 取虚表、`call [eax+0x28]`/`[edx+0x10]`/`[eax+0x2c]`/`[esi+0xbc]`、`or dword [esi+0xa4],8`。
⑥🟡 **0x407860 尺寸口径订正（R229）**：分配请求 `push 0xf8`（0xf8 B），0x1b58 是 `0x40787d mov eax,0x1b58` 的默认容量参数（四路 ja/jbe/jae 判定后 0x407896 回落）；体 109 条、3 个 ret 8、`rep stosd` 清 0x3e dword = 0xf8 B（自洽）、字段写 7 处、体内 call 10 条。
⑦🟡 **0x4072d0 定性（本轮自错 E3 订正）**：4 条 / 0xd B 自引用链表哨兵头（8909894904c7410800000000c3）、不装 vftable、到达 15 处，非 obj+0x14 生产者。

**跨家族（§2.12 规则 D 全复算）**：exec `#614`（hy4，11 回合 / 4.0 分钟，无 OVERTIME）四结论复算一致（四到达点 this 类别 C 4/4 = `call 0x407010` 的返回值；三 imm32 = Music/EVA/Taunt Stream 且 `call 0x408080` 在锚点 +7；`[reg+0xb0/b8/bc]` = 41/21/65（对照 `[reg+0xc4]`=31）；0x7c8e17 6 条「非 inline 展开体」）。审计 `#615`（deepseek，10 回合 / 2.87 分钟，无 OVERTIME）11 TRUE / 1 FALSE：FALSE = A2——主会话卡面把 `call 0x407010 → mov ecx,eax → call 0x407860` 的顺序写成「前 2 条均为 mov/call」，审计员按字面顺序判 FALSE 正确，主会话复算采信并订正（m11 S3-1 改顺序口径通过）；另指出 A3 称「首 8 字节」实列 9 字节（措辞错、字节对）。三问 Q1/Q2/Q3 复算一致。
**自错 6 条 0 进结论**：E1 rel32 差值只改低字节（误判四字节全变）；E2 `c7 81 disp32 imm32` 的 imm 在指令首 +6（误用指令首地址 dwh）；E3 0x4072d0 误判为 obj+0x14 生产者（实为哨兵头，真正生产者 0x4036c0）；E4 rel32 断言漏 `& 0xffffffff`；E5 用 `push 0x1b58` 找分配站得 0 命中（实为 `mov eax,0x1b58`）；E6 `c7 05 addr imm32` imm 位置与 `[-6:-4]` 切片致假 FAIL。

**判据**：`_r230/` m1..m14 十四脚本 + x1_exec.txt(440 行) / a1_audit.txt(292 行末行 AUDIT_DONE)；结论套件 `m11_final.py` 62 断言 / 0 FAIL（S0 5 + S1 6 + S2 10 + S3 3 + S4 7 + S5 5 + S6 3 + S7 4 + S8 16 + S9 4 反控）、`m14_timer.py` 11 断言 / 0 FAIL。INS = 1394186 条，全程 md.disasm_lite()，无整段 detail=True，无孤儿进程。

**收口**：R14_COMMON §2.238 CR 保持 1081；GOAL §1288 CR 保持 337；LEAD_LOCK QZH CR 保持 137；STATUS_BOARD 第 230 轮 CR 保持 0（开局 249 行 < 260 不触发归档，ARCH CR 保持 2952）。
门禁实跑 exit 0：`check_disc`（canonical，GATE_VER=R166）live checks 31、C16 末节 236 pinned、C19 91024a48/341650/R17_R131_FACTINDEX_V609、C20 三路 realpath 一致。
"""


def append(key, text):
    path, oldsha, cr, lf, nbytes = TARGETS[key]
    old = open(path, 'rb').read()
    body = text.encode('utf-8')
    assert b'\r' not in body, key + ' 新增文本含 CR'
    assert text.startswith('\n') and text.endswith('\n') and '\n\n\n' not in text, key + ' 边界'
    if oldsha:
        assert hashlib.sha256(old).hexdigest()[:8] == oldsha, (key, 'sha 不符', hashlib.sha256(old).hexdigest()[:8], oldsha)
    assert old.count(b'\r') == cr, (key, 'CR 不符', old.count(b'\r'), cr)
    if lf is not None:
        assert old.count(b'\n') == lf, (key, 'LF 不符', old.count(b'\n'), lf)
    assert len(old) == nbytes, (key, '字节不符', len(old), nbytes)
    bpath = os.path.join(BAK, os.path.basename(path) + '.before_r230_%s_20261129.bak' % key)
    fd = os.open(bpath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert open(bpath, 'rb').read() == old
    new = old + body
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new
    print('%s OK  bak=%s  %d -> %d B  CR %d  LF %d  sha %s' % (
        key, os.path.basename(bpath), len(old), len(back), back.count(b'\r'), back.count(b'\n'),
        hashlib.sha256(back).hexdigest()[:8]))


append('R14', R14)
append('GOAL', GOAL)
append('LOCK', LOCK)
append('BOARD', BOARD)
