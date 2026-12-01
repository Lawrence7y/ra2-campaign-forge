import hashlib, time
SEC = """## R274（2026-12-01）· .detour 读侧定位：读它的代码不在宿主里，而在 xyr.dll / xwis.dll 内；两宿主记录列表为空

**问题与判别观察.** R273 已证宿主代码不引用 .detour（唯一镜像内指针是 PE 头 DD[1]）。剩余问题：没人读它，它服务谁？互斥二选一：①若 .detour 是某第三方 DLL 的私有通道，该 DLL 内必有「按节名找节 → 校验 magic → 遍历记录 → 改写被指地址」完整链；②若只是注入器死产物，任何被加载模块里都找不到读它的代码。

**主结果 A（XYR.dll 内有完整读侧，11 段地址+字节全实测）.** ①DllMain 派发 0x1002ad2d `8b 5d 10` / 0x1002ad30 `53` / 0x1002ad31 `56` / 0x1002ad32 `ff 75 08` / 0x1002ad35 `e8 56 0e fe ff` → call 0x1000bb90(hInst, reason, reserved)；全 .text 对该目标的 e8 调用**仅 2 处**（另一处 0x1002ad4d，为 reason==1 且首调返回 0 的回滚路径）。②装配器 0x1000bb90 七条：`83 7d 0c 01` / `75 0a` / call 0x10025fc0 / `e8 dd fe ff ff`→0x1000ba80 / `b0 01` / `c2 0c 00`。③读侧入口 0x10025fc0：`68 c8 f3 03 10`（push 16 字节 key 0x1003f3c8）+ call 0x10025f70；返回值与 [ebp-4] 都非 0 才 call 0x10026000(rec,size)。④迭代器 0x10025f70：push 0 + call 0x10025b30 取首条，非 0 则每次 push [ebp+0xc]/[ebp+8]/rec 后 call 0x10025c80；链尾 push 0x7e + SetLastError。⑤模块枚举 0x10025b30：VirtualQuery 循环（起点参数 +0x10000、步长 AllocationBase），校验 MZ(0x5a4d)/e_lfanew>=0x40/PE(0x4550)。⑥节名定位 0x10025910：参数 0 时 `ff 15 c0 f0 03 10`（IAT 0x1003f0c0 = GetModuleHandleW）取宿主基址；节表 = pe + `[pe+0x14]`(SizeOfOptionalHeader) + 0x18；0x28 步长逐节用 0x1002b680（strcmp 体，逐 4 字节比）与 0x1003f3e8 比较。⑦节名常量 0x1003f3e8 = `2e 64 65 74 6f 75 72 00` = ".detour"；命中后还要求节项 +0xc(VirtualAddress) 与 +0x10(SizeOfRawData) 均非 0。⑧记录校验 0x10025c80：`8b 45 e0` / `83 38 40`（[rec]>=0x40）/ `8b 4d e0` / `81 79 04 44 74 72 00`（[rec+4]==0x727444 = "Dtr\\0"）。⑨记录遍历 0x10025d24..0x10025efe：cursor=base+[rec+8]、end=base+[rec+0xc]、stride=[cursor]，16 字节 key 比 cursor+8..cursor+0x17，命中则 *out=[cursor]-0x18 并返回 cursor+0x18；未命中 `add ecx,[eax]`（stride=0 时无边界检查、死循环）。⑩补丁器 0x10026000：`[rec]==0x678` 且 `[rec]<=size` 否则 push 0xc1 + SetLastError 返回 0；`ff 15 98 f0 03 10`（IAT 0x1003f098 = VirtualProtect）参数 = ([rec+0x10], [rec+4], 0x40 = PAGE_EXECUTE_READWRITE)；三块 memcpy 分别 dst/src/n = ([rec+0x10], rec+0x1c, [rec+4]) / ([rec+0x14], rec+0x5c, [rec+8]) / ([rec+0xc], rec+0x664, 且 [rec+0x18] 非 0 才走)。⑪memcpy 0x1002ae00 参数映射：`push edi;push esi;mov esi,[esp+0x10];mov ecx,[esp+0x14];mov edi,[esp+0xc]` ⇒ arg1=dst、arg2=src、arg3=n。

**主结果 B（两宿主记录列表为空，读侧每次零副作用返回）.** gamemd .detour RVA 0x793000 / raw 0x497000 / vsz 0x2718 / rsz 0x3000，清单 [0]=0x40（>=0x40 过）、[1]=0x727444（=="Dtr\\0" 过）、[8]=[0xc]=0x25c0 ⇒ 记录区间 [0x25c0,0x25c0) 跨度 **0 字节**，cursor==end，循环体一次不进，走 0x10025f03 `push 6` + SetLastError(6) 返回 0；game.exe 同构（RVA 0x743000 / raw 0x447000 / vsz 0x26c8 / [8]=[0xc]=0x2570）。⇒ 两侧同时成立才解释得通：宿主不读 .detour（R273）、读它的代码在 xyr 里、记录为空故不产生任何可见改写。**据此订正 R273 结论 H**：「导入 xyr 只为让它被加载」应改为「被加载后在 reason==1 执行一次 .detour 读侧，因记录列表为空而无副作用」。

**主结果 C（xyr 与 xwis 读侧同源，字节级）.** 以 `81 79 04 44 74 72 00`（Dtr 比较）为中心做双向逐字节比较：XYR 0x10025a37..0x10025aa3 与 xwis 0x10033be7..0x10033c53 **共 108 字节完全相同**（向前 73 + 向后 35）。0x727444 在本镜像 .text 的出现：XYR 2 处（0x10025a80 / 0x10025cfa）、xwis 2 处（0x10033c30 / 0x10033eac），**四处 opcode 全为 0x81（cmp），两镜像均无任何 mov/push 写点** ⇒ 读侧同源可证，**生成侧静态不可证**。

**主结果 D（16 字节 key 不专属，负控否证「工具指纹」）.** key = `ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f`（XYR 0x1003f3c8）。ra2bench **268 个文件全扫命中 4 个**：XYR.dll(1)、xwis.dll(1)、xwis0.dll(1)、ddraw.dll(1)；gamemd.exe / game.exe / Blowfish.dll / Wolapi.dll 均 0。ddraw.dll 的该常量位于 .rdata（fileoff 0x428a8），代码零引用，且 ddraw 只有 .detourc/.detourd 两个诱饵节名、无 "Dtr\\0" ⇒ key 只是同族代码库共享常量，不能作工具指纹。

**主结果 E（订正 R273 结论 F 的命中口径）.** R273 报「对齐 13 命中，13/13 +2=0xb9、13/13 +3=0x00」。本轮推到底：区间 [0xb93000,0xb95718) 在 .text 的逐字节命中 **59 处，59/59 满足 +2=0xb9 且 +3=0x00**；机制是这 59 处全部落在 `mov ecx,imm32`（opcode b9）指令**前 2 字节**的窗口上，dword 形如 0x00b9_LLLL，高 16 位恒 0x00b9 只因下一条是 b9 且其 imm<0x10000。逐个复核 13 个对齐命中：10 个是 `b9 00 1b ac 00`（mov ecx,0xac1b00，全 .text 该指令 49 处）的窗口，另 3 个分别是 0x711b96 `b9 00 eb a8 00`、0x7823ce `b9 00 79 b7 00`、0x7ab792 `b9 00 02 00 00` 的窗口，**13/13 全由同一条 b9 规则解释**；.rsrc 的 2 处同形（`00 50 b9 00 67 00 20 00` / `00 50 b9 00 78 00 20 00`）亦然。⇒ 结论加强为「gamemd.exe 全镜像不存在指向 [0xb93000,0xb95718) 的立即数或指针」；R273 的「13 处」不是 13 个可疑引用，而是 59 个巧合里 4 字节对齐的那 13 个。R273 那条「前 1 字节 0/13 属 imm32 操作码集」本轮复算仍成立（13 个前导字节 = 18/24/0c/00/20/14/14/14/14/28/74/11/50），但它是**误打误撞**成立的——真正解释与前一字节无关。

**主结果 F（判据 2 闭合：XYR 静态不可证改写宿主 .text）.** XYR .text 全扫描得 33111 个带 0x 前缀操作数，落 [0x400000,0xb95718) 的 12 个：0x1000168c `mov esi,[0x887310]`、0x10001698 `push [0x887308]`、0x10001f01 `mov [ebp-0x12c],0xb779d4`、0x1000ba40 `cmp [0xa8b238],4`、0x1000ba49 `mov eax,[0xa8ed84]`、0x1000baf4/bb15/bb30/bb4b `mov [ebp-4],0x48e0b0/0x49f620/0x52ddba/0x537bc0`、0x1000edf2 `mov [esp+0x18],0x807fff`、0x10025a80/0x10025cfa `cmp [ecx+4],0x727444`。两条独立判据：①**全部 12 处都不在 .reloc 表内**（重定位条目 6233 个，逐个比对这些 RVA 均未命中）⇒ 不是可重定位宿主指针；②调用图 BFS（根 = DllMain 0x1002aca5 / 派发器 0x1002acc8 / TLS 回调 0x10029060，可达 551 个地址）**只有 0x1000ba40 可达**，其余 11 处不可达；而 0x1000ba40 体是 `cmp ds:0xa8b238,4 / jne / mov eax,ds:0xa8ed84 / mov ecx,0x1518 / cdq / idiv ecx / cmp edx,0x708 / jne / push 0 / call 0x10001660 / jmp [0x1004d44c]`，形态为「helper 进程分派器 + 尾跳本地跳板」，与读侧无关、也不改写宿主 .text。

**正反控.** P1 正控：0x1003f3e8 字节实读为 ".detour\\0"、0x10025fcb 前 push 立即数实为 0x1003f3c8。P2 正控：0x1002b680 体逐 4 字节比较（cmp al/[ecx]、cmp ah/[ecx+1]…），确为 strcmp 而非 memcmp。P3 正控：gamemd .detour 节项 +0xc=0x793000、+0x10=0x3000 均非 0，故 XYR 的两个追加条件在该宿主上通过。N1 负控：key 在 268 个文件中命中 4 个（含 ddraw.dll），故 key 不能作专属判据。N2 负控：0x727444 在两镜像的 4 处全为 cmp（opcode 0x81），写侧为 0。N3 负控：0x10025efe `add ecx,[eax]` 之后无边界比较，stride=0 时死循环。

**跨家族审计（#917 deepseek/audit/30 轮/11.8 分/OVERTIME 8.8 分）.** 规则 D 逐条复算，9 条订正全部成立并被采纳：A1「0x1002aca5 是 AddressOfEntryPoint 而非导出」复算成立（EP RVA 0x2aca5、导出表仅 ord1 ?X@@YAXXZ@0x100014d0）；A2「0x1002ad27 的 je 越过 0x1002ad35」复算成立，且补出第二调用点 0x1002ad4d（主会话复算 e8 目标计数 = 2）；A6「0x10025cfa 的基址是 ecx 而非 eax、且前面还有 SEH 序」复算成立；A8「ddraw.dll 也含该 16 字节」复算成立并扩为 268 文件全扫 4 命中；A9「stride=0 死循环」复算成立。不采纳 0 条。审计员给出的最薄弱项（生成侧未证）与本轮结论一致，已写入未取得。

**自抓错 2 条（已订正，不进结论）.** ①把 R273 的「13 处对齐命中」当成 13 个候选引用继续沿用，直到做逐字节口径才发现 59 处全是 b9 窗口、13 只是其中 4 字节对齐的子集。②首版把「0x1000ba40 可达」直接写成「可达即可能改写宿主」，属结论先行；补上 .reloc 比对与函数体反汇编后改为「可达但不构成改写」。

**未取得.** (a) 生成侧：谁写出 .detour、何时写入——读侧可证、写侧零证据（XYR/xwis 内 0x727444 全为 cmp，无 mov/push 写点）；(b) 记录字段语义（[rec+0x10]/[rec+0x14]/[rec+0x1c]/[rec+0x5c]/[rec+0x664]）只能由代码反推，两宿主无样本可校验；(c) 0x10025b30 的 VirtualQuery 循环上界与 0x1000168c 系列固定基址（0x887310/0x887308）的来源未追；(d) 0x10026000 的 [rec]==0x678 标记由谁填写未定（全镜像该立即数仅 1 处，即 0x1002600f 的比较本身）。

**子代理与并发.** #915 hy4free/exec 29 轮 3.37 分 未超时（A 卡：XYR vs xwis 同源判定，主会话复算 Jaccard32=0.250667 / Jaccard16=0.294315 / Jaccard8=0.330405、PDB GUID+Age 与 Rich 集全等一致）；#916 hy4free/exec 20 轮 4.07 分 未超时（B 卡：.detour 引用普查 + xyr 宿主改写判定，主会话复算 0xb93000 全镜像 0 命中、.text 0x00b9xxxx imm32 = 0 一致）；#917 deepseek/audit 30 轮 11.8 分 OVERTIME（审计，9 条订正全部复算采纳）。并发峰值 3 ≤ MAX_SUBAGENTS（派单时 3~4）。
"""
p = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '14f96a9adaea12572d2f3f225eef7e9d32d0983333ddb9bd6a454346f85354b1'
assert old.count(b'\r') == 0
bak = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r274_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f: f.write(old)
open(p, 'wb').write(SEC.lstrip('\n').encode('utf-8') + b'\n' + old)
rb = open(p, 'rb').read()
print('BAK', bak); print('CR', rb.count(b'\r'), 'lines', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 0 and rb.endswith(old)
print('OK CR=0 lines=%d' % rb.count(b'\n'))
