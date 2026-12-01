import hashlib, time
SEC = """
## §1371 · R274 .detour 读侧定位：读它的代码在 xyr.dll / xwis.dll 内（11 段链全落址），两宿主记录列表为空

**问题与判别观察.** R273 §1370 已证宿主代码不引用 .detour（唯一镜像内指针是 PE 头 DD[1]）。问题：没人读它，它服务谁？互斥二选一：若是第三方 DLL 的私有通道，该 DLL 内必有「按节名找节 → 校验 magic → 遍历记录 → 改写被指地址」完整链；若只是注入器死产物，任何被加载模块里都找不到读它的代码。

**结论 1（XYR.dll 完整读侧，11 段地址+字节实测）. ** ①DllMain 派发 0x1002ad2d `8b 5d 10`/0x1002ad30 `53`/0x1002ad31 `56`/0x1002ad32 `ff 75 08`/0x1002ad35 `e8 56 0e fe ff` → call 0x1000bb90；全 .text 对该目标的 e8 调用**仅 2 处**（另一处 0x1002ad4d，reason==1 且首调返回 0 的回滚路径）。②装配器 0x1000bb90 七条：`83 7d 0c 01`/`75 0a`/`e8 22 a4 01 00`→0x10025fc0/`e8 dd fe ff ff`→0x1000ba80/`b0 01`/`c2 0c 00`。③读侧入口 0x10025fc0：`68 c8 f3 03 10`（push 16 字节 key 0x1003f3c8）+ call 0x10025f70；返回非 0 且 [ebp-4] 非 0 才 call 0x10026000(rec,size)。④迭代器 0x10025f70：push 0 + call 0x10025b30 取首条；每次 push [ebp+0xc]/[ebp+8]/rec 后 call 0x10025c80；链尾 push 0x7e + SetLastError。⑤模块枚举 0x10025b30：VirtualQuery 循环（起点 +0x10000、步长 AllocationBase），校验 MZ/ e_lfanew>=0x40 /PE。⑥节名定位 0x10025910：参数 0 时 `ff 15 c0 f0 03 10`（GetModuleHandleW）取宿主基址；节表 = pe + `[pe+0x14]` + 0x18；0x28 步长用 0x1002b680（strcmp）比 0x1003f3e8。⑦节名常量 0x1003f3e8 = `2e 64 65 74 6f 75 72 00`；命中后要求节项 +0xc 与 +0x10 均非 0。⑧记录校验 0x10025c80：`83 38 40`（[rec]>=0x40）+ `81 79 04 44 74 72 00`（[rec+4]==0x727444）。⑨遍历 0x10025d24..0x10025efe：cursor=base+[rec+8]、end=base+[rec+0xc]、stride=[cursor]，16 字节 key 比 cursor+8..+0x17，命中则 *out=[cursor]-0x18、返回 cursor+0x18；未命中 `add ecx,[eax]`（stride=0 无边界检查、死循环）。⑩补丁器 0x10026000：`[rec]==0x678 && [rec]<=size` 否则 SetLastError(0xc1)；VirtualProtect([rec+0x10], [rec+4], 0x40)；三块 memcpy = ([rec+0x10], rec+0x1c, [rec+4]) / ([rec+0x14], rec+0x5c, [rec+8]) / ([rec+0xc], rec+0x664, 需 [rec+0x18] 非 0)。⑪memcpy 0x1002ae00 参数映射 arg1=dst、arg2=src、arg3=n。

**结论 2（两宿主记录列表为空，读侧零副作用返回）. ** gamemd .detour RVA 0x793000/raw 0x497000/vsz 0x2718/rsz 0x3000，[0]=0x40（过）、[1]=0x727444（过）、[8]=[0xc]=0x25c0 ⇒ 区间跨度 **0 字节**，cursor==end，不进循环，走 0x10025f03 `push 6` 返回 0；game.exe 同构（0x743000/0x447000/0x26c8/[8]=[0xc]=0x2570）。⇒ 两侧同时成立才自洽：宿主不读 .detour（R273）、读它的代码在 xyr 内、记录为空故无可见改写。**据此订正 R273 结论 H**：「导入 xyr 只为被加载」→「被加载后在 reason==1 执行一次 .detour 读侧，因记录为空而无副作用」。

**结论 3（xyr 与 xwis 读侧字节级同源）. ** 以 `81 79 04 44 74 72 00` 为中心双向逐字节比：XYR 0x10025a37..0x10025aa3 与 xwis 0x10033be7..0x10033c53 **108 字节全等**（前 73 + 后 35）。0x727444 出现：XYR 0x10025a80/0x10025cfa、xwis 0x10033c30/0x10033eac，**四处 opcode 全为 0x81（cmp）**，两镜像无任何 mov/push 写点 ⇒ 读侧同源可证、**生成侧不可证**。

**结论 4（16 字节 key 不专属，负控）. ** key = `ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f`。ra2bench **268 个文件全扫命中 4 个**：XYR(1)/xwis(1)/xwis0(1)/ddraw(1)；gamemd/game/Blowfish/Wolapi 均 0。ddraw 该常量在 .rdata（0x428a8），代码零引用，且只有 .detourc/.detourd 两个诱饵节名、无 "Dtr\\0" ⇒ key 是同族库共享常量，不能作工具指纹。

**结论 5（订正 R273 结论 F 的命中口径）. ** R273 报「对齐 13 命中、13/13 +2=0xb9、13/13 +3=0x00」。本轮推到底：区间 [0xb93000,0xb95718) 在 .text 逐字节命中 **59 处、59/59 +2=0xb9 且 +3=0x00**；机制是全部落在 `mov ecx,imm32`（b9）指令前 2 字节窗口，dword 形如 0x00b9_LLLL，高 16 位恒 0x00b9 只因下一条是 b9 且 imm<0x10000。13 个对齐命中逐个归因：10 个是 `b9 00 1b ac 00`（mov ecx,0xac1b00，全 .text 49 处）的窗口，3 个分别是 0x711b96 `b9 00 eb a8 00`、0x7823ce `b9 00 79 b7 00`、0x7ab792 `b9 00 02 00 00` 的窗口，**13/13 同一条 b9 规则即可解释**；.rsrc 2 处同形亦然。⇒ 结论加强为「全镜像无任何指向该区间的立即数或指针」；R273 的 13 处是 59 个巧合里 4 字节对齐的子集。R273「前 1 字节 0/13 属 imm32 操作码集」复算仍成立（18/24/0c/00/20/14/14/14/14/28/74/11/50），但属误打误撞，真正解释与前一字节无关。

**结论 6（XYR 静态不可证改写宿主 .text，两条独立判据）. ** XYR .text 全扫描 33111 个带 0x 操作数，落 [0x400000,0xb95718) 的 12 个：0x1000168c `mov esi,[0x887310]`、0x10001698 `push [0x887308]`、0x10001f01 `mov [ebp-0x12c],0xb779d4`、0x1000ba40 `cmp [0xa8b238],4`、0x1000ba49 `mov eax,[0xa8ed84]`、0x1000baf4/bb15/bb30/bb4b `mov [ebp-4],imm`、0x1000edf2 `mov [esp+0x18],0x807fff`、0x10025a80/0x10025cfa `cmp [ecx+4],0x727444`。①**12 处全不在 .reloc 表内**（6233 条重定位逐个比对）⇒ 非可重定位宿主指针；②调用图 BFS（根 = EP/DllMain/TLS，可达 551 址）**仅 0x1000ba40 可达**，其体为 `cmp ds:0xa8b238,4 / jne / mov eax,ds:0xa8ed84 / mov ecx,0x1518 / cdq / idiv ecx / cmp edx,0x708 / jne / push 0 / call 0x10001660 / jmp [0x1004d44c]`，形态为 helper 进程分派器 + 尾跳本地跳板，与读侧无关。

**正反控.** P1 0x1003f3e8 实读 ".detour\\0"、0x10025fc9 前 push 立即数实为 0x1003f3c8。P2 0x1002b680 体为逐字节 strcmp（cmp al/[ecx]、cmp ah/[ecx+1]…）。P3 gamemd .detour 节项 +0xc=0x793000、+0x10=0x3000 均非 0，XYR 两追加条件在该宿主上通过。N1 key 在 268 文件中命中 4 个（含 ddraw）。N2 0x727444 四处全为 cmp，写侧 0。N3 0x10025efe 无边界比较，stride=0 死循环。

**跨家族审计（#917 deepseek/audit/30 轮/11.8 分/OVERTIME 8.8 分）. ** 规则 D 逐条复算，9 条订正全部成立并采纳：A1「0x1002aca5 是 AddressOfEntryPoint 而非导出」（EP RVA 0x2aca5、导出仅 ord1 ?X@@YAXXZ@0x100014d0）；A2「0x1002ad27 je 越过 0x1002ad35」并补第二调用点 0x1002ad4d（复算 e8 目标计数 = 2）；A6「0x10025cfa 基址是 ecx、前面还有 SEH 序」；A8「ddraw 也含该 16 字节」并扩为 268 文件 4 命中；A9「stride=0 死循环」。不采纳 0 条。审计最薄弱项（生成侧未证）与主会话结论一致，已入未取得。

**自抓错 2 条.** ①沿用 R273「13 处对齐命中」当作 13 个候选引用，直到做逐字节口径才发现 59 处全为 b9 窗口、13 只是 4 字节对齐子集（订正见结论 5）。②首版把「0x1000ba40 可达」直接写成「可达即可能改写宿主」，属结论先行；补 .reloc 比对与函数体反汇编后改判（见结论 6）。

**未取得.** (a) 生成侧：谁写 .detour、何时写（XYR/xwis 内 0x727444 全为 cmp，写侧零证据）；(b) 记录字段语义（[rec+0x10]/[rec+0x14]/[rec+0x1c]/[rec+0x5c]/[rec+0x664]）只能由代码反推，两宿主无样本可校验；(c) 0x10025b30 VirtualQuery 循环上界与 0x1000168c 系列固定基址 0x887310/0x887308 来源未追；(d) [rec]==0x678 标记由谁填写未定（全镜像该立即数仅 1 处，即 0x1002600f 比较本身）。
"""
p = 'lead/GOAL_THREE_TARGETS_20261018.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '31a394ff649e94d17c4fbecd619e02f03a6da7565eaedc04b3786aecdf94f76e'
assert old.count(b'\r') == 337
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/GOAL_THREE_TARGETS.before_r274_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f: f.write(old)
open(p, 'wb').write(old + SEC.lstrip('\n').encode('utf-8'))
rb = open(p, 'rb').read()
print('BAK', bak); print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 337 and rb.startswith(old)
print('OK CR=337')
