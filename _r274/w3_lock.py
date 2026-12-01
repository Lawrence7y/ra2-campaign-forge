import hashlib, time
SEC = """
## RK · R274 .detour 读侧定位（读它的代码在 xyr/xwis 内，两宿主记录列表为空）

**问题.** R273 已证宿主不引用 .detour。问题：没人读它，它服务谁？互斥二选一：第三方 DLL 私有通道（该 DLL 内必有按节名找节 + 校验 magic + 遍历记录 + 改写被指地址的完整链）vs 注入器死产物（任何被加载模块都找不到读它的代码）。

**A · XYR.dll 内有完整读侧（11 段地址+字节实测）.** ①DllMain 派发 0x1002ad2d `8b 5d 10`/0x1002ad30 `53`/0x1002ad31 `56`/0x1002ad32 `ff 75 08`/0x1002ad35 `e8 56 0e fe ff`→0x1000bb90；全 .text 该目标 e8 **仅 2 处**（另一处 0x1002ad4d 为 reason==1 回滚路径）。②0x1000bb90：`83 7d 0c 01`/`75 0a`/call 0x10025fc0/`b0 01`/`c2 0c 00`。③0x10025fc0：push 0x1003f3c8（16 字节 key）+ call 0x10025f70，非 0 才 call 0x10026000(rec,size)。④0x10025f70：循环 call 0x10025b30/0x10025c80。⑤0x10025b30：VirtualQuery 枚举模块 + MZ/e_lfanew>=0x40/PE 校验。⑥0x10025910：GetModuleHandleW 取基址、节表 = pe+[pe+0x14]+0x18、0x28 步长用 0x1002b680（strcmp）比 0x1003f3e8。⑦0x1003f3e8 = `2e 64 65 74 6f 75 72 00`；命中后要求节项 +0xc 与 +0x10 均非 0。⑧0x10025c80：`83 38 40`（[rec]>=0x40）+ `81 79 04 44 74 72 00`（[rec+4]==0x727444）。⑨0x10025d24..0x10025efe：cursor=base+[rec+8]、end=base+[rec+0xc]、stride=[cursor]，16 字节 key 比 cursor+8..+0x17，命中 *out=[cursor]-0x18；stride=0 死循环。⑩0x10026000：`[rec]==0x678&&[rec]<=size`；VirtualProtect([rec+0x10],[rec+4],0x40)；三块 memcpy = ([rec+0x10],rec+0x1c,[rec+4]) / ([rec+0x14],rec+0x5c,[rec+8]) / ([rec+0xc],rec+0x664,需 [rec+0x18]≠0)。⑪memcpy 0x1002ae00 参数映射 arg1=dst/arg2=src/arg3=n。

**B · 两宿主记录列表为空.** gamemd .detour RVA 0x793000/raw 0x497000/vsz 0x2718/rsz 0x3000，[0]=0x40 过、[1]=0x727444 过、[8]=[0xc]=0x25c0 ⇒ 跨度 0 字节，cursor==end，不进循环，0x10025f03 `push 6` 返回 0；game.exe 同构（0x743000/0x447000/0x26c8/[8]=[0xc]=0x2570）。⇒ 订正 R273 结论 H：「导入 xyr 只为被加载」→「被加载后在 reason==1 执行一次 .detour 读侧，因记录为空而无副作用」。

**C · xyr 与 xwis 读侧字节级同源.** 以 `81 79 04 44 74 72 00` 为中心双向逐字节比，XYR 0x10025a37..0x10025aa3 与 xwis 0x10033be7..0x10033c53 **108 字节全等**（前 73 + 后 35）。0x727444 四处（XYR 0x10025a80/0x10025cfa、xwis 0x10033c30/0x10033eac）**opcode 全为 0x81（cmp）**，无 mov/push 写点 ⇒ 读侧同源、生成侧不可证。

**D · 16 字节 key 不专属.** key `ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f` 在 ra2bench **268 文件中命中 4 个**：XYR/xwis/xwis0/ddraw 各 1；gamemd/game/Blowfish/Wolapi 0。ddraw 在 .rdata（0x428a8）、代码零引用、只有 .detourc/.detourd 诱饵名、无 "Dtr\\0" ⇒ key 为同族库共享常量，不作工具指纹。

**E · 订正 R273 结论 F 命中口径.** [0xb93000,0xb95718) 在 .text 逐字节命中 **59 处、59/59 +2=0xb9 且 +3=0x00**——全部是 `mov ecx,imm32`（b9）指令前 2 字节窗口，dword 形如 0x00b9_LLLL。13 个对齐命中逐条归因：10 个是 `b9 00 1b ac 00`（mov ecx,0xac1b00，全 .text 49 处）窗口，3 个是 0x711b96 `b9 00 eb a8 00`、0x7823ce `b9 00 79 b7 00`、0x7ab792 `b9 00 02 00 00` 窗口，13/13 一条规则即可解释；.rsrc 2 处同形亦然。⇒ 全镜像无任何指向该区间的立即数或指针；R273 的 13 处是 59 个巧合里 4 字节对齐的子集；其「前 1 字节 0/13」判据复算仍成立（18/24/0c/00/20/14/14/14/14/28/74/11/50）但属误打误撞。

**F · XYR 静态不可证改写宿主 .text（两条独立判据）.** 12 个落 [0x400000,0xb95718) 的操作数：0x1000168c/0x10001698/0x10001f01/0x1000ba40/0x1000ba49/0x1000baf4/0x1000bb15/0x1000bb30/0x1000bb4b/0x1000edf2/0x10025a80/0x10025cfa。①**12 处全不在 .reloc 表内**（6233 条重定位逐个比对）⇒ 非可重定位宿主指针；②调用图 BFS（根=EP/DllMain/TLS，可达 551 址）**仅 0x1000ba40 可达**，其体为 `cmp ds:0xa8b238,4 / jne / mov eax,ds:0xa8ed84 / mov ecx,0x1518 / cdq / idiv ecx / cmp edx,0x708 / jne / push 0 / call 0x10001660 / jmp [0x1004d44c]`（helper 进程分派器 + 尾跳本地跳板），与读侧无关。

**反控.** P1 0x1003f3e8 实读 ".detour\\0"、0x10025fc9 push 立即数实为 0x1003f3c8；P2 0x1002b680 为逐字节 strcmp；P3 gamemd .detour 节项 +0xc=0x793000/+0x10=0x3000 非零，XYR 两追加条件通过。N1 key 268 文件 4 命中（含 ddraw）；N2 0x727444 四处全 cmp、写侧 0；N3 0x10025efe 无边界比较、stride=0 死循环。

**跨家族审计（#917 deepseek/audit/30 轮/11.8 分/OVERTIME 8.8 分）.** 规则 D 逐条复算，9 条订正全部成立并采纳：A1 0x1002aca5 是 AddressOfEntryPoint 非导出（导出仅 ord1 ?X@@YAXXZ@0x100014d0）；A2 0x1002ad27 je 越过 0x1002ad35 且补第二调用点 0x1002ad4d（e8 目标计数复算 = 2）；A6 0x10025cfa 基址是 ecx、前面有 SEH 序；A8 ddraw 亦含 key 并扩为 268 文件 4 命中；A9 stride=0 死循环。不采纳 0 条。

**自抓错 2 条.** ①沿用 R273「13 处对齐命中」当候选引用，逐字节口径后才发现 59 处全为 b9 窗口（见 E）。②首版把「0x1000ba40 可达」写成「可达即可能改写宿主」，结论先行；补 .reloc 与函数体后改判（见 F）。

**未取得.** (a) 生成侧谁写 .detour（两镜像 0x727444 全为 cmp，写侧零证据）；(b) 记录字段语义（[rec+0x10]/[rec+0x14]/[rec+0x1c]/[rec+0x5c]/[rec+0x664]）只能代码反推、无样本校验；(c) 0x10025b30 VirtualQuery 上界与 0x1000168c 固定基址 0x887310/0x887308 来源未追；(d) [rec]==0x678 由谁填写未定（全镜像仅 0x1002600f 一处）。

**子代理.** #915 hy4free/exec 29 轮 3.37 分 未超时（A 卡：XYR vs xwis 同源判定，主会话复算 Jaccard32=0.250667 / Jaccard16=0.294315 / Jaccard8=0.330405 与 PDB GUID+Age、Rich 集全等一致）；#916 hy4free/exec 20 轮 4.07 分 未超时（B 卡：.detour 引用普查 + xyr 宿主改写判定，主会话复算 0xb93000 全镜像 0 命中、.text 0x00b9xxxx imm32 = 0 一致）；#917 deepseek/audit 30 轮 11.8 分 OVERTIME（审计，9 条订正全部复算采纳）。并发峰值 3 ≤ MAX_SUBAGENTS（派单时 3~4）。
"""
p = 'lead/LEAD_LOCK'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '1ce75993856a14b1d4a71076395fa34e1607f683c694e79488760d67aac61751'
assert old.count(b'\r') == 137
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/LEAD_LOCK.before_r274_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f: f.write(old)
open(p, 'wb').write(old + SEC.lstrip('\n').encode('utf-8'))
rb = open(p, 'rb').read()
print('BAK', bak); print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 137 and rb.startswith(old)
print('OK CR=137')
