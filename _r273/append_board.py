import hashlib, time
SEC = """
## R273（2026-12-01）· .detour 身份定案：导入表注入器产物（非打包器），节内是自足新导入表，载荷 xyr.dll 只为「被加载」

**开局问题与判别观察.** R272 未取得 (a) 停「.detour 由谁何时追加，静态不可判」。本轮改为可判定二选一：**打包器输出** vs **导入表注入器输出**。判别观察两条且互相独立：①打包器必须重写 .text 并把 EP 迁到解压桩，注入器不动代码；②注入器必须保留原导入表（旧代码的 IAT 槽引用不能失效），打包器不需要。

**主结果 A（代码未动、只多第 5 节）.** gamemd.exe EP RVA 0x3cd80f（VA 0x7cd80f，落 .text）、NSections 5、SizeOfImage 0x796000（0x400000+0x796000 = 0xb96000 ≥ .detour 尾 0xb95718）、.text 特性 0x60000020 无写位；game.exe 同构（EP RVA 0x385aa0、SizeOfImage 0x746000）。两文件 DD[1] 分别为 RVA 0x7955c0（→VA 0xb955c0）与 0x745570，**均落 .detour 内**；其余非零目录只有 DD[2] 资源、DD[6] 重定位、DD[12] IAT（RVA 0x3e1000 size 0x608）。打包器假设被两条独立判据同时否证。

**主结果 B（节首 12 dword 清单，四条独立等式）.** +0x00=0x40、+0x04=`Dtr\\0`（全镜像唯一，fileoff 0x497004）、+0x08=+0x0c=0x25c0、+0x10=0x40f0e0、+0x14=0x140、+0x20=0x3e1000、+0x24=0x608、+0x28=0x793000、+0x2c=0x108。等式：+0x08 = DD[1].RVA − 本节 RVA（0x7955c0−0x793000）；+0x10 指 .rdata 原导入表 VA 0x80f0e0 且 +0x14=0x140 恰为其字节数；+0x20/+0x24 与 DD[12] 逐位相同；+0x28=节表 VirtualAddress、+0x2c=节内 DOS 头副本长度。game.exe 逐字段同构（0x2570 / 0x3c6cf0 / 0x39a000 / 0x5fc / 0x743000），只差本节地址与 xwis/xyr 名。

**主结果 C（节内布局，无一处是代码）.** vsz 0x2718 内非零 6980 字节：清单；+0x40..0x148 主 DOS 头 0x108 字节副本（e_lfanew 改写为 0x108，指向 OFT 块起点，那里并非 PE 签名）；**+0x148..0x758 十六个 OFT 数组连续无空洞**，条目全为 RVA；+0x0d68..0x25c0 名字串区（339 个互异 hint/name RVA）；+0x25c0..0x2714 十六条 descriptor + 一条全零终止（0x154 字节 == DD[1].Size）；+0x2714..0x2718 四字节填充，raw 尾 0x2718..0x3000 全零。节特性 0xc0000040 **无执行位**。字段口径唯一：十六条 OFT/Name/FT 全按 RVA 才能解析，按 VA 十五条失败（xyr 的 FT 0x793758 两形式皆可映射，取 RVA 与其余一致）。

**主结果 D（新表 = 原表 + xyr 插到 index 0）.** 新表第 i+1 条对原表第 i 条：十五条共有描述符 FirstThunk **完全相同**（0x3e10d0/0x3e1394/0x3e1058/0x3e1000/0x3e138c/0x3e15c8/0x3e135c/0x3e1528/0x3e1540/0x3e1048/0x3e1050/0x3e1518/0x3e1028/0x3e10b4/0x3e1590）、dll 名顺序相同；但 **OFT 全部不同**（新表集中 +0x148..+0x758 连续，原表散在 0x80f2f0/0x80f5b4/0x80f278…）；两侧 hint/name RVA 集合**交集 0**（各 339 个）。⇒ 工具「复制原表语义 → 在新节重造一份自足描述符与名字表」，不是把原表指针搬家。

**主结果 E（原导入表被完整保留且为纯存档死数据，闭合 R272 未取得 (b) 的定性部分）.** +0x10=0x40f0e0 → VA 0x80f0e0，.rdata 内 15 活 + 1 终止共 16 槽、槽宽 0x14、合计 0x140；十五条 FirstThunk 全落 DD[12] IAT 区间 [0x7e1000,0x7e1608)；条目为 **VA 形式**（OFT 0x40f2f0 = VA 0x80f2f0）——这正是 R272 未据此识别它的原因。0x80f2f0 起前 652 字节与 0x7e10d0 起逐字节相同，因磁盘 IAT 尚未绑定、仍保存 OFT 的 RVA。全镜像值等于 0x80f0e0 的 dword **只有 1 处即清单字段 +0x10 本体**（fileoff 0x497010）⇒ 运行期无镜像内读者。该表身份 = **被注入器保留归档的原导入表**，不是神秘结构。

**主结果 F（.detour 不被代码静态引用，判据比 R272 更硬）.** 区间 [0xb93000,0xb95718)：任意对齐命中 61 处（.text 59 / .rsrc 2），**四字节对齐仅 13 处**，且 13/13 满足：偏移 +2 字节 = 0xb9（`mov ecx,imm32` 操作码）、偏移 +3 字节 = 0x00、前 1 字节 **0/13** 属「接受 imm32 的操作码」集合 {0x68, 0xa1..0xa3, 0xb8..0xbf}。形态即 `push x / push y / mov ecx,0x00b9xxxx`；4-gram 复核 .text 内 `[50-57][50-57]b9 00` 共 35 处、其中 32 处 dword 落本节区间，与 13 处同源。机会基线：13 个对齐 dword 随机落入本节期望 2.8（对照 .rdata 实测 14260 对期望 55.3 = 258 倍），4.6 倍只是该立即数形态的密度假象。反控：同形状在镜像**之外**的 0xb96000..0xba0000 得 23 处、0xb80000..0xb90000 得 189 处。全镜像值 = 0xb93000（节 VA）或 0xb955c0（DD[1] 目标 VA）的 dword **各 0 处**；值 = RVA 0x7955c0 的仅 1 处（fileoff 0xd0，即 DD[1] 本体）⇒ 本节唯一的镜像内指针就是 PE 头那一条 RVA，这是导入表注入的必然拓扑。

**主结果 G（构造工艺三痕迹）.** ①文件头 0x228..0x2a0 存三条旧节表（.rdata/.data/.rsrc），与现表第 2..4 项**逐字节相同**，且 0x228 = 0x148 + 0xe0（SizeOfOptionalHeader）——旧表整体右移一个可选头长度后改写首项为五条，尾部旧数据未清理。②文件尾 272 字节 overlay = `dword 1 | dword 0x110 | dword 0 | "tsun.dbg\\0" | "SUN.exe\\0" + 零填充`，0x110 恰为块长；**gamemd.exe 与 game.exe 该 272 字节逐字节完全相同**（sha256 前 32 位 55a5970f4f064e7dd08d48c7cc26d14c），同工具同版本同批次。③内嵌 DOS 头副本与主头前 0x108 字节差 172 字节，差异集中 e_lfanew(0x3c..0x3d) 与 0x4e..0xfa；副本保留原始 DOS 桩文本 `This program cannot be run in DOS mode.` 与 Rich 头（键 0x4d5f62e9），即抄的是 PE 头被改写**之前**的形态。

**主结果 H（载荷身份：导入它只为让它被加载）.** 新表 index 0 = xyr.dll，OFT 首项 0x80000001 = **按序号导入 1 号**。ra2bench/XYR.dll（333312 字节，sha256 60b48f90…，MSVC 12.0，timestamp 2014-11-18T09:29:37，DllCharacteristics 0x140）导出表**只有 1 个符号**：ord1 `?X@@YAXXZ` RVA 0x14d0，机器码为 `ret` + 一片 int3；带 TLS 目录，AddressOfCallBacks → 回调 0x10029060（`cmp [esp+8],3 / jne / call 0x10028c40 / ret 0xc`），DllMain 在 reason==1 时 call 0x10031b76。⇒ 导入目的是让装载器映射该 DLL 以触发 TLS 回调与 DllMain，导出符号只是「有可导入名」的占位。同族：game.exe 的 index 0 是 xwis.dll，xwis.dll 同样只导出 `?X@@YAXXZ`（RVA 0x25a0）、同样 1 个 TLS 回调 0x10038480。

**正反控.** P1 `push imm32 @0x401036 imm=0x3e8` → IMM32_IMMEDIATE；P2 `call rel32 @0x40200a` → REL_CALL_TARGET；P3 引用密度正控 .rdata 14260 / .data 31945 / .rsrc 221，远高于随机基线，证明检测器有效。N1 [0xb96000,0xb96100) 命中 0；N2 0xb79000 窗口命中 0；N3 描述符口径互斥（VA 15/16 失败、RVA 16/16 成功）。

**自抓错 5 条.** ①m2 把 SizeOfImage（长度 0x796000）当 VA 与节尾比较，误报「未覆盖本节」；②m20/m22 首版把新旧两表都按 VA 读，输出乱码 dll 名并得出「15 条全 DIFF」的假结论；③同次比对用「新表 i 对原表 i」而非「新表 i+1 对原表 i」，把 xyr 插入的错位当字段差异；④m19 先写「名字串交集 0 ⇒ 重排」属结论先行，实测为 FT 沿用 + OFT/名字重编；⑤早前把 +0x148 当普通 RVA 数组，忽略首项 0x80000001 的序号导入位。

**未取得.** (a) 工具名与版本：overlay 的 `tsun.dbg` / `SUN.exe` 是唯一自报字符串，**不作具名工具归属**；(b) 注入时间点：mtime 2025-09-25 16:10 可任意改写，不作证据；(c) xyr.dll 的网络行为（连接目标、协议）属动态取证——静态只证其为 WS2_32 客户端（14 个导入含 WSASocketW/WSASend/connect/select/getaddrinfo/freeaddrinfo，另有完成端口族 CreateIoCompletionPort/WaitForSingleObjectEx），留 win-main 派单；(d) 内嵌副本的 Rich 头无法与主头逐项比对（主头 0x4e..0xfa 段已被工具改写）。

**子代理与并发.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡：全文件扫描 + 正反控 + 结论，与主会话独立判据一致，主会话已复算）；#913 hy4/exec（B 卡：.data 影子区 0x80f0e0/0x80f2f0 读写面）本轮收口时仍未结束，结果**不并入本轮任何断言**，顺延 R274。并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。
"""
p = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == 'ae6e5801f01b2c6af878cfc588369004579186ee75ae00609bda1c3f7fe2949c', 'sha mismatch'
assert old.count(b'\r') == 0, 'CR must be 0'
bak = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r273_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = SEC.lstrip('\n').encode('utf-8') + b'\n' + old
open(p, 'wb').write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'lines', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 0
assert rb.endswith(old)
print('OK CR=0 lines=%d' % rb.count(b'\n'))
