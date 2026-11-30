import hashlib, time
SEC = """
## 2.317 · R273 .detour 节身份定案：导入表注入器产物（非打包器），节内是自足的新导入表，载荷 xyr.dll 只为「被加载」

**问题.** R272 §2.316 未取得 (a) 停「.detour 是第三方追加的，但是谁、在什么阶段追加的，静态无法判定」。本轮把问题改成可判定的二选一：**打包器输出** vs **导入表注入器输出**。判别观察两条且互相独立：① 打包器必须重写 .text 并把 EP 迁到解压桩，注入器不动代码；② 注入器必须保留原导入表（旧代码的 IAT 槽引用不能失效），打包器不需要。

**主结果 A（EP 与 .text 未动，只多第 5 节）.** gamemd.exe：EP RVA 0x3cd80f（VA 0x7cd80f，落 .text）、NSections 5、SizeOfImage 0x796000（0x400000+0x796000 = 0xb96000 ≥ .detour 尾 0xb95718）、.text 特性 0x60000020 无写位。game.exe 同构：EP RVA 0x385aa0、NSections 5、SizeOfImage 0x746000。两文件 DD[1] 分别 = RVA 0x7955c0（→VA 0xb955c0）与 RVA 0x745570，**都落在 .detour 节内**；DD[2] 资源、DD[6] 重定位（RVA 0x3e1610 size 0x1c）、DD[12] IAT（RVA 0x3e1000 size 0x608）为仅有的另三项非零目录。包器假设被两条判据同时否证。

**主结果 B（节首 12 dword 清单，字段全部自洽）.** +0x00=0x40、+0x04=`Dtr\\0`（全镜像唯一一处，fileoff 0x497004）、+0x08=+0x0c=0x25c0、+0x10=0x40f0e0、+0x14=0x140、+0x20=0x3e1000、+0x24=0x608、+0x28=0x793000、+0x2c=0x108。四条独立等式同时成立：+0x08 等于 DD[1].RVA 减本节 RVA（0x7955c0−0x793000=0x25c0）；+0x10 指向 .rdata 原导入表所在 VA 0x80f0e0 且 +0x14=0x140=16×0x14 恰为其字节数；+0x20/+0x24 与 DD[12] 两项逐位相同；+0x28 等于节表里的 VirtualAddress、+0x2c 等于节内 DOS 头副本长度。game.exe 逐字段同构（+0x08=0x2570、+0x10=0x3c6cf0、+0x20=0x39a000、+0x24=0x5fc、+0x28=0x743000），差异只有本节地址与 xwis/xyr 两个网络 DLL 名。打包器输出没有任何理由记录「原导入表 RVA + 原表字节数」。

**主结果 C（节内布局，无一处是代码）.** vsz 0x2718 内非零 6980 字节：+0x000..0x040 清单；+0x040..0x148 主 DOS 头 0x108 字节副本（e_lfanew 被改写为 0x108，指向节内 +0x148 即 OFT 块起点，那里并非 PE 签名）；**+0x148..0x758 十六个 OFT 数组完全连续无空洞**（逐个终止于 0 项后下一数组起点严格相接），条目全为 RVA；+0x0d68..0x25c0 名字串区；+0x25c0..0x2714 十六条 IMAGE_IMPORT_DESCRIPTOR + 一条全零终止（0x154 字节 == DD[1].Size），+0x2714..0x2718 四字节对齐填充，raw 尾 0x2718..0x3000 全零。节特性 0xc0000040（INITIALIZED_DATA|WRITE），**无执行位**。descriptor 字段口径唯一：十六条的 OFT/Name/FT 全部按 RVA 才能解析，按 VA 读十五条失败（唯一例外是 xyr 的 FT 0x793758 两形式皆可映射，取 RVA 以与其余一致）。

**主结果 D（新表 = 原表 + xyr 插到 index 0，不是重排）.** 新表第 i+1 条对原表第 i 条：十五条共有描述符的 **FirstThunk 值完全相同**（0x3e10d0/0x3e1394/0x3e1058/0x3e1000/0x3e138c/0x3e15c8/0x3e135c/0x3e1528/0x3e1540/0x3e1048/0x3e1050/0x3e1518/0x3e1028/0x3e10b4/0x3e1590）、dll 名顺序完全相同；但 **OFT 值全部不同**（新表集中在 +0x148..+0x758 连续排布，原表散在 0x80f2f0/0x80f5b4/0x80f278…）；**两侧 hint/name RVA 集合交集为 0**（新 339 个不同 RVA、原 339 个、交集 0）。这一组合（FT 沿用 + OFT 与名字整块重新编码）说明工具是「复制原表语义 → 在新节重造一份自足描述符与名字表」，而不是把原表指针搬家。

**主结果 E（原表被完整保留且为纯存档死数据）.** +0x10=0x40f0e0 → VA 0x80f0e0，.rdata 内 15 活 + 1 终止共 16 槽、槽宽 0x14、合计 0x140，十五条 FirstThunk 全部落在 DD[12] IAT 区间 [0x7e1000,0x7e1608) 内；该表条目是 **VA 形式**（OFT 0x40f2f0 = VA 0x80f2f0）——这正是 R272 未能据此识别它的原因。0x80f2f0 起前 652 字节（KERNEL32 163 格）与 0x7e10d0 起逐字节相同，因为**磁盘上 IAT 尚未绑定、仍保存 OFT 的 RVA 值**，绑定是加载期行为。全镜像值等于 0x80f0e0 的 dword **只有 1 处，即清单字段 +0x10 本体**（fileoff 0x497010），故原表运行期无任何镜像内读者。这也**闭合 R272 未取得 (b)** 的定性部分：该表不是神秘的 DAT 结构，而是「被注入器保留归档的原导入表」。

**主结果 F（.detour 不被代码静态引用，判据比 R272 更硬）.** 被测区间 [0xb93000,0xb95718)。任意对齐命中 61 处（.text 59 / .rsrc 2）；**四字节对齐仅 13 处**，且这 13 处满足两个彼此独立的结构特征：偏移 +2 处字节 **13/13 = 0xb9**（`mov ecx,imm32` 操作码）、偏移 +3 处字节 **13/13 = 0x00**；命中前 1 字节 **0/13** 属「接受 imm32 的操作码」集合 {0x68, 0xa1..0xa3, 0xb8..0xbf}。形态即 `push x / push y / mov ecx,0x00b9xxxx`；用 4-gram 正则复核 .text 内 `[50-57][50-57]b9 00` 共 35 处，其中 32 处的 dword 值落在本节区间，与 13 处对齐命中同源。机会基线：13 个对齐 dword 随机落入本区间期望 2.8（对照 .rdata 实测 14260 对期望 55.3 = 258 倍），4.6 倍只是该立即数形态的密度假象。反控：同形状在镜像**之外**的 0xb96000..0xba0000 得 23 处、0xb80000..0xb90000 得 189 处，证明「落在 0xb9 段的 dword」与是否指向本节无关。全镜像值等于 0xb93000（节 VA）或 0xb955c0（DD[1] 目标 VA）的 dword **各 0 处**；值等于 RVA 0x7955c0 的仅 1 处，位于 fileoff 0xd0，即 PE 头 DataDirectory[1] 本体。结论：本节唯一的镜像内指针就是 PE 头那一条 RVA——这是导入表注入的必然拓扑（装载器按 DD[1] 找它，其余代码看不到它）。

**主结果 G（三处构造工艺痕迹，全部可复算）.** ①**原节表残片**：文件头 0x228..0x2a0 存有一段三条旧节表（.rdata/.data/.rsrc），与现表 0x148 起第 2..4 项**逐字节相同**，且 0x228 = 0x148 + 0xe0（SizeOfOptionalHeader）——旧表被整体右移一个可选头长度后改写首项为五条，尾部旧数据未清理。②**文件尾追加块**：最后一节 raw 止于 0x49a000，文件尾另有 272 字节 overlay，结构 `dword 1 | dword 0x110 | dword 0 | "tsun.dbg\\0" | "SUN.exe\\0" + 零填充`，0x110 恰等于块长；**gamemd.exe 与 game.exe 的这 272 字节逐字节完全相同**（sha256 前 32 位 55a5970f4f064e7dd08d48c7cc26d14c），证明同工具同版本同批次写入。③**内嵌 DOS 头副本**：与主 DOS 头前 0x108 字节相比 172 字节不同，差异集中在 e_lfanew(0x3c..0x3d) 与 0x4e..0xfa；主头那段是真正的 PE 签名与节表，副本那段保留着原始 DOS 桩文本 `This program cannot be run in DOS mode.` 与 Rich 头（键 0x4d5f62e9），即副本抄的是 PE 头被改写**之前**的形态，再把 e_lfanew 指向 0x108。

**主结果 H（载荷身份：导入它只为让它被加载）.** 新表 index 0 = xyr.dll，其 OFT 首项 0x80000001 = **按序号导入 1 号**。ra2bench/XYR.dll（333312 字节，sha256 60b48f90…，MSVC 12.0，timestamp 2014-11-18T09:29:37，DllCharacteristics 0x140）导出表**只有 1 个符号**：ord1 `?X@@YAXXZ` RVA 0x14d0，其机器码是 `ret` + 一片 int3；该 DLL 带 TLS 目录，AddressOfCallBacks → 回调 0x10029060（`cmp [esp+8],3 / jne / call 0x10028c40 / ret 0xc`），DllMain 在 reason==1 时 call 0x10031b76。故导入的实际目的是让装载器把 xyr.dll 映射进来以触发 TLS 回调与 DllMain，导出符号只是保证「有可导入名」的占位。同族对照：game.exe 的 .detour index 0 是 xwis.dll，ra2bench/xwis.dll 同样只导出 `?X@@YAXXZ`（RVA 0x25a0）、同样带 1 个 TLS 回调（0x10038480）；两 exe 机制同形，只把网络 DLL 从 xwis 换成 xyr。

**正反控.** P1 `push imm32 @0x401036 imm=0x3e8` 判 IMM32_IMMEDIATE；P2 `call rel32 @0x40200a` 判 REL_CALL_TARGET；P3 引用密度正控：.rdata 14260 / .data 31945 / .rsrc 221 个对齐 dword 引用，远高于随机基线，证明检测器本身有效。N1 目标换 [0xb96000,0xb96100) 命中 0；N2 换 0xb79000 窗口命中 0；N3 描述符读法口径互斥（VA 形式 15/16 失败、RVA 形式 16/16 成功）。

**自抓错 5 条（已订正，不进结论）.** ①m2 把 SizeOfImage（长度 0x796000）当 VA 与节尾比较，误报「未覆盖本节」，正确比较为 0x400000+SizeOfImage。②m20/m22 首版把新旧两张表都按 VA 读，输出乱码 dll 名并得出「15 条全 DIFF」的假结论，根因是新表 RVA 形式、原表 VA 形式。③同次比对用「新表 i 对原表 i」而非「新表 i+1 对原表 i」，把 xyr 插入造成的整体错位当成字段差异。④m19 先按「名字串指针是否共享」判断是否重排，写成「交集 0 ⇒ 重排」，属把结论写在判据之前；实测是 FT 沿用、OFT 与名字整块重编。⑤早前把 +0x148 当「RVA 数组」，未注意首项 0x80000001 是序号导入位。

**未取得.** (a) 工具名与版本：overlay 里的 `tsun.dbg` / `SUN.exe` 是唯一自报字符串，只能证明自报名，**不作具名工具归属**；(b) 注入发生的时间点：文件 mtime 2025-09-25 16:10 可被任意改写，不能作为「谁在何时改的」证据；(c) xyr.dll 的实际网络行为（连接目标、协议）属动态取证，静态只能给出它是 WS2_32 客户端（14 个导入含 WSASocketW/WSASend/connect/select/getaddrinfo/freeaddrinfo，并导入 CreateIoCompletionPort/WaitForSingleObjectEx 等完成端口族），留 win-main 动态派单；(d) 内嵌副本的 Rich 头无法与主头逐项比对，因主头 0x4e..0xfa 段已被工具改写。
"""

p = 'lead/next_re_20261117_r14/R14_COMMON.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '5b18452d5bd0f6ae96ebef642871beffacdfa4c3bf0648f8b9d9bd0ebb4c6132', 'sha mismatch'
assert old.count(b'\r') == 1081, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/R14_COMMON.md.before_r273_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + b'\n' + SEC.lstrip('\n').encode('utf-8')
with open(p, 'wb') as f:
    f.write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 1081, 'CR changed'
assert rb.startswith(old), 'prefix altered'
print('OK CR=1081')
