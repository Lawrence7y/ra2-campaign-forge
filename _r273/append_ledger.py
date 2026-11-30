import hashlib, time
SEC = """
## §1370 · R273 .detour 身份定案：导入表注入器产物，节内是自足的新导入表，载荷 xyr.dll 只为「被加载」

**问题与判别观察.** R272 §1369 未取得 (a) 停「.detour 是谁何时追加，静态不可判」。本轮改为可判定二选一：打包器输出 vs 导入表注入器输出。两条互相独立的判别观察：① 打包器必须重写 .text 且把 EP 迁到解压桩，注入器不动代码；② 注入器必须保留原导入表（旧代码的 IAT 槽引用不能失效），打包器不需要。

**结论 1（EP 与 .text 未动，只多第 5 节）. ** gamemd.exe EP RVA 0x3cd80f（VA 0x7cd80f，落 .text）、NSections 5、SizeOfImage 0x796000（0x400000+0x796000 = 0xb96000 ≥ .detour 尾 0xb95718）、.text 特性 0x60000020 无写位；game.exe 同构（EP RVA 0x385aa0、SizeOfImage 0x746000）。两文件 DD[1] 分别 RVA 0x7955c0（→VA 0xb955c0）与 0x745570，**都在 .detour 内**。打包器假设被两条判据同时否证。

**结论 2（节首 12 dword 清单，四条独立等式）. ** +0x00=0x40、+0x04=`Dtr\\0`（全镜像唯一，fileoff 0x497004）、+0x08=+0x0c=0x25c0、+0x10=0x40f0e0、+0x14=0x140、+0x20=0x3e1000、+0x24=0x608、+0x28=0x793000、+0x2c=0x108。等式：+0x08 = DD[1].RVA − 本节 RVA（0x7955c0−0x793000=0x25c0）；+0x10 指向 .rdata 原导入表 VA 0x80f0e0 且 +0x14=0x140 恰为其字节数；+0x20/+0x24 与 DD[12] 逐位相同；+0x28=节表 VirtualAddress、+0x2c=节内 DOS 头副本长度。game.exe 逐字段同构（0x2570 / 0x3c6cf0 / 0x39a000 / 0x5fc / 0x743000），只差本节地址与 xwis/xyr 名。

**结论 3（节内布局，无一处是代码）. ** vsz 0x2718 非零 6980 字节：+0x00..0x40 清单；+0x40..0x148 主 DOS 头 0x108 副本（e_lfanew 改写为 0x108）；**+0x148..0x758 十六个 OFT 数组连续无空洞**，条目全 RVA；+0x0d68..0x25c0 名字串区（339 个互异 hint/name RVA）；+0x25c0..0x2714 十六条 descriptor + 一条全零终止（0x154 == DD[1].Size）；+0x2714..0x2718 四字节填充，raw 尾全零。节特性 0xc0000040，**无执行位**。字段口径唯一：十六条描述符的 OFT/Name/FT 全按 RVA 才能解析，按 VA 十五条失败（xyr 的 FT 0x793758 两形式皆可映射，取 RVA 与其余一致）。

**结论 4（新表 = 原表 + xyr 插到 index 0）. ** 新表第 i+1 条对原表第 i 条：十五条共有描述符 FirstThunk **完全相同**、dll 名顺序完全相同；但 OFT **全部不同**（新表集中 +0x148..0x758 连续，原表散在 0x80f2f0/0x80f5b4/0x80f278…）；两侧 hint/name RVA 集合**交集 0**（各 339 个）。组合含义：FT 沿用 + OFT 与名字整块重编码 ⇒ 工具「复制语义 → 在新节重造自足描述符与名字表」，不是搬家。

**结论 5（原表被完整保留且是纯存档死数据，闭合 R272 未取得 (b) 的定性部分）. ** +0x10=0x40f0e0 → VA 0x80f0e0，.rdata 内 15 活 + 1 终止共 16 槽、槽宽 0x14、合计 0x140；十五条 FirstThunk 全落 DD[12] IAT 区间；条目为 **VA 形式**（OFT 0x40f2f0 = VA 0x80f2f0），这是 R272 未据此识别它的原因。0x80f2f0 前 652 字节与 0x7e10d0 逐字节相同，因磁盘 IAT 未绑定、仍存 OFT 的 RVA。全镜像值等于 0x80f0e0 的 dword **只有 1 处即清单字段本体**（fileoff 0x497010），运行期无镜像内读者。该表身份 = **被注入器保留归档的原导入表**，不是神秘结构。

**结论 6（.detour 不被代码静态引用，判据比 R272 更硬）. ** 区间 [0xb93000,0xb95718)：任意对齐命中 61（.text 59 / .rsrc 2），四字节对齐仅 13；13 处满足 +2 字节 **13/13 = 0xb9**、+3 字节 **13/13 = 0x00**、前 1 字节 **0/13** 属 imm32 操作码集合 {0x68,0xa1..0xa3,0xb8..0xbf}；形态为 `push x / push y / mov ecx,0x00b9xxxx`。4-gram 复核 .text 内 `[50-57][50-57]b9 00` 35 处、32 处 dword 落本节区间。机会基线期望 2.8（对照 .rdata 实测 14260 vs 期望 55.3 = 258 倍），4.6 倍属密度假象。反控：镜像外 0xb96000..0xba0000 得 23 处、0xb80000..0xb90000 得 189 处。全镜像值 = 0xb93000 或 0xb955c0 的 dword **各 0 处**；值 = RVA 0x7955c0 仅 1 处（fileoff 0xd0，即 DD[1] 本体）。⇒ 本节唯一的镜像内指针就是 PE 头那一条 RVA。

**结论 7（三处构造工艺痕迹）. ** ①文件头 0x228..0x2a0 存三条旧节表（.rdata/.data/.rsrc），与现表第 2..4 项**逐字节相同**，且 0x228 = 0x148 + 0xe0（SizeOfOptionalHeader），尾部旧数据未清理。②文件尾 272 字节 overlay = `1 | 0x110 | 0 | "tsun.dbg\\0" | "SUN.exe\\0" + 零填充`，0x110 恰为块长，**两 exe 该 272 字节逐字节相同**（sha256 前 32 位 55a5970f4f064e7dd08d48c7cc26d14c）。③内嵌 DOS 头副本与主头前 0x108 字节差 172 字节，差异集中 e_lfanew 与 0x4e..0xfa；副本保留原始 DOS 桩文本与 Rich 头（键 0x4d5f62e9），即抄的是改写**之前**的形态。

**结论 8（载荷只为被加载）. ** 新表 index 0 = xyr.dll，OFT 首项 0x80000001 = 按序号导入 1 号。XYR.dll（333312 字节，sha256 60b48f90…，MSVC 12.0，2014-11-18T09:29:37，DllChar 0x140）导出表**只有 1 个符号**：ord1 `?X@@YAXXZ` RVA 0x14d0，机器码为 `ret` + int3 填充；带 TLS 目录，回调 0x10029060（cmp [esp+8],3 / jne / call 0x10028c40 / ret 0xc），DllMain reason==1 → call 0x10031b76。⇒ 导入目的是让装载器映射该 DLL 以触发 TLS 回调与 DllMain，导出符号只是占位。同族：game.exe index 0 = xwis.dll，xwis.dll 同样只导出 `?X@@YAXXZ`（RVA 0x25a0）、同样 1 个 TLS 回调 0x10038480。

**正反控.** P1 push imm32 @0x401036 imm=0x3e8 → IMM32_IMMEDIATE；P2 call rel32 @0x40200a → REL_CALL_TARGET；P3 引用密度正控 .rdata 14260 / .data 31945 / .rsrc 221，远高于随机基线。N1 [0xb96000,0xb96100) 命中 0；N2 0xb79000 窗口命中 0；N3 描述符口径互斥（VA 15/16 失败、RVA 16/16 成功）。

**自抓错 5 条.** ①SizeOfImage 当 VA 比较（应比 0x400000+SizeOfImage）；②新旧表都按 VA 读得乱码并误判「15 条全 DIFF」；③用「新 i 对原 i」而非「新 i+1 对原 i」，把插入错位当字段差异；④先写「交集 0 ⇒ 重排」属结论先行，实测为 FT 沿用 + OFT/名字重编；⑤把 +0x148 当普通 RVA 数组，忽略 0x80000001 的序号导入位。

**未取得.** (a) 工具名与版本：overlay 的 `tsun.dbg`/`SUN.exe` 仅自报名，不作具名归属；(b) 注入时间点：mtime 2025-09-25 16:10 可任意改写，不作证据；(c) xyr.dll 网络行为属动态取证（静态只证其为 WS2_32 客户端，14 导入含 WSASocketW/WSASend/connect/select/getaddrinfo/freeaddrinfo，另有完成端口族 CreateIoCompletionPort/WaitForSingleObjectEx），留 win-main；(d) 内嵌副本 Rich 头无法与主头逐项比对。
"""

p = 'lead/GOAL_THREE_TARGETS_20261018.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '3a4f5aa72989bc733c0e3984e1f67fdf46fb6496ec9294845c37882a3f3f40ac', 'sha mismatch'

assert old.count(b'\r') == 337, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.before_r273_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + b'\n' + SEC.lstrip('\n').encode('utf-8')
open(p, 'wb').write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 337, 'CR changed'
assert rb.startswith(old)
print('OK CR=337')
