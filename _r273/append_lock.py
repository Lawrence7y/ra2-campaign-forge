import hashlib, time
SEC = """
## RJ · R273 .detour 身份定案（导入表注入器，非打包器）

**问题.** R272 (a) 停「.detour 由谁何时追加，静态不可判」。本轮改为可判二选一：打包器 vs 导入表注入器。判据两条且互相独立：①打包器必须重写 .text 并把 EP 迁到解压桩，注入器不动代码；②注入器必须保留原导入表（旧代码 IAT 槽引用不能失效），打包器不需要。

**A · 代码未动、只多第 5 节.** gamemd EP RVA 0x3cd80f（VA 0x7cd80f，.text 内）、NSections 5、SizeOfImage 0x796000（0x400000+0x796000=0xb96000 ≥ 节尾 0xb95718）、.text 特性 0x60000020 无写位；game.exe 同构（EP 0x385aa0、SizeOfImage 0x746000）。两文件 DD[1] = RVA 0x7955c0 / 0x745570，均在 .detour 内。打包器假设被否证。

**B · 节首 12 dword 清单四条独立等式.** +0x00=0x40、+0x04=`Dtr\\0`（全镜像唯一，0x497004）、+0x08=+0x0c=0x25c0、+0x10=0x40f0e0、+0x14=0x140、+0x20=0x3e1000、+0x24=0x608、+0x28=0x793000、+0x2c=0x108。等式：+0x08 = DD[1].RVA−本节 RVA；+0x10 指 .rdata 原导入表 VA 0x80f0e0 且 +0x14=0x140 为其字节数；+0x20/+0x24 = DD[12] 两项；+0x28=节表 VirtualAddress、+0x2c=节内 DOS 头副本长度。game.exe 逐字段同构（0x2570/0x3c6cf0/0x39a000/0x5fc/0x743000）。

**C · 节内布局无一处是代码.** vsz 0x2718 非零 6980 B：清单 / +0x40..0x148 DOS 头 0x108 副本（e_lfanew 改写为 0x108）/ **+0x148..0x758 十六 OFT 数组连续无空洞**（全 RVA）/ +0x0d68..0x25c0 名字区（339 互异 hint/name RVA）/ +0x25c0..0x2714 十六 descriptor + 全零终止（0x154 == DD[1].Size）/ 4 B 填充 + raw 尾全零。特性 0xc0000040 **无执行位**。口径唯一：RVA 读 16/16 成功，VA 读 15/16 失败。

**D · 新表 = 原表 + xyr 插到 index 0.** 新 i+1 对原 i：15 条 FT 完全相同、dll 序相同；OFT 全部不同（新表连续 +0x148..0x758）；hint/name RVA 集合**交集 0**（各 339）。⇒ 复制语义后在新节重造自足描述符与名字表，非搬家。

**E · 原表被保留且为存档死数据（闭合 R272 (b) 定性部分）.** 0x80f0e0 处 15 活+1 终止×0x14=0x140，15 条 FT 全落 DD[12] 区间，条目为 **VA 形式**（0x40f2f0）；全镜像值 = 0x80f0e0 的 dword 仅 1 处即清单 +0x10 本体（0x497010）。0x80f2f0 前 652 B 与 0x7e10d0 相同，因磁盘 IAT 未绑定仍存 OFT 的 RVA。身份 = 注入器归档的原导入表。

**F · 不被代码静态引用（判据比 R272 更硬）.** [0xb93000,0xb95718)：对齐 4 字节命中 13，全部满足 +2 字节 13/13=0xb9、+3 字节 13/13=0x00、前 1 字节 0/13 属 imm32 操作码集 {0x68,0xa1..0xa3,0xb8..0xbf}；形态 `push x/push y/mov ecx,0x00b9xxxx`。4-gram `[50-57][50-57]b9 00` 35 处、32 处落本节。期望 2.8（对照 .rdata 14260 vs 期望 55.3 = 258x）；镜像外 0xb96000..0xba0000 得 23 处、0xb80000..0xb90000 得 189 处。全镜像值 = 0xb93000/0xb955c0 各 0 处；RVA 0x7955c0 仅 1 处（0xd0，DD[1] 本体）。唯一镜像内指针即 PE 头那条 RVA。

**G · 三处工艺痕迹.** ①0x228..0x2a0 三条旧节表（.rdata/.data/.rsrc）与现表第 2..4 项逐字节相同，0x228=0x148+0xe0（SizeOfOptionalHeader），尾部未清理；②文件尾 272 B overlay = `1|0x110|0|"tsun.dbg\\0"|"SUN.exe\\0"+零填`，**两 exe 逐字节相同**（sha256 前 32 位 55a5970f4f064e7dd08d48c7cc26d14c）；③内嵌 DOS 头副本与主头差 172 B（e_lfanew + 0x4e..0xfa），保留原始 DOS 桩文本与 Rich 头（键 0x4d5f62e9）⇒ 抄的是改写前形态。

**H · 载荷只为被加载.** index 0 = xyr.dll，OFT 首项 0x80000001 = 按序号导入 1 号；XYR.dll 导出表仅 1 符号 ord1 `?X@@YAXXZ` RVA 0x14d0 = `ret`+int3；TLS 回调 0x10029060，DllMain reason==1 → 0x10031b76 ⇒ 导入目的是触发 TLS/DllMain。同族 game.exe index 0 = xwis.dll（同样仅导出 `?X@@YAXXZ` RVA 0x25a0、1 个 TLS 回调 0x10038480）。

**反控.** P1/P2/P3 正控（imm32、rel32、.rdata/.data/.rsrc 引用密度 14260/31945/221）；N1 [0xb96000,0xb96100) 0 命中；N2 0xb79000 窗口 0 命中；N3 描述符口径互斥。

**自抓错 5 条.** SizeOfImage 当 VA；两表同按 VA 读致「15 条全 DIFF」；新 i 对原 i 错位；「交集 0 ⇒ 重排」结论先行（实为 FT 沿用+OFT/名字重编）；+0x148 忽略序号导入位。

**未取得.** (a) 工具名/版本（`tsun.dbg`/`SUN.exe` 仅自报名，不作具名归属）；(b) 注入时间点（mtime 可改写）；(c) xyr.dll 网络行为属动态（静态只证 WS2_32 客户端：WSASocketW/WSASend/connect/select/getaddrinfo/freeaddrinfo + 完成端口族），留 win-main；(d) 内嵌副本 Rich 头无法与主头逐项比对。

**子代理.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡：全文件扫描 + 正反控 + 结论「不被静态引用」，与主会话独立判据一致）；#913 hy4/exec B 卡（.data 影子区读写面）在本轮收口时仍未结束，结果不并入本轮任何断言，顺延至 R274。并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。
"""

p = 'lead/LEAD_LOCK'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == 'c040ce7e1b1aa369201a9a32237eadb509e524ba22501b1a730f6a3e64c33b2e', 'sha mismatch'
assert old.count(b'\r') == 137, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/LEAD_LOCK.before_r273_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + SEC.lstrip('\n').encode('utf-8')
open(p, 'wb').write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 137, 'CR changed'
assert rb.startswith(old)
print('OK CR=137')
