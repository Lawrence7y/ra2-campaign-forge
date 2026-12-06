import os, hashlib

BASE = 'R17_LEAD_BASELINE'
TS = '20261202T054500'

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

targets = {
    'lead/next_re_20261117_r14/R14_COMMON.md': (1081, '554d21548487a7dc'),
    'lead/GOAL_THREE_TARGETS_20261018.md': (337, '837dc5fa19112c53'),
    'lead/LEAD_LOCK': (137, '15c6020fac700908'),
    'lead/next_re_20261117_r14/STATUS_BOARD.md': (0, '6c8305aa36f4b308'),
}
for p, (cr, s16) in targets.items():
    d = open(p, 'rb').read()
    assert d.count(b'\r') == cr, (p, d.count(b'\r'))
    assert hashlib.sha256(d).hexdigest().startswith(s16), (p, hashlib.sha256(d).hexdigest())
    bak = os.path.join(BASE, os.path.basename(p) + '.r290_' + TS + '.bak')
    with open(bak, 'xb') as f:
        f.write(d)
    print("BAK %s %d bytes sha %s" % (bak, len(d), sha(bak)[:16]))

SEC358 = """
## 2.358 · R290 HouseClass 名册 [0xa80228] = DynamicVectorClass<HouseClass*> 直证 ＋ 0x50c170 按名查索引（HouseClass 名字字段 +0x15ff4，21 字节）＋ 0x68ace9 索引链闭合成「按 [Basic] Player 选本地 House，未命中回落 0」＋ 模式 4 分支方向订正（<human player> 字面量）

**A 开局问题与判据.** R289 结转「0x68ace9 的 [0xa8022c]+idx*4 索引来源」。两个候选：E1 按名查表得索引（表元素为 HouseClass*，用 HouseClass 名字匹配 INI 的 Basic/Player）；E2 固定常量 0。区分观察：若 0x50c170 内部含逐字节串比较、返回命中下标、未命中返 -1，且调用点把 -1 改 0，则 E1 成立。三条全命中 E1。

**B 容器 0xa80228 直证.** ctor 0x4e6ce0 于 0x4e6cfd c7 05 28 02 a8 00 e4 9e 7e 00 写 vptr=0x7e9ee4 = .?AV?$DynamicVectorClass@PAVHouseClass@@@@（COL 0x801448、TD 0x8233a8）；同时 0x4e6ce7 a3 2c 02 a8 00 清 Items、0x4e6d11 a3 38 02 a8 00 清 Count、0x4e6d07 c7 05 3c 02 a8 00 0a 00 00 00 置 Growth=0xa、0x4e6cf1 c6 05 34 02 a8 00 01 置标志 +0xc=1。dtor 0x4e6d20 于 0x4e6d28 c7 05 28 02 a8 00 04 9f 7e 00 把 vptr 切成 0x7e9f04 = .?AV?$VectorClass@PAVHouseClass@@@@（同对象基类视图，非第二个容器）。字段布局实测（this=0xa80228）：+0 vptr、+4 Items(0xa8022c)、+8 Capacity(0xa80230)、+0xc/+0xd 两个标志字节(0xa80234/0xa80235)、+0x10 Count(0xa80238)、+0x14 Growth(0xa8023c)。

**C 查表成员 0x50c170.** 0x50c173 a1 38 02 a8 00 读 Count、0x50c184 7e 72 Count<=0 直接未命中、0x50c186 8b 2d 2c 02 a8 00 取 Items、0x50c18c 8b 7d 00 取首元素、0x50c192 81 c7 f4 5f 01 00 加 0x15ff4 取名字、0x50c19a f2 ae repne scasb 求长、0x50c1c2 3a 1e 与 0x50c1cf 3a 5e 01 逐字节比较、0x50c1f1 83 c5 04 步长 4、0x50c1f4 3b d0 与 Count 比较、两条 ret：0x50c1fb 83 c8 ff 返 -1（ret 0x50c202）、0x50c206 8b c2 mov eax,edx 返命中下标（ret 0x50c20c）。入参走 ecx，0x50c180 存入 [esp+0x10]、0x50c1ba 载入 esi 当字节串比较，函数体内无任何 [ecx+off] 对象字段读取 ⇒ ecx 是待查名字符串指针而非 this 对象。

**D 8 个直接调用点与 -1 处理.** 0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f。其中 7 处紧跟 cmp x,-1；唯一不判空的 0x4752ad 把返回值当移位位数（0x4752b7 8b c8 mov ecx,eax、0x4752b9 d3 e2 shl edx,cl），不做数组下标。故全语料不存在以 -1 作索引读 [0xa8022c]-4 的站点；R290 执行卡 A 的独立复算亦得同一结论（其口径差异见 J）。

**E 索引链闭合（0x68acb3..0x68ad25）.** 0x68acaa a1 38 b2 a8 00 + 0x68acaf 85 c0 + 0x68acb1 75 4c 门控：仅 [0xa8b238]==0 走本路径。0x68acb3 8d 4c 24 24 lea ecx,[esp+0x24]、0x68acb7 6a 14 push 0x14、0x68acb9 51 push 缓冲、0x68acba 68 64 9f 88 00 push 0x889f64（空串默认值）、0x68acbf 68 a4 bf 82 00 push 0x82bfa4 = "Player"、0x68acc4 68 9c bf 82 00 push 0x82bf9c = "Basic"、0x68acc9 8b cf mov ecx,edi、0x68accb e8 40 dd e9 ff call 0x528a10（通用 INI 读，全语料 650 调用点，5 实参 + ecx=this）。随后 0x68acd0 lea ecx,[esp+0x24]、0x68acd4 call 0x50c170、0x68acd9 83 f8 ff cmp eax,-1、0x68acdc 75 02 jne、0x68acde 33 c0 未命中改 0、0x68ace0 8b 15 2c 02 a8 00、0x68ace6 8b 04 82 [edx+eax*4]、0x68ace9 a3 4c 3d a8 00 写 [0xa83d4c]、0x68acee 8b 40 34、0x68acf1 8b 88 b8 00 00 00、0x68acf7 89 8e 74 1c 00 00。

**F HouseClass 名字字段 +0x15ff4（21 字节）.** ctor 0x4f54a0 于 0x4f5d41 88 9d f4 5f 01 00 清首字节；名字之后的下一个字节字段是 +0x16009（0x4f5d4d 88 9d 09 60 01 00），0x16009-0x15ff4 = 0x15 = 21。两处落名拷贝均为 5 个 dword + 1 字节 NUL：0x4f62e9 b9 05 00 00 00 + 0x4f62f8 f3 a5；0x68802d b9 05 00 00 00 + 0x688038 f3 a5 + 0x68803a a4。与 INI 读长度 0x14（20 字符）互洽。

**G 模式 4 分支方向订正.** 0x687fce 83 3d 38 b2 a8 00 04 cmp dword [0xa8b238],4、0x687fd5 75 73 jne 0x68804a。**jne 落点 0x68804a 才是模式 4**：0x68804a ba 8c dc 83 00 mov edx,0x83dc8c（字面量 "<human player>"）+ 0x688059 6a 14 push 0x14 + 0x68805f push 目标 + 0x688065 call 0x7c91d0 落名；非模式 4 才走 0x687fd7 段：0x7b66d0（UTF-16 串构造）→0x7b7f90（宽度转换）→0x7b6760（释放中间串）→0x7b5400（取指针，空则回 0x889f64 空串）→0x688012 call 0x7c91d0。两条分支在同一地址 [ebp+0x15ff4] 落名（0x68801f 与 0x688072 均 8d 85 f4 5f 01 00）。R289 起把该句叙述成「模式 4 用 INI 名」，实测方向相反，本轮订正。0x689eb9 push 0x83de70 = "StartX"、0x689ebe push 0x83de68 = "Header"、0x689ed5 push 0x83de60 = "StartY" ⇒ 0x689e90 是读地图/战役 House 配置（StartX/StartY）的包装，0x68acff 处回调 0x687f10，0x687f10 才是建屋主体（循环按 [0xa8da78] 逐项 0x687f9b 68 b8 60 01 00 push 0x160b8 + 0x687fa8 call 0x7c8e17 分配、0x687fc3 call 0x4f54a0 构造；调用点仅 0x68745e 与 0x68acff）。

**H 0xa83d4c 生命周期 4 写站点.** mov dword ptr [0xa83d4c], 全语料 4 处且无其它写入形态：0x52d9de 89 1d 4c 3d a8 00（ebx，前 0x52d9c4 33 db）、0x685231 89 1d 4c 3d a8 00（ebx，前 0x68522f 33 db）为每局重置清零；0x688109 89 2d 4c 3d a8 00（ebp = 0x4f54a0 返回值）与 0x68ace9 a3 4c 3d a8 00（名册元素）为赋值。两个非零写点后 8 条内各有标志位置 1：0x68810f c6 85 ed 01 00 00 01、0x68ad0c c6 82 ec 01 00 00 01、0x68ad18 c6 80 ed 01 00 00 01。0x688109 受 0x688107 75 0d 门控，条件为 [esp+0x10]==0；[esp+0x10] 在 0x687f66 置 −1、在 0x687f88 被选中索引覆盖（0x687f97 载入后 0x687fa0 8b 1c 86 mov ebx,[esi+eax*4]），故该门控等价于「选中的是名册第 0 项」。

**I 0x50b6f0 三返回谓词与 +0x1ec/+0x1ed/+0x1ee 跨类复用.** 0x50b6f0 a1 38 b2 a8 00 + 85 c0 + 75 1d；[0xa8b238]==0 分支读 byte[ecx+0x1ec]（0x50b6f9 8a 81 ec 01 00 00）与 byte[ecx+0x1ed]（0x50b703 8a 81 ed 01 00 00），两者皆 0 返 0（0x50b70d 33 c0 c3）否则返 1（0x50b710 b8 01 00 00 00 c3）；非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 与 [0xa83d4c] 同一性比较。217 个直接调用点、0 处立即数引用（不进任何 vtable）。对象写站点（排除 [esp+..] 栈局部）：+0x1ec 13 处、+0x1ed 5 处、+0x1ee 8 处；+0x1ed 与 +0x1ee 全为 byte 宽度，+0x1ec 混合 4 byte + 9 dword；按所属函数首条 RTTI 立即数写归属，+0x1ec 跨 5 个名字（DynamicVectorClass@PAVTagClass、ObjectTypeClass、XSurface、TypeList@PBVVoxelAnimTypeClass、不可归属）⇒ 多类复用偏移，不能按 HouseClass 单类定名。一致性检查：同法扫 +0x1f0 得 14 处 ≠ 13 处，说明扫描按偏移精确匹配。

**J 复算、交叉工具链与子代理.** _r290/m02_final.py 35 PASS/0 FAIL、m03_offsets.py 17 PASS/0 FAIL、m04_namechain.py 21 PASS/0 FAIL；三脚本只读 _r281_lead/insn.tsv 与 _r287b/lib.py，未重扫 .text、未开 detail、无孤儿进程。i686-w64-mingw32-objdump 对 0x68acb3..0x68ad70 的逐条输出与 Capstone 完全一致（33 条，含 0x68acd4 call 0x50c170、0x68ace9 mov %eax,0xa83d4c）。执行卡 #1068 R290_A_50C170 hy4flash-free（0x50c170 语义 CONFIRMED、8 调用点 CONFIRMED、0xa8022c/0xa80238 BSS+2 写站点 CONFIRMED、步长 4 CONFIRMED；P3 修正我方「ecx 是 this」为「ecx 是字符串指针」，与本节 C 一致）、#1069 R290_B_GLOBAL hy4flash-free（0xa8022c 2 写站点、两函数 RTTI 0x7e9ee4/0x7e9f04、字段布局、0xa83d4c 4 写站点、两清零点每局初始化、反控 2/2 命中全部 CONFIRMED；并指出 0x4e6d20 是 VectorClass 基类析构而非第二个容器，已采纳）。门禁 check_disc.py（R166）exit 0，C16 345 节全钉 unpinned 0，C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646，C20 三路一致。

**K 未取得.** ① HouseClass +0x1ec 与 +0x1ed 的业务名（现仅知 +0x1ed 由 0x68810f / 0x68ad18 置 1、+0x1ec 由 0x6880ad / 0x68ad0c 置 1、0x68ad25 清 +0x56f4）；② 0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0 六处 +0x1ee 写者的类归属；③ 0x4752ad 用 -1 当移位位数是否有意（-1&31=31 得 bit31）；④ 0x4f54a0 的 1023 条构造体里 +0x1ec..+0x1ee 三字节是否只作布尔。
"""

SEC358 = SEC358.replace('\r\n', '\n')
p = 'lead/next_re_20261117_r14/R14_COMMON.md'
d = open(p, 'rb').read()
assert d.count(b'\r') == 1081
add = SEC358
if not d.endswith(b'\n'):
    add = '\n' + add
open(p, 'wb').write(d + add.encode('utf-8'))
d2 = open(p, 'rb').read()
print("R14_COMMON after cr=%d lf=%d bytes=%d sha=%s" % (d2.count(b'\r'), d2.count(b'\n'), len(d2), sha(p)[:16]))
assert d2.count(b'\r') == 1081
assert d2.startswith(d)
assert b'## 2.358' in d2
