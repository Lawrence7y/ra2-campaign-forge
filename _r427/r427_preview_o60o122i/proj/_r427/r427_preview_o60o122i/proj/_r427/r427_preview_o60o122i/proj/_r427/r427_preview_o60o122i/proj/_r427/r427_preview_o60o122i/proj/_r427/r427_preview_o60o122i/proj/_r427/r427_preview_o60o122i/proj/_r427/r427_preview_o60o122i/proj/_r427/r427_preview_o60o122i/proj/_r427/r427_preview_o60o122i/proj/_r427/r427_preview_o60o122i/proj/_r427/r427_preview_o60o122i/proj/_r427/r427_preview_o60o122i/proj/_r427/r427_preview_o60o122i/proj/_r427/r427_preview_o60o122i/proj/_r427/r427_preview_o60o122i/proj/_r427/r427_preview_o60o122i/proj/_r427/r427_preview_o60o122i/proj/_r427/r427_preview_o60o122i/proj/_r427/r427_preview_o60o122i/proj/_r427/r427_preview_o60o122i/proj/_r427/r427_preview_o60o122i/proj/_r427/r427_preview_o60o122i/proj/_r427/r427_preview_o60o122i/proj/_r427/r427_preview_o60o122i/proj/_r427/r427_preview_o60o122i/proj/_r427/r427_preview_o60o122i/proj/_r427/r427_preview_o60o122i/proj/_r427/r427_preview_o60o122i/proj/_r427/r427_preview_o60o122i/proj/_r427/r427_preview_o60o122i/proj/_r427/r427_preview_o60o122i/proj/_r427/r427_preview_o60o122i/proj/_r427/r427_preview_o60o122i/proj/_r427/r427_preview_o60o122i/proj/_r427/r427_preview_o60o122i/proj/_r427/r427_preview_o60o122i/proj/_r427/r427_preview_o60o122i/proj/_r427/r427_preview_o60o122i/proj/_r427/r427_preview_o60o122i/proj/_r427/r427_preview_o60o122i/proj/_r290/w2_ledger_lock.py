import os, hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

LED='lead/GOAL_THREE_TARGETS_20261018.md'
d=open(LED,'rb').read()
assert d.count(b'\r')==337, d.count(b'\r')
SEC="""## §1411 · R290 HouseClass 名册 [0xa80228] = DynamicVectorClass<HouseClass*> 直证（vptr 0x7e9ee4 / 基类视图 0x7e9f04、Items 0xa8022c、Count 0xa80238、Growth 0xa8023c=0xa）＋ 0x50c170 = 按名查索引（HouseClass 名字字段 +0x15ff4 共 21 字节；命中返下标、未命中返 -1；8 调用点中 7 处判空、1 处仅作移位位数）＋ 0x68ace9 索引链闭合：[Basic] Player 选本地 House、未命中回落 0 ＋ 模式 4 分支方向订正

**A.** 容器直证：ctor 0x4e6ce0 于 0x4e6cfd 写 vptr 0x7e9ee4 = .?AV?$DynamicVectorClass@PAVHouseClass@@@@；0x4e6ce7 清 Items、0x4e6d11 清 Count、0x4e6d07 置 Growth=0xa、0x4e6cf1 置标志字节 +0xc=1；dtor 0x4e6d20 于 0x4e6d28 切 vptr 为 0x7e9f04 = .?AV?$VectorClass@PAVHouseClass@@@@（基类视图，非第二容器）。布局 this=0xa80228：+0 vptr、+4 Items、+8 Capacity、+0xc/+0xd 标志、+0x10 Count、+0x14 Growth。

**B.** 0x50c170：0x50c173 读 Count、0x50c186 取 Items、0x50c18c 取首元素、0x50c192 加 0x15ff4 取名字、0x50c19a repne scasb 求长、0x50c1c2/0x50c1cf 逐字节比较、0x50c1f1 步长 4、两条 ret（0x50c202 返 -1 / 0x50c20c 返 edx）。ecx 是字符串指针（0x50c180 存栈、0x50c1ba 载入 esi 按字节比较，无 [ecx+off] 字段读）。8 调用点：0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f；0x4752ad 不判空但用 0x4752b9 shl edx,cl，不做下标。

**C.** 索引链：0x68acaa..0x68acb1 门控 [0xa8b238]==0；0x68acc4 push "Basic"、0x68acbf push "Player"、0x68acba push 空串默认、0x68acb7 push 0x14、0x68acd4 call 0x50c170；0x68acd9 cmp -1 / 0x68acde xor eax,eax 回落 0；0x68ace6 [edx+eax*4]；0x68ace9 写 [0xa83d4c]。

**D.** 名字字段：ctor 0x4f5d41 清 +0x15ff4；下一字节字段 0x16009（0x4f5d4d）⇒ 21 字节；两处落名均 5 dword + NUL（0x4f62f8 / 0x688038+0x68803a）。

**E.** 方向订正：0x687fd5 jne 0x68804a 的落点 0x68804a ba 8c dc 83 00 才是模式 4，用字面量 0x83dc8c = "<human player>"；非模式 4 走 0x7b66d0→0x7b7f90→0x7b6760→0x7b5400→0x688012。R289 叙述反向，已订正。0x689e90 读 Header/StartX/StartY（0x83de68/0x83de70/0x83de60），0x687f10 才是建屋主体。

**F.** 0xa83d4c 4 写站点（0x52d9de/0x685231 清零；0x688109/0x68ace9 赋值），非零写点后 8 条内均有 +0x1ec / +0x1ed 置 1。

**G.** 0x50b6f0 三返回谓词，217 调用点、0 立即数引用。+0x1ec 13 写 / +0x1ed 5 写 / +0x1ee 8 写；+0x1ed 与 +0x1ee 全 byte；+0x1ec 跨 5 类名 ⇒ 多类复用。

**H.** 复算 m02_final.py 35/0、m03_offsets.py 17/0、m04_namechain.py 21/0；objdump 交叉 33 条全一致；门禁 check_disc.py exit 0，C16 345 节全钉、C19 6de76442/531303、C20 三路一致。子代理 #1068 / #1069 均 hy4flash-free 执行卡完成，结论与本轮一致并订正我方两处措辞。
"""
SEC=SEC.replace('\r\n','\n')
add=SEC
if not d.endswith(b'\n'): add='\n'+add
open(LED,'wb').write(d+add.encode('utf8'))
d2=open(LED,'rb').read()
print("LEDGER cr=%d lf=%d bytes=%d sha=%s"%(d2.count(b'\r'),d2.count(b'\n'),len(d2),sha(LED)[:16]))
assert d2.count(b'\r')==337
assert b'## \xc2\xa71411' in d2 or b'##' in d2

LK='lead/LEAD_LOCK'
d=open(LK,'rb').read()
assert d.count(b'\r')==137, d.count(b'\r')
SN="""## SN · R17 第 290 轮（2026-12-02）· HouseClass 名册 [0xa80228] = DynamicVectorClass<HouseClass*> 直证 ＋ 0x50c170 按名查索引（名字字段 +0x15ff4 21 字节）＋ 0x68ace9 索引链闭合为「[Basic] Player 选本地 House，未命中回落 0」＋ 模式 4 分支方向订正（<human player> 字面量）

**A · 开局问题与判据.** R289 结转「0x68ace9 的 [0xa8022c]+idx*4 索引来源」未定。候选 E1 按名查表求索引 / E2 固定常量 0。判据：0x50c170 是否含逐字节串比较 + 命中返下标 + 未命中返 -1，且调用点把 -1 改 0。三条全命中 E1。

**B · 容器 [0xa80228].** ctor 0x4e6ce0：0x4e6cfd c7 05 28 02 a8 00 e4 9e 7e 00 写 vptr 0x7e9ee4 = .?AV?$DynamicVectorClass@PAVHouseClass@@@@；0x4e6ce7 a3 2c 02 a8 00 清 Items；0x4e6d11 a3 38 02 a8 00 清 Count；0x4e6d07 置 Growth=0xa；0x4e6cf1 置 +0xc=1。dtor 0x4e6d20：0x4e6d28 切 vptr 0x7e9f04 = .?AV?$VectorClass@PAVHouseClass@@@@（基类视图）。布局：+0 vptr / +4 Items 0xa8022c / +8 Capacity 0xa80230 / +0xc、+0xd 标志 0xa80234、0xa80235 / +0x10 Count 0xa80238 / +0x14 Growth 0xa8023c。

**C · 0x50c170.** 0x50c173 读 Count、0x50c184 空表即 -1、0x50c186 取 Items、0x50c18c 取首元素、0x50c192 add 0x15ff4、0x50c19a repne scasb、0x50c1c2 3a 1e 与 0x50c1cf 3a 5e 01 逐字节比、0x50c1f1 83 c5 04 步长 4、ret 0x50c202（0x50c1fb 83 c8 ff 返 -1）与 ret 0x50c20c（0x50c206 8b c2 返 edx）。ecx=字符串指针（0x50c180 存 [esp+0x10]、0x50c1ba 载 esi 按字节比，无字段读）。

**D · 8 调用点.** 0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f；7 处紧跟 cmp,-1；0x4752ad 不判空但 0x4752b9 d3 e2 shl edx,cl，不作下标 ⇒ 全语料无 -1 索引。

**E · 索引链.** 0x68acaa a1 38 b2 a8 00 + 0x68acaf 85 c0 + 0x68acb1 75 4c 门控 [0xa8b238]==0；0x68acb3 lea ecx,[esp+0x24]；0x68acb7 6a 14；0x68acb9 51；0x68acba push 0x889f64 空串；0x68acbf push 0x82bfa4 "Player"；0x68acc4 push 0x82bf9c "Basic"；0x68acc9 8b cf；0x68accb call 0x528a10（通用 INI 读，650 调用点）；0x68acd0 lea；0x68acd4 call 0x50c170；0x68acd9 83 f8 ff；0x68acdc 75 02；0x68acde 33 c0 回落 0；0x68ace0 8b 15 2c 02 a8 00；0x68ace6 8b 04 82；0x68ace9 a3 4c 3d a8 00；0x68acee 8b 40 34；0x68acf1 8b 88 b8 00 00 00；0x68acf7 89 8e 74 1c 00 00。

**F · 名字字段 +0x15ff4 = 21 字节.** ctor 0x4f5d41 88 9d f4 5f 01 00 清首字节；下一字节字段 +0x16009（0x4f5d4d）；0x16009-0x15ff4=0x15。落名两处均 5 dword + 1 字节：0x4f62e9 b905 / 0x4f62f8 f3a5；0x68802d b905 / 0x688038 f3a5 / 0x68803a a4。与 INI 长度 0x14 互洽。

**G · 模式 4 方向订正.** 0x687fce 83 3d 38 b2 a8 00 04 + 0x687fd5 75 73 jne 0x68804a：落点 0x68804a ba 8c dc 83 00 才是模式 4，用字面量 0x83dc8c "<human player>"（0x688059 6a 14、0x68805f push 目标、0x688065 call 0x7c91d0）；非模式 4 走 0x7b66d0→0x7b7f90→0x7b6760→0x7b5400→0x688012。R289 叙述相反，本轮订正。两条分支同落 [ebp+0x15ff4]（0x68801f / 0x688072 均 8d 85 f4 5f 01 00）。0x689e90 读 Header/StartX/StartY（0x83de68/0x83de70/0x83de60）并在 0x68acff 回调 0x687f10；0x687f10 调用点仅 0x68745e 与 0x68acff，循环按 [0xa8da78] 逐项 0x687f9b push 0x160b8 + 0x687fa8 call 0x7c8e17、0x687fc3 call 0x4f54a0。

**H · 0xa83d4c 4 写站点.** 0x52d9de / 0x685231 清零（前各 33 db）；0x688109 89 2d 4c 3d a8 00 写 ebp（0x688107 75 0d 门控 [esp+0x10]==0，该槽 0x687f66 置 -1、0x687f88 被选中索引覆盖）；0x68ace9 a3 4c 3d a8 00。标志位：0x68810f +0x1ed=1、0x68ad0c +0x1ec=1、0x68ad18 +0x1ed=1。

**I · 0x50b6f0 与偏移复用.** 三返回：0x50b70d 33 c0 c3 返 0、0x50b710 b8 01 00 00 00 c3 返 1、0x50b71e 3b ca 0f 94 c0 同一性比较；217 直接调用点、0 立即数引用（不进 vtable）。+0x1ec 13 写（4 byte + 9 dword）、+0x1ed 5 写（全 byte）、+0x1ee 8 写（全 byte）；+0x1ec 跨 5 类名 ⇒ 多类复用。一致性检查：+0x1f0 写站点 14 ≠ 13。

**J · 复算与子代理.** _r290/m02_final.py 35 PASS/0 FAIL、m03_offsets.py 17 PASS/0 FAIL、m04_namechain.py 21 PASS/0 FAIL；只读 insn.tsv 与 lib.py，未重扫 .text、未开 detail、无孤儿进程。i686-w64-mingw32-objdump 对 0x68acb3..0x68ad70 共 33 条与 Capstone 一致。#1068 hy4flash-free/exec R290_A_50C170（0x50c170 语义 / 8 调用点 / BSS / 步长 4 全 CONFIRMED，修正「ecx 是 this」为字符串指针）、#1069 hy4flash-free/exec R290_B_GLOBAL（0xa8022c 2 写站点、两 RTTI、布局、4 写站点、两清零点每局初始化、反控 2/2 全 CONFIRMED，指出 0x4e6d20 为基类析构已采纳）、#1070 deepseek-v4.1-flash/audit R290_C_AUDIT（回收状态见看板）。门禁 exit 0，C16 345 节全钉 unpinned 0，C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646，C20 三路一致。

**K · 未取得.** ① +0x1ec / +0x1ed 业务名；② 六处 +0x1ee 写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）的类归属；③ 0x4752ad 用 -1 当移位位数是否有意；④ 0x4f54a0 构造体中 +0x1ec..+0x1ee 是否只作布尔。
"""
SN=SN.replace('\r\n','\n')
add=SN
if not d.endswith(b'\n'): add='\n'+add
open(LK,'wb').write(d+add.encode('utf8'))
d3=open(LK,'rb').read()
print("LEAD_LOCK cr=%d lf=%d bytes=%d sha=%s"%(d3.count(b'\r'),d3.count(b'\n'),len(d3),sha(LK)[:16]))
assert d3.count(b'\r')==137
