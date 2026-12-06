import os,hashlib
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
d=open(p,'rb').read()
assert d.count(b'\r')==0
assert hashlib.sha256(d).hexdigest().startswith('6c8305aa36f4b308')
n0=d.count(b'\n')
REC="""## R290（2026-12-02）· 名册 [0xa80228] = DynamicVectorClass<HouseClass*> 直证 + 0x50c170 按名查索引（名字字段 +0x15ff4 共 21 字节）+ 0x68ace9 索引链闭合「[Basic] Player 选本地 House、未命中回落 0」+ 模式 4 分支方向订正

- 开局问题：R289 结转「0x68ace9 的 [0xa8022c]+idx*4 索引来源未定」。候选 E1 按名查表求索引 / E2 固定常量 0。判据：0x50c170 是否含逐字节串比较、命中返下标、未命中返 -1，且调用点把 -1 改 0。三条全命中 E1。
- 容器直证：ctor 0x4e6ce0 于 0x4e6cfd c7052802a800e49e7e00 写 vptr 0x7e9ee4 = .?AV?$DynamicVectorClass@PAVHouseClass@@@@；0x4e6ce7 a32c02a800 清 Items、0x4e6d11 a33802a800 清 Count、0x4e6d07 置 Growth=0xa、0x4e6cf1 置 +0xc=1。dtor 0x4e6d20 于 0x4e6d28 切 vptr 0x7e9f04 = .?AV?$VectorClass@PAVHouseClass@@@@（基类视图，非第二容器）。布局：+0 vptr / +4 Items 0xa8022c / +8 Capacity 0xa80230 / +0xc、+0xd 标志 0xa80234、0xa80235 / +0x10 Count 0xa80238 / +0x14 Growth 0xa8023c。
- 查表成员 0x50c170：0x50c173 读 Count、0x50c184 空表即 -1、0x50c186 8b2d2c02a800 取 Items、0x50c18c 8b7d00 取首元素、0x50c192 81c7f45f0100 加 0x15ff4 取名字、0x50c19a f2ae repne scasb、0x50c1c2 3a1e 与 0x50c1cf 3a5e01 逐字节比、0x50c1f1 83c504 步长 4、两条 ret：0x50c202（0x50c1fb 83c8ff 返 -1）与 0x50c20c（0x50c206 8bc2 返 edx）。ecx 是待查字符串指针（0x50c180 存 [esp+0x10]、0x50c1ba 载 esi 按字节比，函数体内无 [ecx+off] 字段读）。
- 8 个直接调用点：0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f；7 处紧跟 cmp,-1；唯一不判空的 0x4752ad 把返回值当移位位数（0x4752b7 8bc8、0x4752b9 d3e2 shl edx,cl），不做数组下标 ⇒ 全语料不存在 -1 索引读 [0xa8022c]-4。
- 索引链闭合：0x68acaa a138b2a800 + 0x68acaf 85c0 + 0x68acb1 754c 门控 [0xa8b238]==0；0x68acb3 lea ecx,[esp+0x24]；0x68acb7 6a14 长度 0x14；0x68acb9 51；0x68acba push 0x889f64 空串默认；0x68acbf push 0x82bfa4 "Player"；0x68acc4 push 0x82bf9c "Basic"；0x68acc9 8bcf；0x68accb call 0x528a10（通用 INI 读，全语料 650 调用点，5 实参 + ecx=this）；0x68acd4 call 0x50c170；0x68acd9 83f8ff / 0x68acdc 7502 / 0x68acde 33c0 回落 0；0x68ace6 8b0482 [edx+eax*4]；0x68ace9 a34c3da800 写 [0xa83d4c]；0x68acee 8b4034、0x68acf1 8b88b8000000、0x68acf7 898e741c0000。
- 名字字段 +0x15ff4 = 21 字节：ctor 0x4f5d41 889df45f0100 清首字节；名字之后的下一个字节字段 +0x16009（0x4f5d4d）；0x16009-0x15ff4=0x15。落名两处均 5 dword + 1 字节：0x4f62e9 b905 / 0x4f62f8 f3a5；0x68802d b905 / 0x688038 f3a5 / 0x68803a a4。与 INI 长度 0x14 互洽。
- 模式 4 方向订正：0x687fce 833d38b2a80004 + 0x687fd5 7573 jne 0x68804a，落点 0x68804a ba8cdc8300 才是模式 4，用字面量 0x83dc8c "<human player>"（0x688059 6a14、0x68805f push 目标、0x688065 call 0x7c91d0）；非模式 4 才走 0x7b66d0->0x7b7f90->0x7b6760->0x7b5400->0x688012。R289 叙述相反，本轮订正。两条分支同落 [ebp+0x15ff4]（0x68801f / 0x688072 均 8d85f45f0100）。0x689e90 读 Header/StartX/StartY（0x83de68 / 0x83de70 / 0x83de60）并在 0x68acff 回调 0x687f10；0x687f10 调用点仅 0x68745e 与 0x68acff。
- 0xa83d4c 4 写站点：0x52d9de / 0x685231 清零（前各 33db）；0x688109 892d4c3da800 写 ebp（0x688107 750d 门控 [esp+0x10]==0，该槽 0x687f66 置 -1、0x687f88 被选中索引覆盖、0x687fa0 8b1c86 取元素）；0x68ace9 a34c3da800。标志位 0x68810f +0x1ed=1、0x68ad0c +0x1ec=1、0x68ad18 +0x1ed=1。
- 0x50b6f0 三返回谓词：0x50b70d 33c0c3 返 0、0x50b710 b801000000c3 返 1、0x50b71e 3bca0f94c0 同一性比较；217 直接调用点、0 立即数引用（不进 vtable）。+0x1ec 13 写（4 byte + 9 dword）、+0x1ed 5 写（全 byte）、+0x1ee 8 写（全 byte）；+0x1ec 跨 5 类名（DynamicVectorClass@PAVTagClass / ObjectTypeClass / XSurface / TypeList@PBVVoxelAnimTypeClass / 不可归属）⇒ 多类复用。一致性检查：+0x1f0 写站点 14 != 13。
- 复算：_r290/m02_final.py 35 PASS/0 FAIL、m03_offsets.py 17 PASS/0 FAIL、m04_namechain.py 21 PASS/0 FAIL；三脚本只读 _r281_lead/insn.tsv 与 _r287b/lib.py，未重扫 .text、未开 detail、无孤儿进程。i686-w64-mingw32-objdump 对 0x68acb3..0x68ad70 共 33 条与 Capstone 完全一致。
- 子代理：#1068 hy4flash-free/exec R290_A_50C170（0x50c170 语义 / 8 调用点 / BSS / 步长 4 全 CONFIRMED，并修正我卡面「ecx 是 this」为「ecx 是字符串指针」）、#1069 hy4flash-free/exec R290_B_GLOBAL（0xa8022c 2 写站点、两 RTTI 0x7e9ee4/0x7e9f04、字段布局、0xa83d4c 4 写站点、两清零点每局初始化、反控 2/2 全 CONFIRMED；指出 0x4e6d20 为 VectorClass 基类析构而非第二容器，已采纳）、#1070 deepseek-v4.1-flash/audit R290_C_AUDIT（派发后回收状态见本轮记录 L 段）。
- 四件套：R14_COMMON 2.358（CR 1081，LF 20171->20195）、台账 §1411（CR 337，LF 52032->52049）、LEAD_LOCK SN（CR 137，LF 12183->12206）、看板第 290 轮（CR 0）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① +0x1ec / +0x1ed 业务名；② 六处 +0x1ee 写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）类归属；③ 0x4752ad 用 -1 当移位位数是否有意；④ 0x4f54a0 构造体中 +0x1ec..+0x1ee 是否只作布尔。
- 下轮待办：R291 继续 gamemd.exe 静态本体取证：(1)【最高】HouseClass +0x1ec / +0x1ed 业务名（从 0x6880ad 置 1 与 0x6881b1 对后续 House 清 0 的分支条件反推，配 0x50b6f0 的 217 个消费点分类）；(2) 0x5f7090 / 0x5f8110 / 0x5f9070 / 0x611xx 四处 +0x1ec dword 写者与 byte 写者的语义分层；(3) 0x6f2cd5 的 +0x1ec dword 写（0x6f2b40 函数）是否 HouseClass 的 +0x1ec 跨类复用；(4) 0x4f54a0 构造体 1023 条中 +0x1ec..+0x1ee 三字节的写读全集；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。
"""
add=REC
if not d.endswith(b'\n'): add='\n'+add
open(p,'wb').write(d+add.encode('utf8'))
d2=open(p,'rb').read()
print("BOARD cr=%d lf=%d bytes=%d (was lf=%d)"%(d2.count(b'\r'),d2.count(b'\n'),len(d2),n0))
assert d2.count(b'\r')==0
assert d2.startswith(d)
