import os, hashlib
BASE='R17_LEAD_BASELINE'; TS='20261202T062500'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
SEC="""
## 2.359 · R291 HouseClass +0x1ED 定名 PlayerControl（载入 0x500bdd / 存档 0x5012e1 双向闭环）＋ 0x687f10 的 0xa8da74 是 133 字节场景房描述符向量而非 HouseClass 名册（订正 R290 口径）

**A 开局问题与判据.** R290 结转「HouseClass +0x1EC / +0x1ED 业务名未定」。两个候选：E1 +0x1ED 即 INI 键 PlayerControl 的落点、+0x1EC 是引擎侧标记；E2 两者都是引擎内部状态，与 INI 无关。区分观察：若 HouseClass 的 INI 载入函数把字面量 PlayerControl 的布尔读结果直接存进 +0x1ED 字节，且存档函数从同一字节写出同名键，则 E1 成立。两条全命中 E1。

**B 载入侧（HouseClass::Read_INI 0x500b40）.** 0x500b40 体内唯一 push 0x824724 = "D:\\ra2mdpost\\House.CPP"（0x500cd0），是 House 节读取成员。键序列按 call 锚定实测：TechLevel(0x500b95 push 0x824e40)→0x500b9b call 0x5276d0→0x500bae mov [ebx+0x1d4],eax；Credits(0x500ba6 push 0x824e38)→0x500bb4 call 0x5276d0→0x500bd0 mov [ebx+0x1dc],edx（值经 0x500bb9 lea eax,[eax+eax*4] / 0x500bc5 lea edx,[eax+eax*4] / 0x500bcc shl edx,2 放大 100 倍）；PlayerControl：0x500bbc 6a 00 push 0、0x500bbe 68 28 4e 82 00 push 0x824e28、0x500bcf push 节名缓冲、0x500bd6 e8 15 8a 02 00 call 0x5295f0（三参布尔读，ret 0xc；0x52974b 8a 44 24 28 mov al,[esp+0x28] 即第三参缺省值低字节，此处置 0）、0x500bdb 84 c0 test al,al、0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。ebx = this（0x500b4d 8b d9 mov ebx,ecx）。全语料 push 0x824e28 仅两处：0x500bbe（载入）与 0x5012ec（存档）。

**C 存档侧（HouseClass::SaveToINI 0x501210）.** 函数体 132 条、唯一调用者 0x5011f3、ret 于 0x501398。九键顺序 Country(0x50125f)/TechLevel(0x501277)/Credits(0x5012a2)/IQ(0x5012bc)/Edge(0x5012d4)/PlayerControl(0x5012ec)/Color(0x501304)/Allies(0x501351)/UIName(0x501373)。PlayerControl 一行：0x5012e1 8a 83 ed 01 00 00 mov al, byte [ebx+0x1ed]、0x5012ec 68 28 4e 82 00 push 0x824e28、0x5012f2 8b ce mov ecx,esi、0x5012f4 e8 67 82 02 00 call 0x529560（三参布尔写：0x529560 8a 44 24 0c 取第三参 al、0x529577 call 0x528660、0x52957c c2 0c 00 ret 0xc）。同函数内 IQ 取 [ebx+0x1d0]、Edge 取 [ebx+0x1e0]、Color 取 [ebx+0x16054]，与载入侧偏移一一对应 ⇒ 载入/存档同字段、同键字面量，双向闭环成立。

**D 0x1ED 全部写站点（5 处，全 byte，无 dword）.** 0x4f56eb（ctor 0x4f54a0，bl=0 清零）、0x500bdd（INI 载入写 al）、0x50a5fb（0x50a5c0 清 0）、0x68810f（建屋循环 1 内，把 [esp+0x10] 命中的场景房强制置 1，与 0x688109 写 [0xa83d4c] 相邻）、0x68ad18（对 [0xa83d4c] 指向的玩家房强制置 1）。读站点：0x50b6f9/0x50b703/0x50b737/0x50b743（两谓词）、以及 0x4f7b82 等 HouseClass 成员内的一族 al 读取。结论：+0x1ED 的权威来源是 PlayerControl 键（载入），但被 0x68810f / 0x68ad18 在建屋后强制改写为 1 ⇒ 运行期语义是「本局玩家控制房」，INI 值只在无强制路径时保留。

**E 0x1EC 的全部对象写站点（6 byte + 7 dword，宽度冲突）.** byte：0x4f56e5（ctor 清 0）、0x50a5f4（0x50a5c0 清 0）、0x64c9f4（0x64c380 清 0）、0x6880ad（循环 1 置 1）、0x6881b1（循环 2 清 0）、0x68ad0c（对 [0xa83d4c] 置 1）。dword 7 处 0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5 全部落在非 HouseClass 函数（尺寸/字段区间不符，见 F），属跨类偏移复用。另 4 处 [esp+..] 为栈局部，已排除。

**F 0x50a5c0 = MakeComputer（0x1EC/0x1ED 双清零 + 房名改 Computer）.** 0x50a5c0 8a 85 ec 01 00 00 / 0x50a5dc 8a 85 ed 01 00 00 先读两标志，若都非 0 则返回；否则 0x50a5f4 c6 85 ec 01 00 00 00 与 0x50a5fb c6 85 ed 01 00 00 00 双清零，随后 0x50a622 push 0x14 / 0x50a628 push 0x824fd8（字面量 "Computer"）/ 0x50a62e call 0x7c91d0 把房名改成 Computer。唯一调用者 0x5f031a 位于 0x5f0180（函数内字面量 D:\\ra2mdpost\\NullDlg.CPP），紧随 0x5f02f8 mov [0xa8da84],ecx 的从 0xa8da78 数组删一项之后 ⇒ 该路径是「把某房转为电脑控制」。因此 +0x1EC 与 +0x1ED 都被清零是把该房从玩家侧摘除，而非「场景房标记」。

**G 0x50b730 = 0x50b6f0 的兄弟谓词（139 调用点）.** 0x50b730 a1 38 b2 a8 00 / 0x50b735 85 c0 / 0x50b737 8a 81 ec 01 00 00 / 0x50b73d 75 13 jne 0x50b752（落点 0x50b752 c3 裸 ret ⇒ 模式非 0 时直接返回 byte[ecx+0x1ec] 本身）；模式 0 时走 0x50b73f test al,al / 0x50b743 8a 81 ed 01 00 00 / 0x50b74d 32 c0 / 0x50b750 b0 01，即 (1ec||1ed) 的布尔结果以 al 返回。函数体内无 [0xa83d4c] 引用。⇒ 0x50b730 与 0x50b6f0（217 调用点）同源但非 0 分支语义不同：前者返回标志，后者返回指针同一性。

**H 0x687f10 的两个循环：0xa8da74 是 133 字节场景房描述符向量，不是 HouseClass 名册（订正 R290 口径）.** 容器 0xa8da74 布局与 0xa80228 同构但对象不同：Items=0xa8da78、Capacity=0xa8da7c、Count=0xa8da84、Growth=0xa8da88（0x5b70f9 a1 7c da a8 00 / 0x5b70fe 8b 0d 84 da a8 00 / 0x5b7116 8b 0d 88 da a8 00）。插入路径 0x5b7090：0x5b70ac 68 85 00 00 00 push 0x85（133 字节，非 HouseClass 的 0x160b8）、0x5b70bb call 0x7c8e17 分配、0x5b70d3 call 0x53ecb0（子对象 +0x28 构造）、0x5b70e0 call 0x735060（把 0xa8b380 的串转成宽字符写入描述符首部）、0x5b70ea mov [esi+0x4b],eax（eax=[0xa8b3ac]）、0x5b70f3 mov [esi+0x53],ecx（ecx=[0xa8b394]）、0x5b70f6 mov [esi+0x73],ebx、容量不足时 0x5b7130 call [edx+8]（向量扩容槽）、0x5b7140 Count++、0x5b714c mov [ecx+eax*4],esi 存元素。元素析构走 0x5c6120：逐元素 0x5c6134 call 0x7c8b3d 释放、再 0x5c6148 call [edx+0xc]。建屋循环 1（0x687f5d..0x688146）遍历的正是这个描述符向量：0x687f2d cmp [ecx+0x4b],-3 筛掉无效项、0x687f81 cmp [ebx+0x53],edx 取 [0x53] 最小者（不是「取第 0 项」）、0x687f88 存命中索引、0x687fa0 mov ebx,[esi+eax*4] 取描述符、0x687fb4 8b 4b 4b 读描述符 +0x4b、0x687fbd 8b 0c 8a 以它为下标查 HouseType 表 0xa83c9c、0x687fc3 call 0x4f54a0 构造 HouseClass（分配 0x160b8）、0x6880ad 置 +0x1ec=1、0x688092 push 0x15 + 0x688094 lea edx,[ebp+0x1602a] + 0x68809c call 0x7ca422 把描述符名拷进 HouseClass 显示名字段。R290 台账 F/G/H 段把 0xa8da78 直接称为「名册 / HouseClass 数组」属口径错误，本轮订正为「场景房描述符向量」，HouseClass 名册仍是 0xa80228（R290 B 段直证不变）。0xa83c9c 全语料仅 2 个写站点（0x4e6fe7 / 0x4e7047），是 HouseType* 表。

**I 循环 2 的终止条件（审计订正已复算采纳）.** 0x688161 jge 0x6882c2、0x68816c je 0x6882c2、0x688175 je 0x6882c2 三条「提前退出」跳转的落点 0x6882c2 不是出口而是回边前缀（0x6882c2 8d 0? add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d）。故计数 0xa8b274 只决定空转次数，真正上界是常量 0xa8b2bc；0xa8b2bc-0xa8b29c = 0x20 = 8 槽。R290 台账未提此点，本轮补入。

**J 复算与反控.** _r291/m14_verify.py 19 PASS / 1 FAIL（该 FAIL 为本方判据写错：曾假定 0x500bd6 之前只 push 过一个键字面量，实际 TechLevel/Credits/PlayerControl 三个都在其前，修正为 call 锚定口径后由 m35_keys.py 重测 5/0）。m21_census.py 逐站穷举三偏移宽度与归属；m27_audit_recalc.py 13/0 复算审计两条订正（循环 2 终止条件、+0x1ED 强制置 1）；m34_final.py 17/0；m35_keys.py 5/0；m43_final2.py 13/1（FAIL 亦为本方判据写错：push 0x824e28 实为 2 处而非 1 处，发现存档侧）；m42/m44/m45/m46 补证存档侧 4/0。反控四条全过：0x50b6f0 体内不含 0xa8da78；+0x1ef 不被 +0x1ec 后缀扫描误命中；+0x1ed 无 dword 对象写；0x5295f0 有 651 直接调用点（非 HouseClass 专用）。基座核对：gamemd.exe sha256 73201cc0…f67476、insn.tsv 1392706 行；调用点计数 0x5295f0=651 / 0x4f54a0=8 / 0x50b6f0=217 / 0x50b730=139 / 0x500b40=3 / 0x687f10=2 / 0x50c170=8。全程只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。

**K 子代理.** #1073 hy4flash-free/exec R291_B_1EC_LOOPS 交付（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL；独立测得循环 2 上界为 0xa8b2bc 常量而非计数，并给出 0x6880f8 门控等价于「命中索引为 0」）；#1072 hy4flash-free/exec R291_A_PLAYERCONTROL 预算内未产出报告（仅 a_probe.py），该卡全部命题由主会话 m35/m45/m46 自行取证完成；#1074 deepseek-v4.1-flash/audit R291_C_AUDIT 交付（P1/P4 CONFIRMED、P2/P3 PARTIAL，两条订正已由 m27 复算采纳：循环 2 计数非上界、+0x1ec 另有 4 个写站点故不能当二值划分）。

**L 未取得.** ① +0x1EC 的业务名（现有证据仅排除「场景房标记」，倾向「玩家侧控制位」，但需 0x68ad0c 与 0x64c9f4 的调用上下文方能定名）；② 0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0 六处 +0x1ee 写者的类归属；③ 133 字节场景房描述符的完整字段表（仅知 +0x4b / +0x53 / +0x73 / 首部宽名）；④ 0x4752ad 用 -1 当移位位数是否有意。
"""
SEC=SEC.replace('\r\n','\n')
p='lead/next_re_20261117_r14/R14_COMMON.md'
d=open(p,'rb').read()
assert d.count(b'\r')==1081, d.count(b'\r')
bak=os.path.join(BASE, os.path.basename(p)+'.r291_'+TS+'.bak')
with open(bak,'xb') as f: f.write(d)
print("BAK %s %d bytes sha %s"%(bak,len(d),sha(bak)[:16]))
add=SEC if d.endswith(b'\n') else '\n'+SEC
open(p,'wb').write(d+add.encode('utf-8'))
d2=open(p,'rb').read()
print("after cr=%d lf=%d bytes=%d sha=%s"%(d2.count(b'\r'),d2.count(b'\n'),len(d2),sha(p)[:16]))
assert d2.count(b'\r')==1081
