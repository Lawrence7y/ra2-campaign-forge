import os, hashlib
BASE='R17_LEAD_BASELINE'; TS='20261202T062500'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

# --- 1) LEDGER: lead/GOAL_THREE_TARGETS_20261018.md  CR must stay 337
p1='lead/GOAL_THREE_TARGETS_20261018.md'
d=open(p1,'rb').read(); assert d.count(b'\r')==337, d.count(b'\r')
bak=os.path.join(BASE, os.path.basename(p1)+'.r291_'+TS+'.bak')
with open(bak,'xb') as f: f.write(d)
print("BAK %s %d sha %s"%(bak,len(d),sha(bak)[:16]))
SEC="""
## §1412 · R291 HouseClass +0x1ED = PlayerControl（载入/存档双向闭环）＋ 0xa8da74 = 133 字节场景房描述符向量（订正 R290 口径）

**A 问题与判据.** 结转「HouseClass +0x1EC / +0x1ED 业务名未定」。判据：HouseClass 的 INI 载入成员把字面量 PlayerControl 的布尔读结果直接存入 +0x1ED，且存档成员从同一字节写出同名键 ⇒ PlayerControl 落点成立。两条全命中。

**B 载入侧 0x500b40.** 内存 D:\\ra2mdpost\\House.CPP（0x500cd0 push 0x824724）。键→字段（call 锚定）：TechLevel 0x500b95→0x500b9b call 0x5276d0→0x500bae [ebx+0x1d4]；Credits 0x500ba6→0x500bb4 call 0x5276d0→0x500bd0 [ebx+0x1dc]（×100：0x500bb9/0x500bc5 lea、0x500bcc shl edx,2）；PlayerControl 0x500bbe push 0x824e28→0x500bcf push 节名→0x500bd6 call 0x5295f0（三参布尔读，缺省值 0x500bbc push 0）→0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。ebx=this（0x500b4d 8b d9）。

**C 存档侧 0x501210（132 条，唯一调用者 0x5011f3，ret 0x501398）.** 九键 Country/TechLevel/Credits/IQ/Edge/PlayerControl/Color/Allies/UIName。PlayerControl：0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed]→0x5012ec push 0x824e28→0x5012f4 call 0x529560（三参布尔写：0x529560 8a 44 24 0c 取第三参、0x529577 call 0x528660、0x52957c c2 0c 00）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 载入/存档同键同字段，闭环。

**D +0x1ED 五写站点（全 byte）：** 0x4f56eb ctor 清 0、0x500bdd INI 载入、0x50a5fb 清 0、0x68810f 建屋循环 1 强制置 1（邻 0x688109 写 [0xa83d4c]）、0x68ad18 对 [0xa83d4c] 强制置 1。经 0x50b6f9/0x50b703/0x50b737/0x50b743 消费。

**E +0x1EC：6 byte + 7 dword（宽度冲突）。** byte 0x4f56e5 清 / 0x50a5f4 清 / 0x64c9f4 清 / 0x6880ad 置 1 / 0x6881b1 清 / 0x68ad0c 置 1；dword 0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5 均落非 HouseClass 函数（0x665650 分配 0x18c0、HouseClass 为 0x160b8），属跨类复用。

**F 0x50a5c0 = 转电脑控制。** 读两标志→双清 0（0x50a5f4 / 0x50a5fb）→0x50a628 push 0x824fd8 字面量 Computer→0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a（0x5f0180，含 NullDlg.CPP 字面量），紧跟 0x5f02f8 mov [0xa8da84],ecx 的数组删项 ⇒ 双清零是「把该房从玩家侧摘除」。

**G 0x50b730 是 0x50b6f0 兄弟谓词（139 调用点）。** 模式非 0 直接返回 byte[ecx+0x1ec]（0x50b73d jne 0x50b752 裸 ret）；模式 0 返回 1ec||1ed 的布尔（0x50b743/0x50b74d/0x50b750）。体内无 [0xa83d4c]。

**H 0xa8da74 是场景房描述符向量（订正 R290）. ** Items=0xa8da78 / Capacity=0xa8da7c / Count=0xa8da84 / Growth=0xa8da88。插入 0x5b70ac push 0x85（133 字节）→0x5b70bb call 0x7c8e17→0x5b70e0 call 0x735060（0xa8b380 串转宽名落描述符首部）→0x5b70ea [esi+0x4b]=[0xa8b3ac]→0x5b70f3 [esi+0x53]=[0xa8b394]→0x5b70f6 [esi+0x73]=-1→0x5b7130 call [edx+8] 扩容→0x5b7140 Count++→0x5b714c [ecx+eax*4]=esi。析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d。建屋循环 1 遍历它：0x687f2d cmp [ecx+0x4b],-3、0x687f81 cmp [ebx+0x53],edx 取最小、0x687f88 存索引、0x687fa0 取描述符、0x687fb4 读 +0x4b、0x687fbd 查 0xa83c9c（HouseType* 表，仅 2 写站点 0x4e6fe7/0x4e7047）、0x687fc3 call 0x4f54a0（分配 0x160b8）构造 HouseClass、0x6880ad +0x1ec=1、0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷名。⇒ 0xa8da78 不是 HouseClass 名册；HouseClass 名册仍是 0xa80228（R290 直证不变）。

**I 循环 2 终止（采纳审计订正）.** 0x688161 jge / 0x68816c je / 0x688175 je 三条跳转落点 0x6882c2 是回边前缀而非出口；0x6882c2 add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d ⇒ 上界是常量 8 槽，计数 0xa8b274 只决定空转次数。

**J 复算.** m14_verify 19/1（FAIL 为本方判据写错，改 call 锚定口径后归零）、m21_census 逐站宽度归属、m27_audit_recalc 13/0、m34_final 17/0、m35_keys 5/0、m43_final2 13/1（FAIL 亦本方判据错：发现存档侧第二处 push 0x824e28）、m42/m44/m45/m46 存档侧 4/0。反控四条全过。基座 sha256 73201cc0…f67476 / insn.tsv 1392706 行。调用点 0x5295f0=651、0x4f54a0=8、0x50b6f0=217、0x50b730=139、0x500b40=3、0x687f10=2、0x50c170=8。

**K 子代理.** #1073 hy4flash-free/exec R291_B_1EC_LOOPS（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL）、#1072 hy4flash-free/exec R291_A_PLAYERCONTROL（预算内未交付，命题由主会话自证）、#1074 deepseek-v4.1-flash/audit R291_C_AUDIT（两条订正已复算采纳）。

**L 未取得.** +0x1EC 业务名；0x1ee 六写者类归属；133 字节描述符完整字段表；0x4752ad 用 -1 当移位位数是否有意。
"""
SEC=SEC.replace('\r\n','\n')
add=SEC if d.endswith(b'\n') else '\n'+SEC
open(p1,'wb').write(d+add.encode('utf-8'))
d2=open(p1,'rb').read()
print("LEDGER after cr=%d lf=%d bytes=%d sha=%s"%(d2.count(b'\r'),d2.count(b'\n'),len(d2),sha(p1)[:16]))
assert d2.count(b'\r')==337
