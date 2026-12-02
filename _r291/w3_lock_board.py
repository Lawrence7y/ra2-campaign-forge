import os, hashlib
BASE='R17_LEAD_BASELINE'; TS='20261202T062500'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

# ---------- LEAD_LOCK ----------
p='lead/LEAD_LOCK'
d=open(p,'rb').read(); assert d.count(b'\r')==137, d.count(b'\r')
bak=os.path.join(BASE,'LEAD_LOCK.r291_'+TS+'.bak')
with open(bak,'xb') as f: f.write(d)
print("BAK %s %d sha %s"%(bak,len(d),sha(bak)[:16]))
SEG="""
=== SEGMENT SO · R291（2026-12-02）· HouseClass +0x1ED = PlayerControl（载入 0x500bdd / 存档 0x5012e1 双向闭环）＋ 0xa8da74 = 133 字节场景房描述符向量（订正 R290 口径）＋ 0x50b730 为 0x50b6f0 兄弟谓词

**A · 开局问题与判据.** 结转「HouseClass +0x1EC / +0x1ED 业务名未定」。判据两条：载入成员把字面量 PlayerControl 的布尔读直接存进 +0x1ED；存档成员从同一字节写出同名键。两条全命中 ⇒ +0x1ED = PlayerControl 落点。

**B · 载入侧 0x500b40（House.CPP）.** 0x500cd0 push 0x824724 = D:\\ra2mdpost\\House.CPP。键→字段（call 锚定）：TechLevel 0x500b95 push 0x824e40 → 0x500b9b call 0x5276d0 → 0x500bae mov [ebx+0x1d4],eax；Credits 0x500ba6 push 0x824e38 → 0x500bb4 call 0x5276d0 → 0x500bd0 mov [ebx+0x1dc],edx（0x500bb9 lea eax,[eax+eax*4] / 0x500bc5 lea edx,[eax+eax*4] / 0x500bcc shl edx,2 放大 100）；PlayerControl 0x500bbc 6a 00 push 0 → 0x500bbe 68 28 4e 82 00 push 0x824e28 → 0x500bcf push 节名 → 0x500bd6 e8 15 8a 02 00 call 0x5295f0 → 0x500bdb 84 c0 test al,al → 0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。ebx = this（0x500b4d 8b d9 mov ebx,ecx）。0x5295f0 为三参布尔读（0x52974b 8a 44 24 28 mov al,[esp+0x28] = 第三参缺省值低字节，此处 0；0x529756 c2 0c 00 ret 0xc），全语料 651 直接调用点，非 House 专用。

**C · 存档侧 0x501210（HouseClass::SaveToINI）.** 132 条指令、唯一调用者 0x5011f3、唯一 ret 0x501398（c2 0c 00）。九键：Country 0x50125f / TechLevel 0x501277 / Credits 0x5012a2 / IQ 0x5012bc / Edge 0x5012d4 / PlayerControl 0x5012ec / Color 0x501304 / Allies 0x501351 / UIName 0x501373。PlayerControl：0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed] → 0x5012ec 68 28 4e 82 00 push 0x824e28 → 0x5012f2 8b ce mov ecx,esi → 0x5012f4 e8 67 82 02 00 call 0x529560（三参布尔写：0x529560 8a 44 24 0c 取第三参 → 0x529577 call 0x528660 → 0x52957c c2 0c 00 ret 0xc）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 同键同字段双向闭环。旁证：同函数 IQ 取 [ebx+0x1d0]、Edge 取 [ebx+0x1e0]、Color 取 [ebx+0x16054]，与载入侧偏移一一对应。

**D · +0x1ED 五写站点（全 byte，零 dword）.** 0x4f56eb 88 9d ed 01 00 00（ctor 0x4f54a0，bl=0 清）、0x500bdd（INI 载入）、0x50a5fb c6 85 ed 01 00 00 00（0x50a5c0 清）、0x68810f c6 85 ed 01 00 00 01（建屋循环 1，邻 0x688109 89 2d 4c 3d a8 00 写 [0xa83d4c]）、0x68ad18 c6 80 ed 01 00 00 01（对 [0xa83d4c] 指向房强制置 1）。消费：0x50b6f9 / 0x50b703 / 0x50b737 / 0x50b743 及 HouseClass 成员内 al 读取族。⇒ 权威初值来自 INI，但建屋后被强制置 1，运行期语义收敛为「本局玩家控制房」。

**E · +0x1EC 写站点：6 byte + 7 dword（宽度冲突）.** byte 0x4f56e5 ctor 清 / 0x50a5f4 c6 85 ec 01 00 00 00 清 / 0x64c9f4 c6 86 ec 01 00 00 00 清 / 0x6880ad c6 85 ec 01 00 00 01 置 1 / 0x6881b1 c6 85 ec 01 00 00 00 清 / 0x68ad0c c6 82 ec 01 00 00 01 置 1；dword 7 处 0x5f7134 0x5f8bea 0x5f92b5 0x6112ec 0x665916 0x669805 0x6f2cd5 全落非 HouseClass 函数（0x665650 分配 0x18c0 而非 0x160b8，字段区间到 0x18b8，无 +0x15ff4 / +0x1602a）⇒ 跨类偏移复用。另 4 处 [esp+..] 为栈局部已排除。

**F · 0x50a5c0 = 转电脑控制（+0x1EC / +0x1ED 双清零后改房名）.** 0x50a5d0 / 0x50a5dc 先读两标志，皆非 0 即返回；否则 0x50a5f4 与 0x50a5fb 双清 0，0x50a622 push 0x14 / 0x50a628 push 0x824fd8（字面量 Computer）/ 0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a 在 0x5f0180（含 D:\\ra2mdpost\\NullDlg.CPP），紧随 0x5f02f8 89 0d 84 da a8 00（0xa8da84 计数递减，配合 0x5f0300..0x5f0316 的数组左移删除）。⇒ 双清零是「把该房从玩家侧摘除」，非「场景房标记」。

**G · 0x50b730 是 0x50b6f0 的兄弟谓词（139 直接调用点）.** 0x50b730 a1 38 b2 a8 00 / 0x50b735 85 c0 / 0x50b737 8a 81 ec 01 00 00 / 0x50b73d 75 13 jne 0x50b752（落点 0x50b752 c3 裸 ret）⇒ 模式非 0 时直接返回 byte[ecx+0x1ec] 本身；模式 0 走 0x50b73f 84 c0 / 0x50b743 8a 81 ed 01 00 00 / 0x50b74d 32 c0 / 0x50b750 b0 01，返回 (1ec||1ed) 布尔。体内 0 处 [0xa83d4c]。与 0x50b6f0（217 调用点、模式非 0 走指针同一性 0x50b716 8b 15 4c 3d a8 00 / 0x50b71e 3b ca / 0x50b720 0f 94 c0）同源而分支语义不同。

**H · 0xa8da74 = 场景房描述符向量（订正 R290）. ** 布局与 0xa80228 同构但对象不同：Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88（0x5b70f9 a1 7c da a8 00、0x5b70fe 8b 0d 84 da a8 00、0x5b7116 8b 0d 88 da a8 00）。插入 0x5b7090：0x5b70ac 68 85 00 00 00 push 0x85（133 字节）→ 0x5b70bb e8 57 1d 21 00 call 0x7c8e17 → 0x5b70d3 call 0x53ecb0（子对象 +0x28）→ 0x5b70e0 call 0x735060（0xa8b380 串转宽名落描述符首部）→ 0x5b70ea 89 46 4b mov [esi+0x4b],eax（eax=[0xa8b3ac]）→ 0x5b70f3 89 4e 53 mov [esi+0x53],ecx（ecx=[0xa8b394]）→ 0x5b70f6 89 5e 73 mov [esi+0x73],-1 → 容量不足 0x5b7130 ff 52 08 call [edx+8] → 0x5b7140 Count++ → 0x5b714c 89 04 82 mov [ecx+eax*4],esi。析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d 释放、0x5c6148 call [edx+0xc]。建屋循环 1（0x687f5d..0x688146）遍历该描述符向量：0x687f2d 83 79 4b fd cmp [ecx+0x4b],-3 筛无效 → 0x687f81 39 53 53 cmp [ebx+0x53],edx 取 +0x53 最小者（非「取第 0 项」）→ 0x687f88 89 44 24 10 存命中索引 → 0x687fa0 8b 1c 86 取描述符 → 0x687fb4 8b 4b 4b 读 +0x4b → 0x687fb7 8b 15 9c 3c a8 00 + 0x687fbd 8b 0c 8a 查 HouseType 表 0xa83c9c → 0x687fc3 call 0x4f54a0 构造（分配 0x160b8）→ 0x6880ad +0x1ec=1 → 0x688092 push 0x15 / 0x688094 8d 95 2a 60 01 00 lea edx,[ebp+0x1602a] / 0x68809c call 0x7ca422 拷显示名。0xa83c9c 全语料仅 2 写站点（0x4e6fe7 / 0x4e7047）= HouseType* 表。结论：0xa8da78 不是 HouseClass 名册；HouseClass 名册仍是 0xa80228（R290 B 段直证不变）。R290 台账 F/G/H 段「名册 / HouseClass 数组」称谓本轮订正。

**I · 循环 2 终止条件（采纳审计订正，m27 复算 4/0）.** 0x688161 0f 8d 5b 01 00 00 jge 0x6882c2、0x68816c 0f 84 50 01 00 00 je 0x6882c2、0x688175 0f 84 47 01 00 00 je 0x6882c2 三条落点 0x6882c2 是回边前缀而非出口：0x6882c2 83 c3 04 add ebx,4 / 0x6882c5 81 fb bc b2 a8 00 cmp ebx,0xa8b2bc / 0x6882cb 0f 8c 8c fe ff ff jl 0x68815d。⇒ 上界是常量 8 槽（0xa8b2bc-0xa8b29c = 0x20），计数 0xa8b274 只决定空转次数。

**J · 复算与反控.** m14_verify 19 PASS / 1 FAIL（FAIL 为本方判据写错：误设 0x500bd6 前只 push 一个键字面量，实为 TechLevel/Credits/PlayerControl 三个；改 call 锚定口径后由 m35_keys 重测 5/0）；m21_census 逐站穷举三偏移宽度与归属；m27_audit_recalc 13/0；m34_final 17/0；m35_keys 5/0；m43_final2 13/1（FAIL 亦本方判据错：push 0x824e28 实为 2 处，由此发现存档侧）；m42_sel / m44_secondpc / m45_save / m46_savefn 存档侧 4/0。反控四条全过：0x50b6f0 体内不含 0xa8da78；+0x1ef 不被 +0x1ec 后缀扫描误命中；+0x1ed 无 dword 对象写；0x5295f0 有 651 直接调用点。基座 gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、insn.tsv 1392706 行。每次只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。

**K · 子代理.** #1073 hy4flash-free/exec R291_B_1EC_LOOPS（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL；独立测得循环 2 上界为 0xa8b2bc 常量、0x6880f8 门控条件）；#1072 hy4flash-free/exec R291_A_PLAYERCONTROL（预算内仅产出 a_probe.py，无报告；该卡全部命题由主会话 m35/m45/m46 自证完成）；#1074 deepseek-v4.1-flash/audit R291_C_AUDIT（P1/P4 CONFIRMED、P2/P3 PARTIAL；两条订正已由 m27 复算采纳：循环 2 计数非上界、+0x1ec 另有 4 写站点故不能当二值划分）。三卡无 OVERTIME。

**L · 未取得.** ① +0x1EC 业务名（已排除「场景房标记」，倾向「玩家侧控制位」，需 0x68ad0c 与 0x64c9f4 调用上下文定名）；② 0x1ee 六写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）类归属；③ 133 字节描述符完整字段表（现仅 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73）；④ 0x4752ad 用 -1 当移位位数是否有意。
"""
SEG=SEG.replace('\r\n','\n')
add=SEG if d.endswith(b'\n') else '\n'+SEG
open(p,'wb').write(d+add.encode('utf-8'))
d2=open(p,'rb').read(); print("LOCK cr=%d lf=%d bytes=%d sha=%s"%(d2.count(b'\r'),d2.count(b'\n'),len(d2),sha(p)[:16]))
assert d2.count(b'\r')==137
