import os, hashlib
BASE='R17_LEAD_BASELINE'; TS='20261202T062500'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
d=open(p,'rb').read(); assert d.count(b'\r')==0, d.count(b'\r')
print("before lines=%d sha=%s"%(d.count(b'\n'), sha(p)[:16]))
bak=os.path.join(BASE,'STATUS_BOARD.md.r291_'+TS+'.bak')
with open(bak,'xb') as f: f.write(d)
print("BAK %s %d sha %s"%(bak,len(d),sha(bak)[:16]))
SEC="""
## R291（2026-12-02）· HouseClass +0x1ED = PlayerControl（载入 0x500bdd / 存档 0x5012e1 双向闭环）+ 0xa8da74 = 133 字节场景房描述符向量（订正 R290 口径）+ 0x50b730 为 0x50b6f0 兄弟谓词（139 调用点）

- 开局问题：HouseClass +0x1EC / +0x1ED 的业务名（R290 结转）。判据：载入成员把字面量 PlayerControl 的布尔读直接存进 +0x1ED，且存档成员从同一字节写出同名键，则 +0x1ED = PlayerControl 落点。两条全命中。
- 载入侧 0x500b40（函数内 D:\\ra2mdpost\\House.CPP）：0x500bbe push 0x824e28 = PlayerControl → 0x500bcf push 节名 → 0x500bd6 call 0x5295f0（三参布尔读，缺省 0x500bbc push 0）→ 0x500bdb test al,al → 0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al。同函数键→字段：TechLevel 0x500b95 → 0x500bae [ebx+0x1d4]；Credits 0x500ba6 → 0x500bd0 [ebx+0x1dc]（×100 经 0x500bb9/0x500bc5 lea + 0x500bcc shl edx,2）。
- 存档侧 0x501210（132 条，唯一调用者 0x5011f3）：九键 Country/TechLevel/Credits/IQ/Edge/PlayerControl/Color/Allies/UIName。PlayerControl 行 0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed] → 0x5012ec push 0x824e28 → 0x5012f4 call 0x529560（三参布尔写）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 双向闭环。
- +0x1ED 五写站点全 byte：0x4f56eb ctor 清 / 0x500bdd INI 载入 / 0x50a5fb 清 / 0x68810f 建屋循环 1 强制置 1 / 0x68ad18 对 [0xa83d4c] 强制置 1。⇒ 权威初值来自 INI，建屋后被强制置 1，运行期语义收敛为「本局玩家控制房」。
- +0x1EC：6 byte（0x4f56e5 / 0x50a5f4 / 0x64c9f4 / 0x6880ad / 0x6881b1 / 0x68ad0c）+ 7 dword（0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5）。7 处 dword 全落非 HouseClass 函数（0x665650 分配 0x18c0 而非 0x160b8、字段到 0x18b8、无 +0x15ff4）⇒ 跨类偏移复用。
- 0x50a5c0 = 转电脑控制：读两标志 → 0x50a5f4 / 0x50a5fb 双清零 → 0x50a628 push 0x824fd8 字面量 Computer → 0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a（0x5f0180，含 NullDlg.CPP 字面量），紧随 0x5f02f8 的 0xa8da84 递减与数组左移 ⇒ 双清零是「把该房从玩家侧摘除」。
- 0x50b730（139 直接调用点）是 0x50b6f0（217）的兄弟谓词：模式非 0 时 0x50b73d jne 0x50b752 裸 ret，直接返回 byte[ecx+0x1ec] 本身；模式 0 时返回 (1ec||1ed) 布尔。体内 0 处 [0xa83d4c]，与 0x50b6f0 的指针同一性分支语义不同。
- 订正 R290：0xa8da74 是 133 字节场景房描述符向量（Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88）。插入 0x5b70ac push 0x85 → 0x5b70bb call 0x7c8e17 → 0x5b70e0 call 0x735060（0xa8b380 转宽名）→ 0x5b70ea [esi+0x4b]=[0xa8b3ac] → 0x5b70f3 [esi+0x53]=[0xa8b394] → 0x5b70f6 [esi+0x73]=-1 → 0x5b7130 call [edx+8] → 0x5b7140 Count++ → 0x5b714c [ecx+eax*4]=esi；析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d。建屋循环 1 遍历它：0x687f2d cmp [ecx+0x4b],-3 筛项、0x687f81 cmp [ebx+0x53],edx 取 +0x53 最小者（不是取第 0 项）、0x687fb4 读 +0x4b → 0x687fbd 查 HouseType 表 0xa83c9c（仅 2 写站点 0x4e6fe7/0x4e7047）→ 0x687fc3 call 0x4f54a0 构造 → 0x6880ad +0x1ec=1 → 0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷名。HouseClass 名册仍是 0xa80228（R290 直证不变）。
- 循环 2 终止（采纳审计订正）：0x688161 jge / 0x68816c je / 0x688175 je 三条落点 0x6882c2 是回边前缀（0x6882c2 add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d），上界是常量 8 槽，计数 0xa8b274 只决定空转次数。
- 复算：m14_verify 19 PASS/1 FAIL（FAIL 为本方判据写错，改 call 锚定口径后 m35_keys 5/0）、m21_census 逐站宽度归属、m27_audit_recalc 13/0、m34_final 17/0、m43_final2 13/1（FAIL 亦本方判据错，由此发现存档侧第二处 push 0x824e28）、m42/m44/m45/m46 存档侧 4/0。反控四条全过（0x50b6f0 体内不含 0xa8da78 / +0x1ef 不误命中 / +0x1ed 零 dword 写 / 0x5295f0 有 651 调用点）。基座 sha256 73201cc0…f67476、insn.tsv 1392706 行；只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。
- 子代理：#1073 hy4flash-free/exec R291_B_1EC_LOOPS（P1/P2/P3/P5 CONFIRMED、P4 PARTIAL）、#1072 hy4flash-free/exec R291_A_PLAYERCONTROL（预算内仅 a_probe.py，无报告，命题由主会话自证）、#1074 deepseek-v4.1-flash/audit R291_C_AUDIT（P1/P4 CONFIRMED、P2/P3 PARTIAL，两条订正已复算采纳）。三卡无 OVERTIME。
- 四件套：R14_COMMON 2.359（CR 1081，LF 20195->20221）、台账 §1412（CR 337，LF 52049->52075）、LEAD_LOCK SO（CR 137，LF 12206->12232）、看板第 291 轮（CR 0）。四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 未取得：① +0x1EC 业务名（已排除「场景房标记」，需 0x68ad0c / 0x64c9f4 上下文）；② 0x1ee 六写者类归属；③ 133 字节描述符完整字段表（现仅 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73）；④ 0x4752ad 用 -1 当移位位数是否有意。
- 下轮待办：R292 gamemd.exe 静态本体：(1)【最高】0x52d9a0（0x48cfaa call，模式全局 0xa8b238 的分发器）与 0x52d159/0x52d195 的每局初始化序列，把模式值 0/3/4/5 与战役/遭遇战/联机三态对应起来；(2) 0x68ad0c 与 0x64c9f4 的调用上下文（前者在 0x689e90 读 Header/StartX/StartY 之后，后者在 0x64c380 的事件回放里），据此给 +0x1EC 定名；(3) 133 字节描述符 0x85 对象的完整字段表（0x4b 之后的 +0x53 / +0x73 语义、+0x28 子对象类型）；(4) 0x735060 宽名转换与 0xa8b380 / 0xa8b394 / 0xa8b3ac 三全局的写入侧；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。
"""
SEC=SEC.replace('\r\n','\n')
if not d.endswith(b'\n'): SEC='\n'+SEC
d2=d+SEC.encode('utf-8')
open(p,'wb').write(d2)
d3=open(p,'rb').read()
print("after lines=%d cr=%d sha=%s"%(d3.count(b'\n'), d3.count(b'\r'), sha(p)[:16]))
