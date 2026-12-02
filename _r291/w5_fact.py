import os, hashlib, re, shutil
BASE='R17_LEAD_BASELINE'; TS='20261202T062500'
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V648'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V649'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv')
d=open(src,'rb').read()
assert d.count(b'\r')==0
print("src bytes=%d sha=%s"%(len(d),sha(src)[:16]))
os.makedirs(DST, exist_ok=True)
lines=d.decode('utf-8').split('\n')
out=[]
for l in lines:
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        ADD1=""" 【R291 组】HouseClass +0x1ED 定名 PlayerControl（载入/存档双向闭环）：载入侧 0x500b40 于 0x500bbe push 0x824e28（该地址串等于 PlayerControl）→ 0x500bd6 call 0x5295f0（三参布尔读，0x500bbc push 0 为缺省值，0x52974b mov al,[esp+0x28] 取第三参低字节、0x529756 ret 0xc，全语料 651 直接调用点）→ 0x500bdd 88 83 ed 01 00 00 mov byte [ebx+0x1ed],al；存档侧 0x501210（132 条、唯一调用者 0x5011f3、唯一 ret 0x501398）的九键中 PlayerControl 一行 0x5012e1 8a 83 ed 01 00 00 mov al,[ebx+0x1ed] → 0x5012ec push 0x824e28 → 0x5012f4 call 0x529560（三参布尔写，0x529577 转 0x528660）。全语料 push 0x824e28 仅 0x500bbe 与 0x5012ec 两处 ⇒ 同键同字段双向闭环，+0x1ED = PlayerControl 落点成立。同函数键→字段对应：TechLevel 0x500b95→0x500bae [ebx+0x1d4]；Credits 0x500ba6→0x500bd0 [ebx+0x1dc]（×100 经 0x500bb9/0x500bc5 lea + 0x500bcc shl edx,2）；IQ 存档取 [ebx+0x1d0]、Edge 取 [ebx+0x1e0]、Color 取 [ebx+0x16054]。+0x1ED 五写站点全 byte（0x4f56eb ctor 清 / 0x500bdd 载入 / 0x50a5fb 清 / 0x68810f 循环 1 强制置 1 / 0x68ad18 对 [0xa83d4c] 强制置 1），零 dword 写 ⇒ INI 为权威初值但建屋后被强制置 1，运行期收敛为「本局玩家控制房」。+0x1EC 六 byte（0x4f56e5 / 0x50a5f4 / 0x64c9f4 / 0x6880ad / 0x6881b1 / 0x68ad0c）+ 七 dword（0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5），七处 dword 全落非 HouseClass 函数（0x665650 分配 0x18c0、字段至 0x18b8、无 +0x15ff4/+0x1602a）⇒ 跨类偏移复用。0x50a5c0 = 转电脑控制：读两标志后 0x50a5f4/0x50a5fb 双清零、0x50a628 push 0x824fd8 字面量 Computer、0x50a62e call 0x7c91d0 改房名；唯一调用者 0x5f031a 在 0x5f0180（含 D:\\ra2mdpost\\NullDlg.CPP），紧随 0x5f02f8 的 0xa8da84 递减与数组左移 ⇒ 双清零是把该房从玩家侧摘除，非场景房标记。0x50b730（139 调用点）是 0x50b6f0（217）兄弟谓词：模式非 0 时 0x50b73d jne 0x50b752 裸 ret 直接返回 byte[ecx+0x1ec] 本身，模式 0 时返回 (1ec||1ed) 布尔，体内 0 处 [0xa83d4c]。

 || 【R291 组·订正 R290 口径】0xa8da74 是 133 字节场景房描述符向量，不是 HouseClass 名册：Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88；插入 0x5b70ac push 0x85（133 B，非 0x160b8）→ 0x5b70bb call 0x7c8e17 → 0x5b70e0 call 0x735060（0xa8b380 串转宽名落描述符首部）→ 0x5b70ea [esi+0x4b]=[0xa8b3ac] → 0x5b70f3 [esi+0x53]=[0xa8b394] → 0x5b70f6 [esi+0x73]=-1 → 0x5b7130 call [edx+8] 扩容 → 0x5b7140 Count++ → 0x5b714c [ecx+eax*4]=esi；析构 0x5c6120 逐元素 0x5c6134 call 0x7c8b3d。建屋循环 1（0x687f5d..0x688146）遍历它：0x687f2d cmp [ecx+0x4b],-3 筛项、0x687f81 cmp [ebx+0x53],edx 取 +0x53 最小者（非取第 0 项）、0x687fb4 读 +0x4b、0x687fb7+0x687fbd 查 HouseType 表 0xa83c9c（全语料仅 0x4e6fe7/0x4e7047 两写站点）、0x687fc3 call 0x4f54a0 构造 HouseClass（分配 0x160b8）、0x6880ad 置 +0x1ec=1、0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷显示名。HouseClass 名册仍是 0xa80228（R290 直证不变）。循环 2 终止条件订正：0x688161 jge / 0x68816c je / 0x688175 je 三条落点 0x6882c2 是回边前缀（0x6882c2 add ebx,4 / 0x6882c5 cmp ebx,0xa8b2bc / 0x6882cb jl 0x68815d），上界是常量 8 槽（0xa8b2bc-0xa8b29c=0x20），计数 0xa8b274 只决定空转次数。"""
        """
        c[1]=c[1]+' '.join(ADD1.split())
        c[3]=c[3]+";_r291/m14_verify.py;_r291/m14_verify.txt;_r291/m21_census.py;_r291/m27_audit_recalc.py;_r291/m34_final.py;_r291/m35_keys.py;_r291/m43_final2.py;_r291/m45_save.py;_r291/m46_savefn.py;_r291b/B_REPORT.md;_r291b/b_probe.py;_r291b/b_probe.txt;_r291b/b_probe2.py;_r291b/b_probe2.txt;_r291b/b_probe3.txt;_r291c/AUDIT_REPORT.md;_r291a/a_probe.py"
        c[4]=c[4]+"  R291 新增边界：0xa8da74 描述符的 133 字节字段表仅知 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73，其余未测；+0x1EC 业务名仍未定（已排除「场景房标记」，倾向「玩家侧控制位」，需 0x68ad0c 与 0x64c9f4 调用上下文）；0x1ee 六写者类归属未定；0x4752ad 用 -1 当移位位数是否有意未定。"
        l='\t'.join(c)
    out.append(l)
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv')
open(dst,'wb').write(nd)
print("dst bytes=%d sha=%s lines=%d"%(len(nd),sha(dst)[:16],nd.count(b'\n')))
assert nd.count(b'\r')==0
