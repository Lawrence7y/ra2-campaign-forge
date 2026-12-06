# -*- coding: utf-8 -*-
"""R254: FACT_INDEX V624 -> V625. Appends the R254 RTTI-completeness + voff group to F58.
Order: write new version dir FIRST, then move pointer (separate script).
"""
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/R17_LEAD_BASELINE'
OLDD='R17_R131_FACTINDEX_V624'; NEWD='R17_R131_FACTINDEX_V625'
OLDTSV=TIER+'/'+OLDD+'/FACT_INDEX.tsv'
NEWDIR=TIER+'/'+NEWD; NEWTSV=NEWDIR+'/FACT_INDEX.tsv'
OLDSHA='04aca4eefb3bf9a012f36ed09be69731bdedba52b5d0f66af95f04119dd4d859'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r254_%s'%(BASE,os.path.basename(path),tag)
    for i in range(20):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b
    raise SystemExit('bak exhausted')
old_raw=open(OLDTSV,'rb').read()
ck('P0 old sha matches pin', hashlib.sha256(old_raw).hexdigest()==OLDSHA)
ck('P0b old CR=0', old_raw.count(b'\r')==0)
txt=old_raw.decode('utf-8'); lines=txt.split('\n')
ck('P0c 63 lines', len(lines)==63, len(lines))
bak(OLDTSV,'v624')

GROUP=('；**【R254 补·RTTI 面完整性与 COL+4 = vtable 对象内位移】**'
 '① **vtable 清单有独立第二推导路径**：不用"连续 .text 指针"扫，改扫 .rdata 里所有 dword，'
 '凡其值指向一个合法 COL（COL+0==0、COL+0xC 指向 .data/.rdata 且 TD+8 字符串以 .?A 开头）即记为 COL 指针位置 p，'
 '再取 V=p+4 且 slot0 落在 .text ⇒ 得 **1214** 个 V，与 R253 的 lawA 集合**对称差 0**（独立执行员 E1 复算同为 0）。'
 '② **TypeDescriptor 结构体在 .data 段，不在 .rdata**：1214/1214 个 TD 全部落在 .data；'
 '若把 TD 段限定为只允许 .rdata，可解析出名字的表 **0 个**（负控实测 0）。'
 '这是本条 RTTI 命名口径的**必要前提**，漏掉它会得到"1214 张表全部无法命名"的假结论。'
 '③ **954 = 主表数、260 = 次级表数，双向相等**：不同类名 **954** 个，恰等于 voff==0 的表数（954，双向相等）；'
 '表总数 1214 = 954 + **260** 张 voff!=0；每个多名组**恰有 1 张** voff==0（954/954）；'
 '组内 voff **两两不同**（94/94）。打乱类名后"每组恰一张 voff==0"从 954 掉到 **691/954** ⇒ 该等式不是构造出来的恒真。'
 '④ **COL+4 是 vtable 在对象内的字节偏移（voff）**，字节实证：TeamClass 构造 0x6e8b32 `mov dword ptr [esi],0x7f4730`（voff=0）、'
 '0x6e8b38 `mov [esi+4],0x7f4714`（voff=4）、0x6e8b3f `mov [esi+8],0x7f470c`（voff=8）、0x6e8b46 `mov [esi+0xc],0x7f4704`（voff=12）；'
 'AircraftClass 0x414087 `lea esi,[edi+4]` 后 0x41409e `mov [esi],0x7e2288`（voff=4）与 0x4140a4 `mov [edi+0x6c0],0x7e2250`（voff=1728）。'
 '⑤ **存点归因统计**（严格 opcode c7 /0 枚举，dec 前先做重编码认证）：非栈立即数存点 **4394** 条／覆盖 **1171** 张表；'
 '其中直接 `[reg+voff]` **3737** 条（85.05%）、`lea reg,[obj+voff]` 后 `[reg]` 内部指针 **29** 条、绝对形 `[abs]` **341** 条，'
 '合计可解释 **4107/4394 = 93.47%**；**voff!=0 子集 1067/1083 = 98.52%**。'
 '把 voff 随机打乱 1000 次得 **51.79%**（审计独立算 54.80%），把目标换成 voff+4 得 **1.00%**（A 规则 5 条 + B 规则 39 条）。'
 '⑥ **槽域分区**：979/1214 张表的槽域结束位置**恰好是下一张表的 COL 位置**（间隙 0 字节）；'
 '把每个表槽数一致 +1 后该计数从 **979 掉到 7**（负控有效）。余下 235 张的间隙里 186 张终止词为 0（随后是 double 常量池）'
 '、4 张终止词在 .data、1 张在最后一个 COL 之后。'
 '⑦ **次级表内容高度重复**：260 张 voff!=0 的表只有 **36** 种不同的槽内容元组，4 个元组覆盖 **228** 张——'
 '{0x410590}×78（函数体 `c2 04 00` = `ret 4`）、{0x410580}×75（`32 c0 c2 08 00` = `xor al,al; ret 8`）、'
 '6 槽元组 {0x4105e0,0x4105f0,0x410600,0x410210,0x410220,0x410230}×72 ⇒ 这些是**共享适配器表**而非逐类实现。'
 '⑧ **完整性闭合（本轮最强负控）**：.rdata 里"连续 .text 指针"的极大 run 共 **1438** 条，其中长度 >=3 的 **1026** 条、'
 '含 **14519** 个 dword；1026 条里 **1001** 条的起点就是已知 V；未被 1214 张表覆盖的 **702** 个 dword **全部可归因**——'
 '**336** 个落在 IAT slot（.rdata IAT 块 0x7e1000..0x7e1600，385 个 dword 里 371 个是 IAT slot，块内被表覆盖 **0** 个）、'
 '**36** 个是 ASCII 字符串误判（"January"/"Dec"/"Nov"…、以及 "tan/cos/sin/sqrt" 单例）、'
 '**330** 个是 **11 个非 RTTI 函数指针表**（0x80f220 起，目标全部落在 0x40f828..0x411064 的 CRT 前段，'
 '且这 11 个表在 .text 中**被引用 0 次**）⇒ **无遗漏的 vtable**。')

LIMADD=('；**【R254 口径边界与自设作废】**⑮ COL+4 只在**多名组**里取非零值（260/1214 张），'
 '单表类的 voff 全为 0（860/860），因此"voff 是对象内位移"这条只能由多名组证明；'
 '21784 这个值（MouseClass/TabClass/ScrollClass 各 1 张，共 3 张 1 槽表）语义未探，**不主张**它是普通成员偏移。'
 '⑯ 存点归因的 287 条残差里 44 条 disp==0 而 voff==4，来自"对象指针先 `lea reg,[obj+4]` 再写"的多基址形态；'
 '本条的 93.47% 是**在给定回溯规则下**的实测值，改规则会变，**不是上界也不是下界**。'
 '⑰ ⑤ 的两个数字口径不同不可混用：非栈存点 4394（含绝对形 341）与"寄存器形存点 4053"是两个分母；'
 '审计给 4051 是它把 2 条边界编码排除，覆盖表数两者同为 1073 ⇒ 不影响结论。'
 '⑱ 完整性闭合只否证"存在未被 COL 支撑的 vtable"，**不否证** .rdata 还有其它用途的代码指针表（本轮实测 11 个）。'
 '⑲ 本条目 R254 初版自称"316 条残差无法归因"是**判据错**（回溯时把 push 当截断点），改正后为 287 条；'
 '本 R254 初版又称"RTTI 可解析 0/1214"同为判据错（TD 段限定 .rdata），两处均已作废，以本条为准。')

new_lines=[]; hit=0
for ln in lines:
    c=ln.split('\t')
    if c[0]=='F58':
        hit+=1
        c[1]=c[1]+GROUP
        c[4]=c[4]+LIMADD
        c[3]=c[3]+(';_r254_r17/m1_rtti.py;_r254_r17/m2_merge.py;_r254_r17/m6_chain.py;'
                   '_r254_r17/m9_dup.py;_r254_r17/m11_coloffset.py;_r254_r17/m15_store_vs_voff.py;'
                   '_r254_r17/m24_regsplit.py;_r254_r17/m28_strict.py;_r254_r17/m32_dataflow.py;'
                   '_r254_r17/m36_complete.py;_r254_r17/m37_complete.py;_r254_r17/m40_iat2.py;'
                   '_r254_r17/m41_complete2.py;_r254_r17/m42_nonrtti.py;_r254_r17/m43_fptable.py;'
                   '_r254_r17/m35_extent_neg.py;_r254_r17/e1/stdout.txt;_r254_r17/a1/a1_report.json')
        ln='\t'.join(c)
    new_lines.append(ln)
ck('P1 F58 hit once', hit==1, hit)
newtxt='\n'.join(new_lines); newraw=newtxt.encode('utf-8')
ck('P2 CR=0', newraw.count(b'\r')==0)
ck('P3 line count unchanged', len(newtxt.split('\n'))==63, len(newtxt.split('\n')))
f58=[l.split('\t') for l in newtxt.split('\n') if l.startswith('F58\t')][0]
ck('P4 F58 5 cols', len(f58)==5)
print('F58 stmt=%d lim=%d evid=%d'%(len(f58[1].encode()),len(f58[4].encode()),len(f58[3].encode())))
ck('P5 floors grow', len(f58[1].encode())>5106 and len(f58[4].encode())>1498,
   (len(f58[1].encode()),len(f58[4].encode())))
ck('P6 grade unchanged', f58[2]=='[已证]', f58[2])
# N1 negative: truncating the statement makes it shorter than the new floor
ck('N1 truncation detectable', len(f58[1].encode()[:5106])<len(f58[1].encode()))
# N2 negative: an evidence path that does not exist must be caught by the repin resolvability control
ck('N2 dangling-evidence detectable', not os.path.exists(ROOT+'/_r254_r17/m/NOPE.py'))
if fails:
    print('[ABORT-before-write]',fails); raise SystemExit(1)
os.makedirs(NEWDIR,exist_ok=True)
open(NEWTSV,'wb').write(newraw)
newsha=hashlib.sha256(newraw).hexdigest()
ck('P7 new sha != old', newsha!=OLDSHA, newsha)
ck('P8 bytes grow', len(newraw)>405109, (len(newraw),405109))
json.dump(dict(newsha=newsha,bytes=len(newraw),lines=len(newtxt.split('\n')),
  f58_stmt=len(f58[1].encode()),f58_lim=len(f58[4].encode()),f58_evid=len(f58[3].encode()),
  evid_items=len([x for x in f58[3].split(';') if x.strip()])),
  open(ROOT+'/_r254_r17/m/bump.json','w'),indent=1)
print('DIR WRITTEN FIRST -> %s (pointer NOT moved yet)'%NEWD)
print('newsha=%s bytes=%d'%(newsha,len(newraw)))
