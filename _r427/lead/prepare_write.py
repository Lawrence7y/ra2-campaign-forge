#!/usr/bin/env python3
"""R427 four-piece + gate re-pin preparation. Run once; no writes to business files."""
import os,re,hashlib,ast,shutil,tempfile,subprocess,sys,json
BASE='/home/t628/projects/ra2-campaign-forge'
D=os.path.join(BASE,'lead/next_re_20261117_r14')
F={'R14':os.path.join(D,'R14_COMMON.md'),'LED':os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),
   'LOCK':os.path.join(BASE,'lead/LEAD_LOCK'),'BOARD':os.path.join(D,'STATUS_BOARD.md'),
   'GATE':os.path.join(D,'check_disc.py')}
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
base={k:open(p,'rb').read() for k,p in F.items()}
for k,c in [('R14',1081),('LED',337),('LOCK',137),('BOARD',0)]:
    assert cr(base[k])==c,(k,cr(base[k]),c)
assert cr(base['GATE'])==0

# --- New 2.714 section, LF only, no backticks, measured content ---
S_HEAD='## 2.714（2026-12-06 R427）0x47ae10 尾段间接调用溯源与 C16 末节重钉'
S_BODY=[
'- 静态主攻：任务2407 实测 0x47ae10 共 82 条指令至 0x47aeed ret 4，尾部 0x47aedc mov edx,[ebx] 字节 8b13 与 0x47aee0 call [edx+4] 字节 ff5204 是函数体内唯一 edx/ebx 间接调用；ebx 仅 0x47ae1e mov ebx,ecx 与 0x47aee6 pop ebx 两处写入，无静态全局/立即数锚点，H1 未支持、H2/H3 保留。',
'- 静态主攻：任务2408 对 13 个 0x47a9d0 E8 点做 0x300 跨块切片，H1=0/H2=5/H3=8，R426 的 8 个 H3 站点全部保留，各给出首次不可判 jcc 地址，例 0x764daa 站点分界 0x764dbd je 0x764f0a；H1 未支持，禁止静态闭合。',
'- 静态主攻：任务2409 核 0x7e1668+0x40 表项 0x7e16a8 内容 0x0065ca70 不在 13 项 E8 命中集合，+8 表项 0x7e1670 内容 0x0047ae10 在集合；0x47af2a/0x47af42 两条 call 基址均来自 0x47af22/0x47af3d mov reg,[esi]，不可静态解析为固定 VA，同表不同偏移静态共现 H1 未支持。',
'- 主会话 _r427/lead/verify_cards.py 20/20 PASS（独立反汇编 82 指令、唯一 ff5204、13 站点 E8、ff5040/ff5208 字节、表项算术、正反控）与 verify_B_class.py 13/13 PASS（13 站点首次不可判 jcc 与 H2 eax 重写复核），recompute.py 28/28 PASS。',
'- 方法学：0x47aedc+0x47aee0 仅有数据等价的 vptr 加载，无表范围常量锚点；禁止把 [ebx] 或 [esi] 升格为 0x7e1668 表或函数指针。',
'- 门禁：追加 2.714 使 2.713 由末节变非末节，C16 split 尾空串减 1，floor713 1835→1834、新增 floor714=本节点字节数，重钉 C16_FLOORS_SHA256，复测 C16d/C19/C20 与 C11/C7 结构性零。',
'- 台账：F23/F35 在 coverage.tsv 与 function_atlas.tsv 不可读时禁止预估回填，FACT_INDEX 保持 V657。',
'- 写入纪律：四件套 wx 备份加 sha256/CR 断言后一次性写入，收口运行 compact_context。',
]
SEC=('\n'.join([S_HEAD]+S_BODY)+'\n').encode('utf-8')
print('SEC bytes',len(SEC),'CR',cr(SEC),'backtick',SEC.count(b'`'))
assert cr(SEC)==0 and SEC.count(b'`')==0

LED=('\n## §1761（R427）0x47ae10 尾段间接调用与 0x300 跨块 H3 保留\n'
'- 任务2407：0x47ae10 82 指令至 ret 4，唯一 edx 间接调用 0x47aee0 call [edx+4] 字节 ff5204，ebx=ecx 无静态锚点。\n'
'- 任务2408：13 个 0x47a9d0 点 0x300 切片 H1=0/H2=5/H3=8，R426 八个 H3 全保留，首次不可判 jcc 地址已列。\n'
'- 任务2409：+0x40=0x65ca70 不在 E8 集合、+8=0x47ae10 在集合；0x47af2a/0x47af42 基址均 [esi] 不可静态解析。\n'
'- 主会话 verify_cards 20/20、verify_B_class 13/13、recompute 28/28 PASS。\n').encode('utf-8')
LOCK=('\n## ABP · R17 第 427 轮（2026-12-06）· 0x47ae10 尾段间接调用与跨块 H3 保留\n'
'- 任务2407（Card A，HY4-free 请80/实际16轮，2.98min 无 OVERTIME）：0x47ae10 82 指令至 0x47aeed ret 4，0x47aedc mov edx,[ebx]/0x47aee0 call [edx+4] 唯一间接调用，ebx=ecx 无全局锚点，H1 未支持、H2/H3 保留。\n'
'- 任务2408（Card B，HY4-free 请80/实际28轮，4.82min 无 OVERTIME）：13 点 0x300 切片 H1=0/H2=5/H3=8，8 个 H3 全部保留并给首次不可判 jcc。\n'
'- 任务2409（Card C，HY4-free 请80/实际16轮，1.80min 无 OVERTIME）：+0x40=0x65ca70 不在 E8 集合、+8=0x47ae10 在集合，基址 [esi] 不可静态解析，同表共现 H1 未支持。\n'
'- 主会话独立复算 20/20+13/13+28/28 PASS；四件套 wx 备份+sha/CR 断言写入；看板先归档 R377/R378 两段；门禁 C16 floor713 1835→1834、新增 714，重钉 sha；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。\n').encode('utf-8')
BOARD=('\n## R427（2026-12-06）0x47ae10 尾段间接调用与跨块 H3 保留\n'
'- 任务2407(Card A HY4-free 请80/实际16轮，2.98min 无OVERTIME)：0x47ae10 82 指令至 ret 4，0x47aedc/0x47aee0 唯一 edx 间接调用、ebx=ecx 无静态锚点；H1 未支持、H2/H3 保留。\n'
'- 任务2408(Card B HY4-free 请80/实际28轮，4.82min 无OVERTIME)：13 点 0x300 切片 H1=0/H2=5/H3=8，R426 八个 H3 全保留，首次不可判 jcc 已列。\n'
'- 任务2409(Card C HY4-free 请80/实际16轮，1.80min 无OVERTIME)：+0x40=0x65ca70 不在 E8 集合、+8=0x47ae10 在集合，[esi] 基址不可解析，同表共现 H1 未支持。\n'
'- 主会话 20/20+13/13+28/28 PASS；看板先归档 R377/R378 两段；C16 floor713=1834/floor714=新节字节数重钉 sha；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok。\n').encode('utf-8')
for b in (LED,LOCK,BOARD):
    assert cr(b)==0 and b.count(b'`')==0

final={'R14':base['R14']+SEC,'LED':base['LED']+LED,'LOCK':base['LOCK']+LOCK,'BOARD':base['BOARD']+BOARD}
bl=final['BOARD'].count(b'\n')
print('BOARD new lines',bl)
assert bl<=300
for k in final: assert cr(final[k])==cr(base[k])

# --- C16 re-pin ---
g=base['GATE'].decode()
i=g.index('C16_FLOORS = {');j=g.index('}',i)+1
C16=ast.literal_eval(g[i+len('C16_FLOORS = '):j])
new=dict(C16); new[713]=1834; new[714]=len(SEC)
norm='\n'.join('%d:%d'%(k,new[k]) for k in sorted(new))
nsha=hashlib.sha256(norm.encode()).hexdigest()
print('C16 count',len(new),'floor713',new[713],'floor714',new[714],'sha',nsha)
g2=g
assert g2.count('    713: 1835,')==1
g2=g2.replace('    713: 1835,','    713: 1834,\n    714: %d,'%len(SEC))
old="'4f566f7b6867f50b0c15cffc724e55a95ef908913a589db0f323dde1354e5cf3'"
assert g2.count(old)==1
g2=g2.replace(old,"'"+nsha+"'")
assert ('C16_FLOORS_SHA256 = \''+nsha+'\'') in g2
final['GATE']=g2.encode()
assert cr(final['GATE'])==0

# --- gate preview on temp tree ---
prep={'section_bytes':len(SEC),'floor713':1834,'floor714':len(SEC),'newsha':nsha,
      'final_sha':{k:sha(v) for k,v in final.items()}}
open(os.path.join(BASE,'_r427/lead/prep.json'),'w').write(json.dumps(prep,indent=2))
for k,v in final.items():
    open(os.path.join(BASE,'_r427/lead/final_'+k+'.bin'),'wb').write(v)
print('PREP SAVED',json.dumps({k:v[:16] for k,v in prep['final_sha'].items()}))
