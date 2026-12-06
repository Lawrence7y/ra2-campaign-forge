#!/usr/bin/env python3
"""R428 four-piece + gate re-pin preparation. Run once; no permanent business writes."""
import os,re,hashlib,ast,json,sys
BASE='/home/t628/projects/ra2-campaign-forge'; D=os.path.join(BASE,'lead/next_re_20261117_r14')
F={'R14':os.path.join(D,'R14_COMMON.md'),
   'LED':os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),
   'LOCK':os.path.join(BASE,'lead/LEAD_LOCK'),
   'BOARD':os.path.join(D,'STATUS_BOARD.md'),
   'GATE':os.path.join(D,'check_disc.py')}
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
base={k:open(p,'rb').read() for k,p in F.items()}
for k,c in [('R14',1081),('LED',337),('LOCK',137),('BOARD',0),('GATE',0)]:
    assert cr(base[k])==c,(k,cr(base[k]),c)
# measured old sha prefixes (post-R427)
oldsha={'R14':'a3e68ebf','LED':'','LOCK':'','BOARD':'','GATE':''}
g=base['GATE'].decode();i=g.index('C16_FLOORS = {');j=g.index('}',i)+1
C16=ast.literal_eval(g[i+len('C16_FLOORS = '):j])
assert len(C16)==701 and C16[713]==1834 and C16[714]==1890,(len(C16),C16.get(713),C16.get(714))
nsha=hashlib.sha256('\n'.join('%d:%d'%(k,C16[k]) for k in sorted(C16)).encode()).hexdigest()
assert nsha=='80bded81cae05482d179f8265857f5b3fd6dc7af4cd7c2885bd69337ee190353'

S_HEAD='## 2.715（2026-12-06 R428）13 点 this 溯源、H3 双目标收敛与 0x65ca70 引用口径'
S_BODY=[
'- 静态主攻：任务2411 对 13 个 0x47a9d0 E8 调用点向前 0x200 回溯 ecx 定义链，13/13 无 0x7e1668..0x7e16b4 表范围常量锚点；窗口内 mov ecx,imm 仅 0xb73590/0x84a00c/0x849ff4/0x849fdc 四个表外值；this 全为 lea ecx,[esp+X] 或 mov ecx,reg/[reg+4]/pop；call 后 0x100 写 [reg+disp] 与 0x47ae10 的 [ebx+disp] 读集 {0x0,0x54} 相交仅 4 点命中 0x54 且无 this 锚点，H1=0/H2=13/H3=0。',
'- 静态主攻：任务2412 对 R427 的 8 个 H3 站点首次不可判 jcc 两臂各展开 0x100 字节，按直接跳转目标交集在 jcc+0x200 内判汇合：3 点有共同汇合点且两臂 eax 末次写文本相同（0x778abb mov eax,esi；0x779daa 与 0x77a02a 均 lea eax,[esp+0xc]），5 点无汇合点保留 H3；13 站点 0x180/0x300 两口径均复算 H1=0/H2=5/H3=8。该 3 点仅静态汇合收敛，不升格为对象语义。',
'- 静态主攻：任务2413 严格 E8 rel32 字节口径 .text 扫描 0x65ca70 命中 0、0x47ae10 命中 7（0x473a1f/0x473a6b/0x473eb9/0x473f71/0x473fcc/0x47a9e9/0x47aa1e）；4 字节小端值口径 0x65ca70 命中 3 全在 .rdata（0x7e16a8 即 +0x40 表项、0x7e3a6c、0x7f0944），0x47ae10 命中 1 在 0x7e1670 即 +8 表项；.text 内两目标 LE4 均 0，0x65ca70 无 E8 目标，H1 限缩成立、H2 否证、H3 无需保留，不升格为函数指针。',
'- 主会话 _r428/lead/recompute_baseline.py 28/28 PASS（EXE sha/段表/20 dword/字节锚点/五项 CR/门禁基线）与 verify_cards.py 45/45 PASS（13 站点 E8 与单指令复核、ebx 读集、13 点表锚点否证、4 点 0x54、8 个 jcc 字节与目标、3 个汇合点及 eax 末写相等、E8/LE4 计数、错锚控制）。',
'- 方法学：capstone 5.0.7 的 ins.regs_write 对显式操作数可能返回空，A 卡以操作数 op.access 与绝对 VA 小窗口解码复核 ecx 写；窗口均不超过 0x500 字节，仅命中地址开 detail=True，未对整段 .text 一次性 detail 反汇编。',
'- 门禁：追加 2.715 使 2.714 由末节变非末节，C16 split 尾空串减 1，floor714 1890→1889、新增 floor715=本节点字节数，重钉 C16_FLOORS_SHA256，复测 C16d/C19/C20 与 C11/C7 结构性零。',
'- 台账：F23/F35 在 coverage.tsv 与 function_atlas.tsv 不可读时禁止预估回填，FACT_INDEX 保持 V657。',
'- 写入纪律：四件套 wx 备份加 sha256/CR 断言后一次性写入，收口运行 compact_context。',
]
SEC=('\n'.join([S_HEAD]+S_BODY)+'\n').encode('utf-8')
assert cr(SEC)==0 and b'`' not in SEC
# R14 section split uses split('\n\n'); last section has no trailing empty string -> floor drops by 1
r14tail=base['R14'].decode()
parts=r14tail.split('\n')
print('R14 last bytes repr',repr(r14tail[-40:]),'new sec bytes',len(SEC))
assert r14tail.endswith('\n') and not r14tail.endswith('\n\n')
floor714=C16[714]-1

LED=('\n## §1762（R428）13 点 this 溯源、H3 双目标收敛与 0x65ca70 引用口径\n'
'- 任务2411：13 个 0x47a9d0 点向前 0x200 回溯 ecx，13/13 无表范围常量锚点，H1=0/H2=13/H3=0。\n'
'- 任务2412：8 个 H3 首次不可判 jcc 两臂 0x100 展开，3 点共同汇合且 eax 末写相同（0x778abb/0x779daa/0x77a02a），5 点无汇合保留 H3。\n'
'- 任务2413：0x65ca70 E8 命中 0、LE4 命中 3 全在 .rdata；0x47ae10 E8 命中 7、LE4 命中 1 在 +8 表项。\n'
'- 主会话 recompute_baseline 28/28、verify_cards 45/45 PASS。\n').encode('utf-8')
LOCK=('\n## ABQ · R17 第 428 轮（2026-12-06）· 13 点 this 溯源、H3 收敛与 0x65ca70 引用口径\n'
'- 任务2411（Card A，HY4-free 请80/实际14轮，3.68min 无 OVERTIME）：13 个 0x47a9d0 点向前 0x200 回溯 ecx，13/13 无 0x7e1668 表范围锚点，mov ecx,imm 四值均在表外；disp 0x54 命中 4 点但无 this 锚点；H1=0/H2=13/H3=0。\n'
'- 任务2412（Card B，HY4-free 请80/实际1轮，3.87min 无 OVERTIME；后台检索已完成、取证单脚本产物齐全）：8 个 H3 首次不可判 jcc 双目标展开，3 点有共同汇合点且 eax 末写相同（0x778abb、0x779daa、0x77a02a），5 点无汇合保留 H3；13 点 0x180/0x300 复算 H1=0/H2=5/H3=8。\n'
'- 任务2413（Card C，HY4-free 请80/实际13轮，2.18min 无 OVERTIME）：0x65ca70 E8 命中 0、LE4 命中 3 全在 .rdata；0x47ae10 E8 命中 7、LE4 命中 1 在 0x7e1670；0x65ca70 非 E8 目标，H1 限缩成立、H2 否证。\n'
'- 主会话独立复算 28/28+45/45 PASS；四件套 wx 备份+sha/CR 断言写入；门禁 C16 floor714 1890→1889、新增 715，重钉 sha；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。\n').encode('utf-8')
BOARD=('\n## R428（2026-12-06）13 点 this 溯源、H3 收敛与 0x65ca70 引用口径\n'
'- 任务2411(Card A HY4-free 请80/实际14轮，3.68min 无OVERTIME)：13 个 0x47a9d0 点 ecx 回溯 13/13 无表锚点，H1=0/H2=13/H3=0。\n'
'- 任务2412(Card B HY4-free 请80/实际1轮，3.87min 无OVERTIME)：8 个 H3 jcc 双目标展开，3 点共同汇合且 eax 末写相同，5 点无汇合保留 H3。\n'
'- 任务2413(Card C HY4-free 请80/实际13轮，2.18min 无OVERTIME)：0x65ca70 E8 命中 0、LE4 命中 3 全 .rdata；0x47ae10 E8 命中 7、LE4 命中 1。\n'
'- 主会话 28/28+45/45 PASS；C16 floor714=1889/floor715=新节字节数重钉 sha；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok。\n').encode('utf-8')
for b in (LED,LOCK,BOARD): assert cr(b)==0 and b'`' not in b
final={'R14':base['R14']+SEC,'LED':base['LED']+LED,'LOCK':base['LOCK']+LOCK,'BOARD':base['BOARD']+BOARD}
bl=final['BOARD'].count(b'\n'); print('BOARD new lines',bl);assert bl<=300
for k in final:assert cr(final[k])==cr(base[k])
new=dict(C16);new[714]=floor714;new[715]=len(SEC)
newsha=hashlib.sha256('\n'.join('%d:%d'%(k,new[k]) for k in sorted(new)).encode()).hexdigest()
print('C16 new count',len(new),'714',new[714],'715',new[715],'sha',newsha)
assert g.count('    714: 1890,')==1
g2=g.replace('    714: 1890,','    714: %d,\n    715: %d,'%(floor714,len(SEC)))
old="'80bded81cae05482d179f8265857f5b3fd6dc7af4cd7c2885bd69337ee190353'"
assert g2.count(old)==1
g2=g2.replace(old,"'"+newsha+"'")
final['GATE']=g2.encode();assert cr(final['GATE'])==0
prep={'section_bytes':len(SEC),'floor714':floor714,'floor715':len(SEC),'newsha':newsha,
      'final_sha':{k:sha(v) for k,v in final.items()},
      'old_sha':{k:sha(v) for k,v in base.items()}}
os.makedirs(os.path.join(BASE,'_r428/lead'),exist_ok=True)
open(os.path.join(BASE,'_r428/lead/prep.json'),'w').write(json.dumps(prep,indent=2,ensure_ascii=False))
for k,v in final.items():open(os.path.join(BASE,'_r428/lead/final_'+k+'.bin'),'wb').write(v)
print('PREP SAVED',json.dumps({k:v[:16] for k,v in prep['final_sha'].items()},ensure_ascii=False))
