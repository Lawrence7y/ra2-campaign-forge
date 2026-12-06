# -*- coding: utf-8 -*-
"""R279: 重钉 facts_floors.py / gate_runner.py / FACT_INDEX_CURRENT.md 到 V641。
正控：用旧 CUR/TOTAL 复算必须等于旧 MASTER_SHA256（先 PASS 再改）。"""
import hashlib, os, ast, json, time, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'
GR=ROOT+'/_r161/gate_runner.py'
PT=TIER+'/FACT_INDEX_CURRENT.md'
NEWD='R17_R131_FACTINDEX_V641'
OLDD='R17_R131_FACTINDEX_V640'
TSV=TIER+'/'+NEWD+'/FACT_INDEX.tsv'
OLDSHA='5c3fc6886eebfd8ea8b0ec0cab40ef838224537a7ec326e79a7e9422a7c42cac'
OLDBYTES=500085
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def bak(path,tag):
    b=open(path,'rb').read()
    dst='%s/%s.before_r279_%s_%s.bak'%(BASE,os.path.basename(path),tag,time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return b,dst
raw=open(TSV,'rb').read()
newsha=hashlib.sha256(raw).hexdigest()
print('新 V641 sha=%s bytes=%d CR=%d'%(newsha,len(raw),raw.count(b'\r')))
ck('P1 V641 CR=0 且更大',raw.count(b'\r')==0 and len(raw)>OLDBYTES,len(raw))
src=open(FF,encoding='utf-8').read()
tree=ast.parse(src); G={}
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm in ('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ',
                  'CUR_SHA256','TOTAL_BYTES','MASTER_SHA256'):
            try: G[nm]=ast.literal_eval(node.value)
            except Exception as e: print('  skip',nm,e)
ck('P2 AST 取到 12 常量',len(G)==12,sorted(G))
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(cur,tot):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(G['GRADES']),canon_f(G['FLOORS']),
        canon_e(G['EVID']),canon_eb(G['EVIDB']),canon_l(G['LOST']),str(G['ITEMS']),str(G['UNIQ']),
        str(G['LOST_ITEMS']),str(G['LOST_UNIQ'])])).encode()).hexdigest()
m_new=master_of(newsha,len(raw))
m_old=master_of(G['CUR_SHA256'],G['TOTAL_BYTES'])
ck('P3 正控：旧 CUR/TOTAL 复算 == 旧 MASTER',m_old==G['MASTER_SHA256'],(m_old[:16],G['MASTER_SHA256'][:16]))
ck('P4 新 MASTER != 旧',m_new!=G['MASTER_SHA256'],m_new[:16])
ck('P4b 现钉 CUR 仍是 V640 sha',G['CUR_SHA256']==OLDSHA,G['CUR_SHA256'][:16])
if fails:
    print('[ABORT-before-write]',fails); sys.exit(1)
b,dst=bak(FF,'FF')
ck('P5 FF 备份已独占创建',os.path.exists(dst),dst)
s=b.decode()
reps=[("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,
       "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD),
      ("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha),
      ('TOTAL_BYTES = %d'%G['TOTAL_BYTES'],'TOTAL_BYTES = %d'%len(raw)),
      ("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)]
for old,new in reps:
    ck('P6 命中 1 次 : '+old[:46],s.count(old)==1,s.count(old))
    s=s.replace(old,new)
open(FF,'wb').write(s.encode())
chk=open(FF,'rb').read().decode()
ck('P6b 回读含新 4 值',newsha in chk and ('TOTAL_BYTES = %d'%len(raw)) in chk and NEWD in chk and m_new in chk)
b,dst=bak(GR,'GR')
ck('P7 GR 备份已独占创建',os.path.exists(dst),dst)
s=b.decode()
old="LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD
ck('P8 gate_runner 旧 LEDGER 命中 1 次',s.count(old)==1,s.count(old))
s=s.replace(old,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD)
open(GR,'wb').write(s.encode())
ck('P8b 回读 GR 含 V641',NEWD in open(GR,encoding='utf-8').read())
b,dst=bak(PT,'PT')
ck('P9 指针 CR=0',b.count(b'\r')==0,b.count(b'\r'))
t=b.decode('utf-8')
ck('P10 旧指针含 V640 两次',t.count(OLDD)==2,t.count(OLDD))
t=t.replace(OLDD,NEWD)
ck('P11 sha 旧值命中 1 次',t.count('| sha256 | %s |'%OLDSHA)==1,t.count('| sha256 | %s |'%OLDSHA))
t=t.replace('| sha256 | %s |'%OLDSHA,'| sha256 | %s |'%newsha)
ck('P12 字节数旧值命中 1 次',t.count('| 字节数 | %d |'%OLDBYTES)==1)
t=t.replace('| 字节数 | %d |'%OLDBYTES,'| 字节数 | %d |'%len(raw))
marker='| 声明轮次 | R278（V640（'
ck('P13 声明轮次锚点唯一',t.count(marker)==1,t.count(marker))
NEWTXT=('| 声明轮次 | R279（V641（F58 追加 R279 组：RTTI 视图偏移 mdisp 的第二条独立证据线——次视图虚表 '
 'this-adjust thunk 立即数 == 视图偏移（条目 305，imm==本表 mdisp 303/305，imm 属同类视图偏移集合 305/305；主视图 954 张 thunk 条目 0；'
 '反控他类偏移集合 min/median/max 13/25/40）；305 条目 = 70 个不同 thunk 目标，与子代理 .text 线性扫 73 站点（70+3 个 CRT 位移）逐位对上；'
 '读侧位移 1728 的 234 站点中 8 个 load->call 对槽号全落 [0,9) 且目标全为真函数，0x4d019e 一处为 COM 式「取 vptr + push lea 子对象地址」；'
 '块布局律 [n 槽][COL 指针][下一张表] 979/1214 = 80.64%，多视图类 94 个中 91 个（96.81%）视图成一条链且 mdisp 严格递减末表为 0；'
 '订正 R276 AircraftClass 槽数 341/9/1/1/6 -> 341/6/1/1/9（字节直证 0x7e2250 九槽后接 COL 0x7fb328、0x7e2288 六槽后接 COL 0x7fb4c0）；'
 '否证 dword[vt-8] 为 offset-to-top（648 个不同值，与 mdisp 相关仅 1 张）；'
 '工具陷阱：capstone X86_OP_MEM=3（不是 2）、ff /2 与 ff /4 的 mod 可为 00/01/10）；历史：R278（V640（')
t=t.replace(marker,NEWTXT)
rb=t.encode('utf-8')
open(PT,'wb').write(rb)
bk=open(PT,'rb').read()
ck('P14 回读 CR=0 且含 V641/sha/字节数',bk.count(b'\r')==0 and NEWD in bk.decode('utf-8')
   and newsha in bk.decode('utf-8') and ('| 字节数 | %d |'%len(raw)) in bk.decode('utf-8'))
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,old_master=G['MASTER_SHA256'],
   old_cur=G['CUR_SHA256'],old_bytes=G['TOTAL_BYTES']),open(ROOT+'/_r279/w4_repin.json','w'),indent=1)
print('[OK] new_master=%s'%m_new[:16])
print('FAILS',fails)
sys.exit(1 if fails else 0)
