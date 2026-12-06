# -*- coding: utf-8 -*-
"""R209: 重钉为 V610（先写版本目录已完成，本步改指针）。含正反控。"""
import hashlib,os,ast,json
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
FF=R+'/_r160/facts_floors.py'; GR=R+'/_r161/gate_runner.py'; PT=T+'/FACT_INDEX_CURRENT.md'
OLD='R17_R131_FACTINDEX_V609'; NEW='R17_R131_FACTINDEX_V610'
OLDSHA='91024a489710234651f1028b703c11f399c40044210eebdac22ba1d92f9bb577'; OLDB=341650
raw=open(T+'/'+NEW+'/FACT_INDEX.tsv','rb').read(); newsha=hashlib.sha256(raw).hexdigest()
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r209_%s_20261129'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
ck('P1 V610 CR=0 且增长',raw.count(b'\r')==0 and len(raw)>OLDB,(len(raw),OLDB))
ck('P1b sha != V609',newsha!=OLDSHA)
src=open(FF,encoding='utf-8').read(); tree=ast.parse(src); G={}
NAMES=('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ','CUR_SHA256','TOTAL_BYTES','MASTER_SHA256')
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm in NAMES:
            try: G[nm]=ast.literal_eval(node.value)
            except Exception as e: print('  skip',nm,e)
ck('P2 AST 取到 12 常量',len(G)==12,sorted(G))
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(cur,tot):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(G['GRADES']),canon_f(G['FLOORS']),canon_e(G['EVID']),
        canon_l(G['EVIDB']),canon_l(G['LOST']),str(G['ITEMS']),str(G['UNIQ']),str(G['LOST_ITEMS']),str(G['LOST_UNIQ'])])).encode()).hexdigest()
m_new=master_of(newsha,len(raw)); m_old=master_of(OLDSHA,OLDB)
ck('P3 正控：旧 CUR/TOTAL 复算 == 旧 MASTER',m_old==G['MASTER_SHA256'],(m_old[:16],G['MASTER_SHA256'][:16]))
ck('P3b 反控：改 1 字节则 MASTER 变',master_of(newsha,len(raw)+1)!=m_new)
ck('P4 新 MASTER != 旧',m_new!=G['MASTER_SHA256'])
# 逐 fid 字节已只增不减
import csv,io
rows=list(csv.reader(io.StringIO(raw.decode(),newline=''),delimiter='\t'))
shrunk=[]
for r in rows[1:]:
    fid=r[0]
    fl=G['FLOORS'].get(fid)
    if fl and len(r[1].encode())<fl[0]: shrunk.append((fid,len(r[1].encode()),fl[0]))
    eb=G['EVIDB'].get(fid)
    if eb and len(r[3].encode())<eb: shrunk.append((fid,'ev',len(r[3].encode()),eb))
ck('P5 逐 fid statement/evidence 字节均不缩',not shrunk,shrunk[:4])
if fails: print('[ABORT-before-write]',fails); raise SystemExit(1)
b,dst=bak(FF,'FF'); ck('P6 FF 备份独占创建',os.path.exists(dst),dst)
s=b.decode()
reps=[("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLD,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEW),
      ("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha),
      ('TOTAL_BYTES = %d'%G['TOTAL_BYTES'],'TOTAL_BYTES = %d'%len(raw)),
      ("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)]
for o,n in reps:
    ck('P7 旧值命中 1 次 %s…'%o[:44],s.count(o)==1,s.count(o)); s=s.replace(o,n)
open(FF,'wb').write(s.encode())
c=open(FF,'rb').read().decode()
ck('P8 FF 回读含新四值',newsha in c and ('TOTAL_BYTES = %d'%len(raw)) in c and NEW in c and m_new in c)
b,dst=bak(GR,'GR'); ck('P9 GR 备份独占创建',os.path.exists(dst),dst)
s=b.decode(); o="LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLD
ck('P10 GR 旧 LEDGER 命中 1 次',s.count(o)==1,s.count(o)); s=s.replace(o,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEW)
open(GR,'wb').write(s.encode()); ck('P11 GR 回读',NEW in open(GR,encoding='utf-8').read())
b,dst=bak(PT,'PT'); ck('P12 PT 备份独占创建',os.path.exists(dst),dst)
s=b.decode()
for o,n in [(OLD,NEW),(OLDSHA,newsha),('| 字节数 | %d |'%OLDB,'| 字节数 | %d |'%len(raw))]:
    ck('P13 指针替换 %s…'%o[:26],s.count(o)>=1,s.count(o)); s=s.replace(o,n)
import re
s=re.sub(r'\| 声明轮次 \| R\d+（V609） \|','| 声明轮次 | R209（V610） |',s)
s=s.replace('| 声明依据 |','| 声明依据 | **R209 再升 V610**（House 值域家族五函数闭环：name2id 0x510fb0 / id2name 0x510e10 / id2slot 0x510ed0 + 0x68c030 / valid8 0x510f60，八串 <Player @ A..H> ↔ id 0x117b..0x1182 一对一且 21/21 前置 valid8；House INI 读写对 0x475540/0x475610 全解含 0x1b0 新建分支与 <none>/<random> 兜底；两全局数组 0xa83c9c/0xa83ca8 口径与 6 写点；0x510d10 静态不可达注册器；**口径订正 E6**：disasm_lite 不重同步致全段只解 1,150,117/1,394,134 条，直接 call 计数 12 目标全部上调并以 E8 字节口径复核 0 差异），区间改为 **530..610**；',1)
open(PT,'wb').write(s.encode())
c=open(PT,encoding='utf-8').read()
ck('P14 指针文件回读 V610',NEW in c and newsha in c and ('| 字节数 | %d |'%len(raw)) in c)
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,old_master=G['MASTER_SHA256'],old=OLD),open(R+'/_r209/p30.json','w'),indent=1)
print('[DONE] newsha=%s bytes=%d master=%s'%(newsha[:16],len(raw),m_new[:16]))
print('FAILS=%d'%len(fails))
