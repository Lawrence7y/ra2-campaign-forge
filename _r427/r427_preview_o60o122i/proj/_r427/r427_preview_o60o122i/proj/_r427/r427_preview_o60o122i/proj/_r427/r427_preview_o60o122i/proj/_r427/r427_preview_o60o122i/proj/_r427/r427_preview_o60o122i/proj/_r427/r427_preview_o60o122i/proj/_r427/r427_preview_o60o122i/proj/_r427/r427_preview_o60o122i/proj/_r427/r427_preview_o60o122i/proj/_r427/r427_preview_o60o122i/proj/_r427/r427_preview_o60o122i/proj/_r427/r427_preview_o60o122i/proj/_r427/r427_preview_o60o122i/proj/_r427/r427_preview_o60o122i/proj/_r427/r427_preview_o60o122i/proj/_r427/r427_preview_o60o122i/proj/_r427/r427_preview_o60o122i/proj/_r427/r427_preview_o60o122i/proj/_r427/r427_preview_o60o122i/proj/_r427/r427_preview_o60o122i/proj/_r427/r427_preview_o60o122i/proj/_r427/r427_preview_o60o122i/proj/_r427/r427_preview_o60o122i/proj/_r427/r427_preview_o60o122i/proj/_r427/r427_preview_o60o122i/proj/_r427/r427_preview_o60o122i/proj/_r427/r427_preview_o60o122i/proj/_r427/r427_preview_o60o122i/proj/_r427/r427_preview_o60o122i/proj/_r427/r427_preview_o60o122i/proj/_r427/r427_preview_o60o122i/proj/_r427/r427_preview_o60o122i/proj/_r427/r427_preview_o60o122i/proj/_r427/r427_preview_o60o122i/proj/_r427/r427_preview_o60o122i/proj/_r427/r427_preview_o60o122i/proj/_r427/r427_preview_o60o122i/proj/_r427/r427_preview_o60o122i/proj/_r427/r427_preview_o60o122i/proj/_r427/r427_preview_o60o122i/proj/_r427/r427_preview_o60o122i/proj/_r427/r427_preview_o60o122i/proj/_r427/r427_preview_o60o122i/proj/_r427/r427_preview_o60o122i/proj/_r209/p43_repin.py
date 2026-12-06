# -*- coding: utf-8 -*-
"""R209 第九段：重钉到 V613（先写版本目录已完成，本步改指针）。含正反控。"""
import hashlib,os,ast,json,re
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
FF=R+'/_r160/facts_floors.py'; GR=R+'/_r161/gate_runner.py'; PT=T+'/FACT_INDEX_CURRENT.md'
OLD='R17_R131_FACTINDEX_V612'; NEW='R17_R131_FACTINDEX_V613'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r209s9_%s_20261129'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
raw=open(T+'/'+NEW+'/FACT_INDEX.tsv','rb').read(); newsha=hashlib.sha256(raw).hexdigest()
src=open(FF,encoding='utf-8').read(); tree=ast.parse(src); G={}
NAMES=('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ','CUR_SHA256','TOTAL_BYTES','MASTER_SHA256')
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm in NAMES:
            try: G[nm]=ast.literal_eval(node.value)
            except Exception as e: pass
ck('P1 AST 取到 12 常量',len(G)==12,sorted(G))
ck('P2 当前指针已是 V612',OLD in src and "CUR_SHA256 = '%s'"%G['CUR_SHA256'] in src)
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(cur,tot):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(G['GRADES']),canon_f(G['FLOORS']),canon_e(G['EVID']),
        canon_eb(G['EVIDB']),canon_l(G['LOST']),str(G['ITEMS']),str(G['UNIQ']),str(G['LOST_ITEMS']),str(G['LOST_UNIQ'])])).encode()).hexdigest()
ck('P3 正控：旧 CUR/TOTAL 复算 == 旧 MASTER',master_of(G['CUR_SHA256'],G['TOTAL_BYTES'])==G['MASTER_SHA256'],
   (master_of(G['CUR_SHA256'],G['TOTAL_BYTES'])[:16],G['MASTER_SHA256'][:16]))
m_new=master_of(newsha,len(raw)); m_old=G['MASTER_SHA256']
ck('P3b 反控：改 1 字节则 MASTER 变',master_of(newsha,len(raw)+1)!=m_new)
ck('P4 新 MASTER != 旧',m_new!=m_old)
import csv,io
rows=list(csv.reader(io.StringIO(raw.decode(),newline=''),delimiter='\t'))
shrunk=[]
for r in rows[1:]:
    fid=r[0]; fl=G['FLOORS'].get(fid)
    if fl:
        if len(r[1].encode())<fl[0]: shrunk.append((fid,'stmt',len(r[1].encode()),fl[0]))
        if len(r[4].encode())<fl[1]: shrunk.append((fid,'lim',len(r[4].encode()),fl[1]))
    eb=G['EVIDB'].get(fid)
    if eb and len(r[3].encode())<eb: shrunk.append((fid,'ev',len(r[3].encode()),eb))
ck('P5 逐 fid statement/limitations/evidence 字节均不缩',not shrunk,shrunk[:4])
d={r[0]:r for r in rows}
ck('P5b F29 语句字节确实增长',len(d['F29'][1].encode())>G['FLOORS']['F29'][0],(len(d['F29'][1].encode()),G['FLOORS']['F29'][0]))
if fails: print('[ABORT-before-write]',fails); raise SystemExit(1)
b,dst=bak(FF,'FF'); ck('P6 FF 备份独占创建',os.path.exists(dst),dst)
s=b.decode()
reps=[("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLD,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEW),
      ("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha),
      ('TOTAL_BYTES = %d'%G['TOTAL_BYTES'],'TOTAL_BYTES = %d'%len(raw)),
      ("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)]
for o,n in reps:
    ck('P7 旧值命中 1 次 %s…'%o[:46],s.count(o)==1,s.count(o)); s=s.replace(o,n)
open(FF,'wb').write(s.encode())
c=open(FF,'rb').read().decode()
ck('P8 FF 回读含新四值',newsha in c and ('TOTAL_BYTES = %d'%len(raw)) in c and NEW in c and m_new in c)
b,dst=bak(GR,'GR'); ck('P9 GR 备份独占创建',os.path.exists(dst),dst)
s=b.decode(); o="LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLD
ck('P10 GR 旧 LEDGER 命中 1 次',s.count(o)==1,s.count(o)); s=s.replace(o,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEW)
open(GR,'wb').write(s.encode()); ck('P11 GR 回读',NEW in open(GR,encoding='utf-8').read())
b,dst=bak(PT,'PT'); ck('P12 PT 备份独占创建',os.path.exists(dst),dst)
s=b.decode()
for o,n in [(OLD,NEW),('90cabe6a0a1ec9a9c8b0f9d1d8a6e4c0e2ac4cbe0a5d2e6f8b9a7c5d3e1f0b2a',newsha),('| 字节数 | %d |'%357087,'| 字节数 | %d |'%len(raw))]:
    ck('P13 指针替换 %s…'%o[:30],s.count(o)>=1,s.count(o)); s=s.replace(o,n)
s=re.sub(r'\| 声明轮次 \| R209S3（V611） \|','| 声明轮次 | R209S9（V613） |',s)
open(PT,'wb').write(s.encode())
c=open(PT,encoding='utf-8').read()
ck('P14 指针文件回读 V613',NEW in c and newsha in c and ('| 字节数 | %d |'%len(raw)) in c)
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,old_master=m_old,old=OLD),open(R+'/_r209/p43.json','w'),indent=1)
print('[DONE] newsha=%s bytes=%d master=%s'%(newsha[:16],len(raw),m_new[:16]))
print('FAILS=%d'%len(fails))
