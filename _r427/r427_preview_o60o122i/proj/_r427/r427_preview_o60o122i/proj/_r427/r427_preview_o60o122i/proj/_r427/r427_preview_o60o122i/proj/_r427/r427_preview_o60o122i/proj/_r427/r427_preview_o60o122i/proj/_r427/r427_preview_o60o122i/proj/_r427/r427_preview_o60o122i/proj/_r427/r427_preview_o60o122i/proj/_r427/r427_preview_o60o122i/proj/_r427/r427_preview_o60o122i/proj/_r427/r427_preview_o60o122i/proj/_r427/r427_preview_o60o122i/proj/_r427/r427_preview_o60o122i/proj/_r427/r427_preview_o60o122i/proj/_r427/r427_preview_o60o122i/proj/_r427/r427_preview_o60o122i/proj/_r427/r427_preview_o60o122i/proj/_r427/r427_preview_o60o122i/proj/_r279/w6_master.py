# -*- coding: utf-8 -*-
"""R279: MASTER_SHA256 重钉（必须在 EVID/EVIDB/ITEMS/UNIQ 改完之后做，因为 master 是它们的哈希）。
正控：用备份文件里的旧常量集合 + 旧 CUR/TOTAL 复算，必须等于旧钉值 d99ea995…（先 PASS 再改）。
反控：改完立即重算，必须等于新钉值；再跑 facts_floors 必须 0 FAIL。"""
import ast,hashlib,os,sys,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'
KEYS=('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ',
      'CUR_SHA256','TOTAL_BYTES','MASTER_SHA256')
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def load(path):
    t=ast.parse(open(path,encoding='utf-8').read()); G={}
    for nd in t.body:
        if isinstance(nd,ast.Assign) and isinstance(nd.targets[0],ast.Name) and nd.targets[0].id in KEYS:
            G[nd.targets[0].id]=ast.literal_eval(nd.value)
    return G
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(G,cur,tot):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(G['GRADES']),canon_f(G['FLOORS']),
        canon_e(G['EVID']),canon_eb(G['EVIDB']),canon_l(G['LOST']),str(G['ITEMS']),str(G['UNIQ']),
        str(G['LOST_ITEMS']),str(G['LOST_UNIQ'])])).encode()).hexdigest()
baks=sorted(x for x in os.listdir(BASE) if x.startswith('facts_floors.py.before_r279_FF_'))
ck('P0 找到 r279 FF 备份',len(baks)==1,baks)
OLD=load(BASE+'/'+baks[0])
OLDMASTER=OLD['MASTER_SHA256']
ck('P1 旧备份 MASTER 为 d99ea995…',OLDMASTER.startswith('d99ea995'),OLDMASTER[:16])
m_ctl=master_of(OLD,OLD['CUR_SHA256'],OLD['TOTAL_BYTES'])
ck('P2 正控：旧常量+旧 CUR/TOTAL 复算 == 旧钉值',m_ctl==OLDMASTER,(m_ctl[:16],OLDMASTER[:16]))
NEW=load(FF)
m_new=master_of(NEW,NEW['CUR_SHA256'],NEW['TOTAL_BYTES'])
ck('P3 新复算 != 旧钉值',m_new!=OLDMASTER,m_new[:16])
ck('P4 现钉值是旧的（d05d32a2…）',NEW['MASTER_SHA256'].startswith('d05d32a2'),NEW['MASTER_SHA256'][:16])
if fails: print('[ABORT]',fails); sys.exit(1)
b=open(FF,'rb').read()
dst='%s/%s.before_r279_MASTER_%s.bak'%(BASE,os.path.basename(FF),time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
print('backup',dst,hashlib.sha256(b).hexdigest()[:16])
s=b.decode()
old="MASTER_SHA256 = '%s'"%NEW['MASTER_SHA256']
ck('W1 旧 MASTER 行命中 1 次',s.count(old)==1,s.count(old))
s=s.replace(old,"MASTER_SHA256 = '%s'"%m_new)
open(FF,'wb').write(s.encode())
chk=open(FF,'rb').read().decode()
ck('W2 回读含新 MASTER',("MASTER_SHA256 = '%s'"%m_new) in chk)
G2=load(FF)
ck('W3 回读 AST 复算 == 新钉值',master_of(G2,G2['CUR_SHA256'],G2['TOTAL_BYTES'])==G2['MASTER_SHA256'])
print('[OK] master',m_new[:16])
print('FAILS',fails)
sys.exit(1 if fails else 0)
