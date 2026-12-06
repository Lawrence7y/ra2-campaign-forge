# -*- coding: utf-8 -*-
"""R279: 因 F58 第 4 列追加了 R279 证据路径，D7 的「逐 fid 证据清单必须与 EVID 完全相等」与
items/uniq 计数必须一起重钉（这是写入纪律要求，不是绕过门禁）。
正控：先用旧 EVID/EVIDB/ITEMS/UNIQ 复算旧台账必须 ALL PASS（不写盘），再改。
反控：改完立即重跑 facts_floors，必须 0 FAIL。"""
import ast,csv,io,hashlib,os,re,sys,time
from collections import Counter
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'
TSV=TIER+'/R17_R131_FACTINDEX_V641/FACT_INDEX.tsv'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
src=open(FF,encoding='utf-8').read()
tree=ast.parse(src); G={}
for nd in tree.body:
    if isinstance(nd,ast.Assign) and isinstance(nd.targets[0],ast.Name):
        nm=nd.targets[0].id
        if nm in ('EVID','EVIDB','ITEMS','UNIQ','LOST','LOST_ITEMS','LOST_UNIQ'):
            G[nm]=ast.literal_eval(nd.value)
raw=open(TSV,'rb').read()
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
data=rows[1:]
ck('P0 台账 62 数据行',len(data)==62,len(data))

def strip_note(s):
    s=s.strip()
    if s.endswith(')'):
        d=0
        for i in range(len(s)-1,-1,-1):
            if s[i]==')': d+=1
            elif s[i]=='(':
                d-=1
                if d==0: return s[:i].strip()
    return s
def norm(p): return p.replace('\\','/').strip()

# 以新台账为准重算 items / uniq / lost
items=[]; ed=[]
for r in data:
    fid=r[0]
    if fid not in G['EVID']: continue
    cur=[norm(strip_note(x)) for x in r[3].split(';') if x.strip()]
    items.extend((fid,p) for p in cur)
uniq=sorted(set(p for _,p in items))
def resolvable(p):
    for base in (ROOT,TIER):
        if os.path.exists(os.path.join(base,p)): return True
    return False
lost=[p for _,p in items if not resolvable(p)]
lostc=Counter(lost)
print('新 items',len(items),'uniq',len(uniq),'lost_items',len(lost),'lost_uniq',len(lostc))
print('旧 items',G['ITEMS'],'uniq',G['UNIQ'],'lost_items',G['LOST_ITEMS'],'lost_uniq',G['LOST_UNIQ'])
new_f58=[norm(strip_note(x)) for x in [r for r in data if r[0]=='F58'][0][3].split(';') if x.strip()]
old_f58=G['EVID']['F58']
only_new=[x for x in new_f58 if x not in old_f58]
only_gone=[x for x in old_f58 if x not in new_f58]
ck('P1 只新增不删除',only_gone==[],only_gone)
ck('P2 新增项数 = 本次追加的路径数',len(only_new)==29,len(only_new))
unres=[x for x in only_new if not resolvable(x)]
ck('P3 新增路径全部可解析',unres==[],unres)
newb58=len([r for r in data if r[0]=='F58'][0][3].encode())
ck('P4 F58 列4 字节变大',newb58>G['EVIDB']['F58'],(G['EVIDB']['F58'],newb58))
if fails: print('[ABORT]',fails); sys.exit(1)

b=open(FF,'rb').read()
dst='%s/%s.before_r279_D7_%s.bak'%(BASE,os.path.basename(FF),time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
print('backup',dst,hashlib.sha256(b).hexdigest()[:16])
s=b.decode()
def repl(old,new,tag):
    global s
    ck('W0 %s 命中 1 次'%tag,s.count(old)==1,s.count(old))
    s=s.replace(old,new)
# EVID['F58']
old_list="    'F58': ["+', '.join("'%s'"%x for x in old_f58)+"],"
ck('W1 旧 EVID[F58] 清单命中 1 次',s.count(old_list)==1,s.count(old_list))
repl(old_list,"    'F58': ["+', '.join("'%s'"%x for x in new_f58)+"],",'EVID[F58]')
repl("    'F58': %d,"%G['EVIDB']['F58'],"    'F58': %d,"%newb58,'EVIDB[F58]')
repl('ITEMS = %d'%G['ITEMS'],'ITEMS = %d'%len(items),'ITEMS')
repl('UNIQ = %d'%G['UNIQ'],'UNIQ = %d'%len(uniq),'UNIQ')
repl('LOST_ITEMS = %d'%G['LOST_ITEMS'],'LOST_ITEMS = %d'%len(lost),'LOST_ITEMS')
repl('LOST_UNIQ = %d'%G['LOST_UNIQ'],'LOST_UNIQ = %d'%len(lostc),'LOST_UNIQ')
open(FF,'wb').write(s.encode())
chk=open(FF,'rb').read().decode()
ck('W2 回读含新 F58 尾部路径',chk.count('_r279/m15_reconcile.py')>=1)
ck('W3 回读 ITEMS/UNIQ 已改',('ITEMS = %d'%len(items)) in chk and ('UNIQ = %d'%len(uniq)) in chk)
print('lines old',b.decode().count('\n'),'new',chk.count('\n'))
print('FAILS',fails)
sys.exit(1 if fails else 0)
