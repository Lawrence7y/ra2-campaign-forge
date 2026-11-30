import re,os,hashlib,csv,io
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
LES=os.path.join(ROOT,'_r160','facts_floors.py')
src=open(LES).read()
head=src.split("print('--- facts_floors.py")[0]
g={'__file__':LES,'__name__':'ff'}
import sys
old=sys.argv; sys.argv=['ff']
exec(compile(head,'ff','exec'),g)
sys.argv=old
EVID=g['EVID']; EVIDB=g['EVIDB']
LED=os.path.join(TIER,'R17_R131_FACTINDEX_V632','FACT_INDEX.tsv')
raw=open(LED,'rb').read()
rows=list(csv.reader(io.StringIO(raw.decode()),delimiter='\t'))
data=rows[1:]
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
def resolvable(p):
    for c in (p,'lead/'+p,TIER+'/'+p):
        if os.path.exists(os.path.join(ROOT,c)): return True
    return False
items=[];ed=[]
for r in data:
    fid=r[0]
    if fid not in EVID: continue
    cur=[norm(strip_note(x)) for x in r[3].split(';') if x.strip()]
    if cur!=EVID[fid]:
        ed.append((fid,[x for x in cur if x not in EVID[fid]][:2],[x for x in EVID[fid] if x not in cur][:2]))
    if len(r[3].encode())<EVIDB[fid]: ed.append((fid,'col4 bytes',len(r[3].encode()),EVIDB[fid]))
    items.extend((fid,p) for p in cur)
uniq=set(p for _,p in items)
lost=[p for _,p in items if not resolvable(p)]
from collections import Counter
lostc=Counter(lost)
print('ITEMS=%d UNIQ=%d LOST_ITEMS=%d LOST_UNIQ=%d per-fact-changes=%d'%(len(items),len(uniq),len(lost),len(lostc),len(ed)))
for e in ed[:6]: print('  change:',e)
print('lost multiset:',dict(lostc))
t=open(LES).read()
t=re.sub(r"ITEMS = \d+","ITEMS = %d"%len(items),t,count=1)
t=re.sub(r"UNIQ = \d+","UNIQ = %d"%len(uniq),t,count=1)
t=re.sub(r"LOST_ITEMS = \d+","LOST_ITEMS = %d"%len(lost),t,count=1)
t=re.sub(r"LOST_UNIQ = \d+","LOST_UNIQ = %d"%len(lostc),t,count=1)
if dict(lostc)!=g['LOST']:
    print('WARN lost multiset differs from LOST constant; must re-pin LOST too')
open(LES,'w').write(t)
print('re-pinned ITEMS/UNIQ/LOST_ITEMS/LOST_UNIQ')
