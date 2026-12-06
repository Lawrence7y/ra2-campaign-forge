import re,hashlib,csv,io,os,datetime,json,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead/next_re_20261117_r14')
NEW=os.path.join(TIER,'R17_R131_FACTINDEX_V629','FACT_INDEX.tsv')
F=os.path.join(ROOT,'_r160/facts_floors.py')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
raw=open(NEW,'rb').read()
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t'))
data=rows[1:]
def norm(p): return p.replace('\\','/').strip()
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
def resolvable(p):
    for c in (p,'lead/'+p,TIER+'/'+p):
        if os.path.exists(os.path.join(ROOT,c)): return True
    return False
# mirror the gate: only fids present in EVID contribute, and EVID now includes F58 (updated)
src=open(F,encoding='utf-8',newline='').read()
evid_keys=set(re.findall(r"^    '(F\d\d)': \[", src, re.M))
items=[]
for r in data:
    if r[0] not in evid_keys: continue
    for p in [norm(strip_note(x)) for x in r[3].split(';') if x.strip()]:
        items.append((r[0],p))
uniq=set(p for _,p in items)
lost=[p for _,p in items if not resolvable(p)]
from collections import Counter
lostc=Counter(lost)
print('EVID keys',len(evid_keys),'items',len(items),'uniq',len(uniq),'lost',len(lost),'lostu',len(lostc))
src2=re.sub(r"^ITEMS = \d+", "ITEMS = %d"%len(items), src, flags=re.M)
src2=re.sub(r"^UNIQ = \d+", "UNIQ = %d"%len(uniq), src2, flags=re.M)
src2=re.sub(r"^LOST_ITEMS = \d+", "LOST_ITEMS = %d"%len(lost), src2, flags=re.M)
src2=re.sub(r"^LOST_UNIQ = \d+", "LOST_UNIQ = %d"%len(lostc), src2, flags=re.M)
m=re.search(r"LOST = \{\n(.*?)\n\}\n", src2, re.S)
src2=src2[:m.start()]+'LOST = {\n'+'\n'.join("    '%s': %d,"%(k,lostc[k]) for k in sorted(lostc))+'\n}\n'+src2[m.end():]
# recompute MASTER
head=src2.split("fails = []")[0]
g={'__file__':F,'__name__':'__main__','__builtins__':__builtins__}
exec(compile(head,'h','exec'),g)
def cg(d): return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))
def cf(d): return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))
def ce(d): return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))
def ceb(d):return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def cl(d): return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
master=hashlib.sha256(('\n'.join([g['CUR_SHA256'],str(g['TOTAL_BYTES']),cg(g['GRADES']),cf(g['FLOORS']),
    ce(g['EVID']),ceb(g['EVIDB']),cl(g['LOST']),str(g['ITEMS']),str(g['UNIQ']),
    str(g['LOST_ITEMS']),str(g['LOST_UNIQ'])])).encode()).hexdigest()
print('new master',master)
src2=re.sub(r"MASTER_SHA256 = '[0-9a-f]{64}'", "MASTER_SHA256 = '%s'"%master, src2)
old=open(F,'rb').read(); oldsha=hashlib.sha256(old).hexdigest()
dst=os.path.join(BASE,'facts_floors.py.before_r263_itemsfix_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(F,'wb').write(src2.encode('utf-8'))
print('installed',oldsha[:12],'->',hashlib.sha256(src2.encode()).hexdigest()[:12])
