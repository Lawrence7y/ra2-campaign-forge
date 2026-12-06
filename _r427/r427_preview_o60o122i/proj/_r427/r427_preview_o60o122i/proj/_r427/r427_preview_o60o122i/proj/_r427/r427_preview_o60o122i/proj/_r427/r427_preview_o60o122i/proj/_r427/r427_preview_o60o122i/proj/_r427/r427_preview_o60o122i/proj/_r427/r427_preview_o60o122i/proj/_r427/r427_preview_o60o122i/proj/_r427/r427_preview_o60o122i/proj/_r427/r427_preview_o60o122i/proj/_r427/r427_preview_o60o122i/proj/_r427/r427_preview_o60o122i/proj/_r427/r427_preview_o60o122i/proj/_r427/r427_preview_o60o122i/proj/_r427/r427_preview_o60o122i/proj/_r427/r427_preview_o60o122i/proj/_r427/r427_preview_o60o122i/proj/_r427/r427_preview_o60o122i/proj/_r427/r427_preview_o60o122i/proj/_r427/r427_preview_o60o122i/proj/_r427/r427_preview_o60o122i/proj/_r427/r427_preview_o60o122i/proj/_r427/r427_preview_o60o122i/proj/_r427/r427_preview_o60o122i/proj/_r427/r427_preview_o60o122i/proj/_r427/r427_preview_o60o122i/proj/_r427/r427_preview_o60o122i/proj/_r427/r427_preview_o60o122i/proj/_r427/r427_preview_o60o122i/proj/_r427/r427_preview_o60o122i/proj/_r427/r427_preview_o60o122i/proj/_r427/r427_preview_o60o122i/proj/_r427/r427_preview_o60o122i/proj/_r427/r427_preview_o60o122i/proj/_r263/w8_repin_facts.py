import os,re,hashlib,datetime,csv,io,json
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead/next_re_20261117_r14')
F=os.path.join(ROOT,'_r160/facts_floors.py')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
NEWDIR='R17_R131_FACTINDEX_V629'
NEW=os.path.join(TIER,NEWDIR,'FACT_INDEX.tsv')
raw=open(NEW,'rb').read()
sha=hashlib.sha256(raw).hexdigest()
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
items=[]; ev={}; evb={}
for r in data:
    cur=[norm(strip_note(x)) for x in r[3].split(';') if x.strip()]
    ev[r[0]]=cur; evb[r[0]]=len(r[3].encode())
    items.extend((r[0],p) for p in cur)
uniq=set(p for _,p in items)
lost=[p for _,p in items if not resolvable(p)]
print('items',len(items),'uniq',len(uniq),'lost',len(lost))
from collections import Counter
lostc=Counter(lost)
print('lost multiset size',len(lostc))
# F58 sizes
f58=[r for r in data if r[0]=='F58'][0]
print('F58 stmt',len(f58[1].encode()),'lim',len(f58[4].encode()),'evidb',len(f58[3].encode()),'evid items',len(ev['F58']))
src=open(F,'rb').read().decode('utf-8')
oldsha=hashlib.sha256(src.encode()).hexdigest()
# 1) EXPECT_CUR dir
src=src.replace("EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V628', 'FACT_INDEX.tsv')",
                "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWDIR)
# 2) CUR_SHA256 / TOTAL_BYTES
src=re.sub(r"CUR_SHA256 = '[0-9a-f]{64}'", "CUR_SHA256 = '%s'"%sha, src)
src=re.sub(r"TOTAL_BYTES = \d+", "TOTAL_BYTES = %d"%len(raw), src)
# 3) FLOORS['F58']
old_floor=re.search(r"'F58': \((\d+), (\d+)\),", src).group(0)
new_floor="'F58': (%d, %d),"%(len(f58[1].encode()), len(f58[4].encode()))
src=src.replace(old_floor,new_floor)
# 4) EVID['F58'] and EVIDB['F58']
m=re.search(r"    'F58': \[(.*?)\],\n", src, re.S)
newlist=', '.join("'%s'"%p for p in ev['F58'])
src=src[:m.start()]+"    'F58': [%s],\n"%newlist+src[m.end():]
src=re.sub(r"'F58': (\d+),(\n\})", lambda mm: "'F58': %d,%s"%(len(f58[3].encode()),mm.group(2)), src)
# 5) ITEMS / UNIQ / LOST counters
src=re.sub(r"^ITEMS = \d+", "ITEMS = %d"%len(items), src, flags=re.M)
src=re.sub(r"^UNIQ = \d+", "UNIQ = %d"%len(uniq), src, flags=re.M)
src=re.sub(r"^LOST_ITEMS = \d+", "LOST_ITEMS = %d"%len(lost), src, flags=re.M)
src=re.sub(r"^LOST_UNIQ = \d+", "LOST_UNIQ = %d"%len(lostc), src, flags=re.M)
# 6) LOST dict
m=re.search(r"LOST = \{\n(.*?)\n\}\n", src, re.S)
newlost='LOST = {\n'+'\n'.join("    '%s': %d,"%(k,lostc[k]) for k in sorted(lostc))+'\n}\n'
src=src[:m.start()]+newlost+src[m.end():]
open('/tmp/ff_stage1.py','w').write(src)
print('stage1 written')
json.dump({'sha':sha,'bytes':len(raw),'items':len(items),'uniq':len(uniq),'lost':len(lost),
           'lostu':len(lostc),'f58':[len(f58[1].encode()),len(f58[4].encode()),len(f58[3].encode())]},
          open('_r263/w8.json','w'),indent=1)
