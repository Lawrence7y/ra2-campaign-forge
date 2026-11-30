import hashlib, os, time, csv, io, re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r266_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst,sha(b),b
LES=os.path.join(ROOT,'_r160','facts_floors.py')
GA=os.path.join(ROOT,'_r161','gate_runner.py')
CK=os.path.join(TIER,'check_disc.py')
CURMD=os.path.join(TIER,'FACT_INDEX_CURRENT.md')
LED=os.path.join(TIER,'R17_R131_FACTINDEX_V632','FACT_INDEX.tsv')
ledb=open(LED,'rb').read()
LED_SHA=sha(ledb); LED_BYTES=len(ledb)
rows=list(csv.reader(io.StringIO(ledb.decode()),delimiter='\t'))
d={r[0]:r for r in rows[1:]}
F=d['F58']
S=len(F[1].encode()); L=len(F[4].encode()); E=len(F[3].encode())
print('V632 sha=%s bytes=%d rows=%d S=%d L=%d E=%d'%(LED_SHA,LED_BYTES,len(rows)-1,S,L,E))
assert len(rows)==63 and ledb.count(b'\r')==0

bk,o,b=backup(LES,'v632')
txt=b.decode()
def sub1(pat,rep,label):
    global txt
    n=len(re.findall(pat,txt)); assert n==1,'%s matched %d'%(label,n)
    txt=re.sub(pat,rep,txt,count=1)
sub1(r"EXPECT_CUR = os\.path\.join\(TIER, 'R17_R131_FACTINDEX_V631', 'FACT_INDEX\.tsv'\)",
     "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V632', 'FACT_INDEX.tsv')",'EXPECT_CUR')
sub1(r"CUR_SHA256 = '[0-9a-f]{64}'", "CUR_SHA256 = '%s'"%LED_SHA,'CUR_SHA256')
sub1(r"TOTAL_BYTES = \d+", "TOTAL_BYTES = %d"%LED_BYTES,'TOTAL_BYTES')
sub1(r"    'F58': \(26799, 8531\),", "    'F58': (%d, %d),"%(S,L),'FLOORS.F58')
sub1(r"    'F58': 2054,", "    'F58': %d,"%E,'EVIDB.F58')
# EVID['F58'] must equal new ledger row exactly
def strip_note(s):
    s=s.strip()
    if s.endswith(')'):
        dd=0
        for i in range(len(s)-1,-1,-1):
            if s[i]==')': dd+=1
            elif s[i]=='(':
                dd-=1
                if dd==0: return s[:i].strip()
    return s
cur=[x.replace('\\','/').strip() for x in F[3].split(';') if x.strip()]
cur=[strip_note(x) for x in cur]
m=re.search(r"(    'F58': \[)([^\]]*)(\],)",txt)
assert m
newline="    'F58': ["+', '.join("'%s'"%x for x in cur)+"],"
txt=txt[:m.start()]+newline+txt[m.end():]
open(LES,'w').write(txt)
b2=open(LES,'rb').read(); assert b2==txt.encode()
print('OK facts_floors patched old %s -> new %s ; EVID items(F58)=%d'%(o[:12],sha(b2)[:12],len(cur)))

# recompute ITEMS/UNIQ/LOST with the module itself
def run_master():
    g={'__file__':LES,'__name__':'ff'}
    src=open(LES).read(); head=src.split("print('--- facts_floors.py")[0]
    import sys
    old=sys.argv; sys.argv=['ff']
    try: exec(compile(head,'ff','exec'),g)
    finally: sys.argv=old
    return g
g=run_master()
items=g['items']; uniq=g['uniq']; lost=g['lost']; lostc=g['lostc']
print('measured ITEMS=%d UNIQ=%d LOST_ITEMS=%d LOST_UNIQ=%d'%(len(items),len(uniq),len(lost),len(lostc)))
t=open(LES).read()
t=re.sub(r"ITEMS = \d+","ITEMS = %d"%len(items),t,count=1)
t=re.sub(r"UNIQ = \d+","UNIQ = %d"%len(uniq),t,count=1)
t=re.sub(r"LOST_ITEMS = \d+","LOST_ITEMS = %d"%len(lost),t,count=1)
t=re.sub(r"LOST_UNIQ = \d+","LOST_UNIQ = %d"%len(lostc),t,count=1)
open(LES,'w').write(t)
print('ITEMS/UNIQ/LOST re-pinned')
