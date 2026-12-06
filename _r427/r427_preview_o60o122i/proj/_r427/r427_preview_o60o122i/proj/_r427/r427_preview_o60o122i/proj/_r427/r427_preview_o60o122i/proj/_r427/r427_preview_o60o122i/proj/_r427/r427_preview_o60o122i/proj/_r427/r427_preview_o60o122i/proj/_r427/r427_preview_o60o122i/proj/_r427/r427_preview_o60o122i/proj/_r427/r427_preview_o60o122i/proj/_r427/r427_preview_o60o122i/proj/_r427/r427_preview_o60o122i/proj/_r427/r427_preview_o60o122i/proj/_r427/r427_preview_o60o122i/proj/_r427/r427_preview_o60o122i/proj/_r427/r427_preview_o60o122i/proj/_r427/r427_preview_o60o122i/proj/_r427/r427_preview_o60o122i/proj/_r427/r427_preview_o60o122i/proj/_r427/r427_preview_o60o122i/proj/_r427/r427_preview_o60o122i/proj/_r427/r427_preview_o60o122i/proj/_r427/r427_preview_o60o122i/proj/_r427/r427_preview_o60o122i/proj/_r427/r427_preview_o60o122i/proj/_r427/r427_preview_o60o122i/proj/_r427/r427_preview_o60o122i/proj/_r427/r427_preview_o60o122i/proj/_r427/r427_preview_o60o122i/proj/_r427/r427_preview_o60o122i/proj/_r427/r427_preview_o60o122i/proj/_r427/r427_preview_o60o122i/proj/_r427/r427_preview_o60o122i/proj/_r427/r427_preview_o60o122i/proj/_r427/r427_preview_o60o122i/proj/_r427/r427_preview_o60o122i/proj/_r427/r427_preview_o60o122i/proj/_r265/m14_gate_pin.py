import hashlib, os, time, csv, io, re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r265_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst,sha(b),b

LES=os.path.join(ROOT,'_r160','facts_floors.py')
GA=os.path.join(ROOT,'_r161','gate_runner.py')
CK=os.path.join(TIER,'check_disc.py')
CURMD=os.path.join(TIER,'FACT_INDEX_CURRENT.md')
LED=os.path.join(TIER,'R17_R131_FACTINDEX_V631','FACT_INDEX.tsv')

ledb=open(LED,'rb').read()
LED_SHA=sha(ledb); LED_BYTES=len(ledb)
rows=list(csv.reader(io.StringIO(ledb.decode()),delimiter='\t'))
d={r[0]:r for r in rows[1:]}
F58=d['F58']
S=len(F58[1].encode()); L=len(F58[4].encode()); E=len(F58[3].encode())
print('V631 sha=%s bytes=%d rows=%d S=%d L=%d E=%d'%(LED_SHA,LED_BYTES,len(rows)-1,S,L,E))
assert len(rows)==63 and ledb.count(b'\r')==0

# ---- 1) facts_floors.py ----
bk,o,b=backup(LES,'v631')
txt=b.decode()
def sub1(pat,rep,label):
    global txt
    n=len(re.findall(pat,txt))
    assert n==1, '%s matched %d'%(label,n)
    txt=re.sub(pat,rep,txt,count=1)
sub1(r"EXPECT_CUR = os\.path\.join\(TIER, 'R17_R131_FACTINDEX_V630', 'FACT_INDEX\.tsv'\)",
     "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V631', 'FACT_INDEX.tsv')",'EXPECT_CUR')
sub1(r"CUR_SHA256 = '[0-9a-f]{64}'", "CUR_SHA256 = '%s'"%LED_SHA,'CUR_SHA256')
sub1(r"TOTAL_BYTES = \d+", "TOTAL_BYTES = %d"%LED_BYTES,'TOTAL_BYTES')
sub1(r"    'F58': \(22637, 7615\),", "    'F58': (%d, %d),"%(S,L),'FLOORS.F58')
sub1(r"    'F58': 1724,", "    'F58': %d,"%E,'EVIDB.F58')
sub1(r"ITEMS = 399", "ITEMS = 412",'ITEMS')
sub1(r"UNIQ = 289", "UNIQ = 302",'UNIQ')
# EVID['F58'] must equal the new ledger row exactly
cur=[x.replace('\\','/').strip() for x in F58[3].split(';') if x.strip()]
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
cur=[strip_note(x) for x in cur]
m=re.search(r"(    'F58': \[)([^\]]*)(\],)", txt)
assert m, 'EVID F58 line not found'
newline="    'F58': ["+', '.join("'%s'"%x for x in cur)+"],"
txt=txt[:m.start()]+newline+txt[m.end():]
open(LES,'w').write(txt)
b2=open(LES,'rb').read(); assert b2==txt.encode()
print('OK facts_floors.py patched  old %s -> new %s'%(o[:12],sha(b2)[:12]))

# ---- 2) compute MASTER with the module itself ----
def run_master():
    g={'__file__':LES,'__name__':'ff'}
    src=open(LES).read(); head=src.split("print('--- facts_floors.py")[0]
    import sys
    old_argv=sys.argv; sys.argv=['ff']
    try: exec(compile(head,'ff','exec'),g)
    finally: sys.argv=old_argv
    return g
g=run_master()
def canon_g(x): return '\n'.join("    '%s': '%s',"%(k,x[k]) for k in sorted(x))
def canon_f(x): return '\n'.join("    '%s': (%d, %d),"%(k,x[k][0],x[k][1]) for k in sorted(x))
def canon_e(x): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%y for y in x[k])) for k in sorted(x))
def canon_eb(x): return '\n'.join("    '%s': %d,"%(k,x[k]) for k in sorted(x))
def canon_l(x): return '\n'.join("    '%s': %d,"%(k,x[k]) for k in sorted(x))
M=hashlib.sha256(('\n'.join([LED_SHA,str(LED_BYTES),canon_g(g['GRADES']),canon_f(g['FLOORS']),canon_e(g['EVID']),
   canon_eb(g['EVIDB']),canon_l(g['LOST']),str(412),str(302),str(g['LOST_ITEMS']),str(g['LOST_UNIQ'])])).encode()).hexdigest()
txt=open(LES).read()
txt2=re.sub(r"MASTER_SHA256 = '[0-9a-f]{64}'", "MASTER_SHA256 = '%s'"%M, txt, count=1)
assert txt2!=txt
open(LES,'w').write(txt2)
print('OK facts_floors MASTER -> %s'%M)

# ---- 3) check_disc C16_FLOORS + sha ----
sec311=6833
floor311=sec311//2
bk2,o2,b2=backup(CK,'c16_311')
t=b2.decode()
m=re.search(r"(C16_FLOORS = \{\n)(.*?)(\n\})", t, re.S)
assert m
body=m.group(2)
assert '    311:' not in body
newbody=body+'\n    311: %d,'%floor311
t=t[:m.start(2)]+newbody+t[m.end(2):]
# recompute sha over normalized table
fl={}
for mm in re.finditer(r"^    (\d+): (\d+),$", newbody, re.M):
    fl[int(mm.group(1))]=int(mm.group(2))
norm='\n'.join('%d:%d'%(k,fl[k]) for k in sorted(fl))
newsha=hashlib.sha256(norm.encode()).hexdigest()
t=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'", "C16_FLOORS_SHA256 = '%s'"%newsha, t, count=1)
open(CK,'w').write(t)
print('OK check_disc C16_FLOORS += 311:%d (%d sections) new sha %s (was %s)'%(floor311,len(fl),newsha[:12], '2117ab89d808'[:12]))

# ---- 4) gate_runner LEDGER V630 -> V631 ----
bk3,o3,b3=backup(GA,'v631')
t3=b3.decode()
assert t3.count("R17_R131_FACTINDEX_V630")==1, t3.count("R17_R131_FACTINDEX_V630")
t3=t3.replace("R17_R131_FACTINDEX_V630","R17_R131_FACTINDEX_V631")
open(GA,'w').write(t3)
print('OK gate_runner LEDGER -> V631')

# ---- 5) FACT_INDEX_CURRENT.md ----
bk4,o4,b4=backup(CURMD,'v631')
t4=b4.decode()
reps=[(r'\| 版本目录 \| R17_R131_FACTINDEX_V630 \|','| 版本目录 | R17_R131_FACTINDEX_V631 |'),
      (r'R17_R131_FACTINDEX_V630/FACT_INDEX\.tsv','R17_R131_FACTINDEX_V631/FACT_INDEX.tsv'),
      (r'\| sha256 \| f2b4ec4e[0-9a-f]{56} \|','| sha256 | %s |'%LED_SHA),
      (r'\| 字节数 \| 432925 \|','| 字节数 | %d |'%LED_BYTES)]
for p,r in reps:
    t4n=re.sub(p,r,t4)
    assert t4n!=t4, p
    t4=t4n
open(CURMD,'w').write(t4)
print('OK FACT_INDEX_CURRENT.md pointer -> V631 %s %d B'%(LED_SHA[:12],LED_BYTES))
