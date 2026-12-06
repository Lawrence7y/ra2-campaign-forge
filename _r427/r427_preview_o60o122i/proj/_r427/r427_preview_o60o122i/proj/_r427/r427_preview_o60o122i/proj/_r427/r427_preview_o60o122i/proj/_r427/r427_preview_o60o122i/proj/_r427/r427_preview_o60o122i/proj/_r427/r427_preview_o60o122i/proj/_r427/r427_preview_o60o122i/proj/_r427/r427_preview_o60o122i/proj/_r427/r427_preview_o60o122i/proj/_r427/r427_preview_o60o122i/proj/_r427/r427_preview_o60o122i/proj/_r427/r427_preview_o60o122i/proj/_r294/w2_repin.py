import os,hashlib,re
BASE='lead/next_re_20261117_r14/R17_LEAD_BASELINE'
OLD='R17_R131_FACTINDEX_V653'; NEW='R17_R131_FACTINDEX_V654'
OLDSHA='af3151f5e0be0c13d4f540bebd82ffa2e27f71faeb65a4cc5e1a59a295ff15f7'
OLDB='560885'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
ND='lead/next_re_20261117_r14/'+NEW+'/FACT_INDEX.tsv'
NSHA=sha(ND); NB=str(os.path.getsize(ND))
print("V654 %s %s"%(NSHA,NB))
def patch(path,rules,tag):
    src=open(path,'rb').read(); old=sha(path); assert src.count(b'\r')==0
    b=os.path.join(BASE,os.path.basename(path)+'.r294_'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    t=src.decode('utf-8')
    for pat,rep,cnt in rules:
        n=len(re.findall(pat,t,re.M)); assert n==cnt,"%s %r %d!=%d"%(path,pat,n,cnt)
        t=re.sub(pat,rep,t,flags=re.M)
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read(); assert back.count(b'\r')==0
    print("  %-24s %s -> %s"%(os.path.basename(path),old[:8],sha(path)[:8]))
patch('_r160/facts_floors.py',[(re.escape(OLD),NEW,1),(re.escape(OLDSHA),NSHA,1),(r'^TOTAL_BYTES = '+OLDB+r'$','TOTAL_BYTES = '+NB,1)],'floors')
patch('_r161/gate_runner.py',[(re.escape(OLD),NEW,1)],'runner')
p='lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'FACT_INDEX_CURRENT.md.r294_pointer.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
t=src.decode('utf-8')
for a,b2 in ((OLD,NEW),(OLDSHA,NSHA),(OLDB,NB)):
    n=t.count(a); assert n>=1,(a,n)
    t=t.replace(a,b2)
assert 'R17_R131_FACTINDEX_V654' in t
open(p,'wb').write(t.encode('utf-8'))
back=open(p,'rb').read(); assert back.count(b'\r')==0
print("  pointer %s -> %s"%(old[:8],sha(p)[:8]))
