import os,hashlib,re,subprocess
BASE='R17_LEAD_BASELINE'
OLD='R17_R131_FACTINDEX_V652'; NEW='R17_R131_FACTINDEX_V653'
OLDSHA='a4a371906631253faedc2cac9879afc7283d21bad500f23932854c295a077c2c'
OLDB='556658'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
ND='lead/next_re_20261117_r14/'+NEW+'/FACT_INDEX.tsv'
NSHA=sha(ND); NB=str(os.path.getsize(ND))
print("V653: %s %s"%(NSHA,NB))
def patch(path,rules,tag):
    src=open(path,'rb').read(); old=sha(path); assert src.count(b'\r')==0
    b=os.path.join(BASE,os.path.basename(path)+'.r293c_'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    t=src.decode('utf-8')
    for pat,rep,cnt in rules:
        n=len(re.findall(pat,t,re.M)); assert n==cnt,"%s %r %d!=%d"%(path,pat,n,cnt)
        t=re.sub(pat,rep,t,flags=re.M)
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read(); assert back.count(b'\r')==0
    print("  %-28s %s -> %s %d B"%(os.path.basename(path),old[:8],sha(path)[:8],len(back)))
patch('_r160/facts_floors.py',[(re.escape(OLD),NEW,1),(re.escape(OLDSHA),NSHA,1),(r'^TOTAL_BYTES = '+OLDB+r'$','TOTAL_BYTES = '+NB,1)],'floors')
patch('_r161/gate_runner.py',[(re.escape(OLD),NEW,1)],'runner')
p='lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'FACT_INDEX_CURRENT.md.r293c_pointer.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
t=src.decode('utf-8')
assert t.count(OLD)==2 and t.count(OLDSHA)==1 and t.count(OLDB)==1,(t.count(OLD),t.count(OLDSHA),t.count(OLDB))
t=t.replace(OLD,NEW).replace(OLDSHA,NSHA).replace(OLDB,NB)
open(p,'wb').write(t.encode('utf-8'))
print("  %-28s %s -> %s"%('FACT_INDEX_CURRENT.md',old[:8],sha(p)[:8]))
r=subprocess.run(['python3','_r160/facts_floors.py'],capture_output=True,text=True)
master=None
for l in r.stdout.split('\n'):
    if 'D0 ' in l or 'D9 master' in l or 'D10 pointer sha' in l: print("  "+l)
    m=re.search(r'D9 master pin: (\w{64})',l)
    if m: master=m.group(1)
print("  facts_floors exit=%d"%r.returncode)
open('/tmp/r293_master2.txt','w').write(master or '')
