import os,hashlib,re
BASE='R17_LEAD_BASELINE'; TS='20261202T073000'
NEWDIR='R17_R131_FACTINDEX_V650'; OLDDIR='R17_R131_FACTINDEX_V649'
OLD_SHA='8570ceabab1b8e4caae1d8a47df1191df70d4461671b60f4dd23be4592835dff'
OLD_BYTES='545542'
ND='lead/next_re_20261117_r14/'+NEWDIR+'/FACT_INDEX.tsv'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
NSHA=sha(ND); NBYTES=str(os.path.getsize(ND))
print("new FACT_INDEX: %s %s"%(NSHA,NBYTES))
def patch(path, rules, tag):
    src=open(path,'rb').read(); assert src.count(b'\r')==0, path
    old=sha(path)
    b=os.path.join(BASE, os.path.basename(path)+'.r292_'+tag+'.bak')
    fd=os.open(b, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    t=src.decode('utf-8')
    for pat,rep,cnt in rules:
        n=len(re.findall(pat,t,re.M))
        assert n==cnt, "%s %r got %d want %d"%(path,pat,n,cnt)
        t=re.sub(pat,rep,t,flags=re.M)
    nb=t.encode('utf-8')
    open(path,'wb').write(nb)
    back=open(path,'rb').read()
    assert back==nb and back.count(b'\r')==0
    print("  %-40s %s -> %s  %d B cr=%d"%(os.path.basename(path),old[:8],sha(path)[:8],len(nb),back.count(b'\r')))
    return b
patch('_r160/facts_floors.py',[
  (re.escape(OLDDIR), NEWDIR, 1),
  (re.escape(OLD_SHA), NSHA, 1),
  (r'^TOTAL_BYTES = '+OLD_BYTES+r'$', 'TOTAL_BYTES = '+NBYTES, 1),
],'factsfloors')
patch('_r161/gate_runner.py',[(re.escape(OLDDIR), NEWDIR, 1)],'gaterunner')
patch('lead/next_re_20261117_r14/check_disc.py',[
  (re.escape(OLDDIR), NEWDIR, 1),
  (re.escape(OLD_SHA), NSHA, 1),
  (r'^TOTAL_BYTES = '+OLD_BYTES+r'$', 'TOTAL_BYTES = '+NBYTES, 1),
],'checkdisc')
p='lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
src=open(p,'rb').read(); old=sha(p)
b=os.path.join(BASE,'FACT_INDEX_CURRENT.md.r292_pointer.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
t=src.decode('utf-8')
t=t.replace(OLDDIR,NEWDIR).replace(OLD_SHA,NSHA).replace(OLD_BYTES,NBYTES)
open(p,'wb').write(t.encode('utf-8'))
print("  %-40s %s -> %s cr=%d"%('FACT_INDEX_CURRENT.md',old[:8],sha(p)[:8],open(p,'rb').read().count(b'\r')))
print("\nSTEP2: 重算 MASTER_SHA256")
import subprocess
r=subprocess.run(['python3','_r160/facts_floors.py'],capture_output=True,text=True)
for l in r.stdout.split('\n'):
    if 'D9 master' in l or 'D10 pointer' in l: print("  "+l)
print("exit=%d"%r.returncode)
