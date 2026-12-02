import os,hashlib,re,subprocess
BASE='R17_LEAD_BASELINE'
NEWDIR='R17_R131_FACTINDEX_V650'; OLDDIR='R17_R131_FACTINDEX_V649'
OLD_SHA='8570ceabab1b8e4caae1d8a47df1191df70d4461671b60f4dd23be4592835dff'
OLD_BYTES='545542'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
ND='lead/next_re_20261117_r14/'+NEWDIR+'/FACT_INDEX.tsv'
NSHA=sha(ND); NBYTES=str(os.path.getsize(ND))
print("new FACT_INDEX: %s %s"%(NSHA,NBYTES))
p='lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'FACT_INDEX_CURRENT.md.r292_pointer.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8')
print("  替换计数 dir=%d sha=%d bytes=%d"%(t.count(OLDDIR),t.count(OLD_SHA),t.count(OLD_BYTES)))
t=t.replace(OLDDIR,NEWDIR).replace(OLD_SHA,NSHA).replace(OLD_BYTES,NBYTES)
open(p,'wb').write(t.encode('utf-8'))
back=open(p,'rb').read()
assert back.count(NEWDIR.encode())>=2 and back.count(b"\r")==0
print("  FACT_INDEX_CURRENT.md %s -> %s  (%d B)"%(old[:8],sha(p)[:8],len(back)))
print("\n=== 重算 facts_floors D9 ===")
r=subprocess.run(['python3','_r160/facts_floors.py'],capture_output=True,text=True)
for l in r.stdout.split('\n'):
    if 'D9 master' in l or 'D10 pointer' in l or 'D8 total' in l: print("  "+l)
newmaster=None
for l in r.stdout.split('\n'):
    m=re.search(r'D9 master pin: (\w{64})',l)
    if m: newmaster=m.group(1)
print("  exit=%d recomputed_master=%s"%(r.returncode,newmaster))
open('/tmp/r292_master.txt','w').write(newmaster or '')
