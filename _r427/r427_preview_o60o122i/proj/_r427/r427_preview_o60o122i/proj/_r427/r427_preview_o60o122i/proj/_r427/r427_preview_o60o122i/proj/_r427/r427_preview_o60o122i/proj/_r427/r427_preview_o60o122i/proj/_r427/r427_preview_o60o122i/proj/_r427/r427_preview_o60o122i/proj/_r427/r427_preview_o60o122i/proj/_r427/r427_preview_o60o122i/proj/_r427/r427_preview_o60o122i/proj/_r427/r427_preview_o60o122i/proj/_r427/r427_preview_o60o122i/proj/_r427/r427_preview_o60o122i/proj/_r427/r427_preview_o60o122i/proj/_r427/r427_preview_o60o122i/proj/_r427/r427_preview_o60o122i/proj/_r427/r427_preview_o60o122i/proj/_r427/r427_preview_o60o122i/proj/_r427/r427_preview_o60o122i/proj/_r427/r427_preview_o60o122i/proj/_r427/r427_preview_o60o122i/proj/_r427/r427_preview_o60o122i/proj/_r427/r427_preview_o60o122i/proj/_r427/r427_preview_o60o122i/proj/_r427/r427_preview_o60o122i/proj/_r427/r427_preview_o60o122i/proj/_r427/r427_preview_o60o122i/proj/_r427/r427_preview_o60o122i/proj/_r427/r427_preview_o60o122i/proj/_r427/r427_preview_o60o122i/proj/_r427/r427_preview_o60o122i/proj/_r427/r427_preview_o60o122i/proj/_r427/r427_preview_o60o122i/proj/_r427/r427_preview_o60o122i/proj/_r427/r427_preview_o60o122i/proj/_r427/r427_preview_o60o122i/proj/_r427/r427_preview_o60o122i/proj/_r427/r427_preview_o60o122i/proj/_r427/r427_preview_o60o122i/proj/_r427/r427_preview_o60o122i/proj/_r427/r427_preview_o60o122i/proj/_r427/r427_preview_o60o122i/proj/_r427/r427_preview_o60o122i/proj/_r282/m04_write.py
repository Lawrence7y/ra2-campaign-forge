import hashlib,os,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
T={'common':BASE+'lead/next_re_20261117_r14/R14_COMMON.md',
   'goal':BASE+'lead/GOAL_THREE_TARGETS_20261018.md',
   'lock':BASE+'lead/LEAD_LOCK',
   'board':BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'}
EXP_SHA={'common':'59d52046386719ba','goal':'39f261dfad5c0c80','lock':'a3130b8339814dab','board':'720e57524d17e1e7'}
EXP_CR={'common':1081,'goal':337,'lock':137,'board':0}
sec=eval(open(BASE+'_r282/_sections.py').read())
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
os.makedirs(BASE+'R17_LEAD_BASELINE',exist_ok=True)
for k,p in T.items():
    data=open(p,'rb').read()
    sha=hashlib.sha256(data).hexdigest()
    cr=data.count(b'\r')
    chk(f"W01 {k} old sha prefix",sha[:16]==EXP_SHA[k],sha[:16])
    chk(f"W02 {k} old CR=={EXP_CR[k]}",cr==EXP_CR[k],cr)
    bak=BASE+f'R17_LEAD_BASELINE/{os.path.basename(p)}.r282_{time.strftime("%H%M%S")}.bak'
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(data)
    chk(f"W03 {k} backup wx-only {os.path.basename(bak)}",os.path.getsize(bak)==len(data),os.path.getsize(bak))
    add=sec[k].encode('utf8')
    with open(p,'ab') as f: f.write(add)
    nd=open(p,'rb').read()
    chk(f"W04 {k} grew by exactly section bytes",len(nd)==len(data)+len(add),(len(data),len(nd)))
    chk(f"W05 {k} CR preserved",nd.count(b'\r')==EXP_CR[k],nd.count(b'\r'))
    chk(f"W06 {k} new tail == section",nd.endswith(add),'')
    chk(f"W07 {k} LF-only in added bytes",add.count(b'\r')==0,'')
f=sum(1 for n,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
sys.exit(0 if f==0 else 1)
