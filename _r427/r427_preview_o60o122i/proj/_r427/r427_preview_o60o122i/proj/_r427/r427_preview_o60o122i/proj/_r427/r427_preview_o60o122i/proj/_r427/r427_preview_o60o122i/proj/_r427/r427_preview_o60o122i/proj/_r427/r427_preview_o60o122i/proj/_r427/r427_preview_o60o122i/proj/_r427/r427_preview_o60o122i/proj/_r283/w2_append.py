import hashlib,os,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
T={'common':BASE+'lead/next_re_20261117_r14/R14_COMMON.md',
   'goal':BASE+'lead/GOAL_THREE_TARGETS_20261018.md',
   'lock':BASE+'lead/LEAD_LOCK',
   'board':BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'}
EXP_CR={'common':1081,'goal':337,'lock':137,'board':0}
exec(open(BASE+'_r283/_sections.py').read())
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
os.makedirs(BASE+'R17_LEAD_BASELINE',exist_ok=True)
ts=time.strftime("%H%M%S")
for k,p in T.items():
    data=open(p,'rb').read()
    chk(f"W01 {k} CR=={EXP_CR[k]} pre", data.count(b'\r')==EXP_CR[k], data.count(b'\r'))
    print(f"   {k} pre sha={hashlib.sha256(data).hexdigest()[:16]} bytes={len(data)} lines={data.count(chr(10).encode())}")
    bak=BASE+f'R17_LEAD_BASELINE/{os.path.basename(p)}.r283w_{ts}.bak'
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(data)
    chk(f"W02 {k} backup wx {os.path.basename(bak)}", os.path.getsize(bak)==len(data), os.path.getsize(bak))
    add=S[k].encode('utf8')
    chk(f"W03 {k} section has no CR and no backtick", b'\r' not in add and b'`' not in add, (add.count(b'\r'),add.count(b'`')))
    with open(p,'ab') as f: f.write(add)
    nd=open(p,'rb').read()
    chk(f"W04 {k} grew exactly", len(nd)==len(data)+len(add), (len(data),len(nd)))
    chk(f"W05 {k} CR preserved", nd.count(b'\r')==EXP_CR[k], nd.count(b'\r'))
    chk(f"W06 {k} tail == section (readback)", nd.endswith(add), '')
    print(f"   {k} post sha={hashlib.sha256(nd).hexdigest()[:16]} bytes={len(nd)} lines={nd.count(chr(10).encode())}")
b=open(T['board'],'rb').read()
chk("W07 board lines <= 300", b.count(b'\n')<=300, b.count(b'\n'))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
sys.exit(0 if f==0 else 1)
