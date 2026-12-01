import hashlib,os,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
T={'common':BASE+'lead/next_re_20261117_r14/R14_COMMON.md',
   'goal':BASE+'lead/GOAL_THREE_TARGETS_20261018.md',
   'lock':BASE+'lead/LEAD_LOCK',
   'board':BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'}
EXP_SHA={'common':'a13eb5a28732a45b73d71af94b42d10f1033d5280671ac16ffbcaa84d8d4cc46',
 'goal':'f12158a1a429fc7af4b914f06aa5ea1db1bcd5d9da5493a623da2c3952f524bb',
 'lock':'14cca9e6c14e05e29746b6af25afad02905d39bcae2168a2a72e646addad3d75',
 'board':'d5d6ac216aada97a69ccd79cc02bfe4ddb65686fb17134754e8fa5e994743963'}
EXP_CR={'common':1081,'goal':337,'lock':137,'board':0}
sec=eval(open(BASE+'_r281/_sections.py').read())
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d else ""),flush=True)
for k,p in T.items():
    data=open(p,'rb').read()
    sha=hashlib.sha256(data).hexdigest()
    cr=data.count(b'\r')
    chk(f"W01 {k} old sha matches",sha==EXP_SHA[k],sha[:16])
    chk(f"W02 {k} old CR=={EXP_CR[k]}",cr==EXP_CR[k],cr)
    bak=BASE+f'R17_LEAD_BASELINE/{os.path.basename(p)}.r281_{time.strftime("%H%M%S")}.bak'
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(data)
    chk(f"W03 {k} backup created {os.path.basename(bak)}",os.path.getsize(bak)==len(data),os.path.getsize(bak))
    add=sec[k].encode('utf8')
    with open(p,'ab') as f: f.write(add)
    nd=open(p,'rb').read()
    chk(f"W04 {k} grew by exactly the section",len(nd)==len(data)+len(add),(len(data),len(nd)))
    chk(f"W05 {k} CR preserved",nd.count(b'\r')==EXP_CR[k],nd.count(b'\r'))
    chk(f"W06 {k} new tail is the section",nd.endswith(add),'')
f=sum(1 for n,c in res if not c)
print(f"\nTOTAL {len(res)} PASS {len(res)-f} FAIL {f}")
sys.exit(0 if f==0 else 1)
