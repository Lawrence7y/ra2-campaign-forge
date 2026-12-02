import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
vas=[v for v,b,t in ins]
def dump(va,n,label=''):
    k=bisect.bisect_left(vas,va); print("--- %s %08x ---"%(label,vas[k]))
    for j in range(n): print("%08x %s"%(ins[k+j][0],ins[k+j][2]))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
dump(0x5452c3,20,'loop cmp 0xaa1070')
dump(0x56c4c0,14,'loop cmp 0xabd458')
dump(0x596460,14,'loop cmp 0xabe368')
d=p.sections[2]; rawend=base+d.VirtualAddress+d.SizeOfRawData
print(".data raw-end %08x vsize-end %08x slots %08x..%08x all-uninit:%s"%(
 rawend, base+d.VirtualAddress+d.Misc_VirtualSize,min(S),max(S),all(x>=rawend for x in S)))
for a in (0x87e28c,0x87e284,0xb78124,0xb7811c):
    w=[]
    for i,(v,b,t) in enumerate(ins):
        ts=t.strip()
        if 'ds:0x%x'%a not in ts: continue
        if ts.startswith(('fstp','fst')) or (ts.startswith('mov') and ts.split(None,1)[1].startswith('ds:')): w.append('%08x'%v)
    print("non-slot %08x writes: %d %s"%(a,len(w),w[:3]))
raw=open('ra2bench/gamemd.exe','rb').read()
print("pi/180 exact %d ; 0.0174532925199433 %d ; 1/360 %d"%(raw.count(struct.pack('<d',0.017453292519943295)),raw.count(struct.pack('<d',0.0174532925199433)),raw.count(struct.pack('<d',1/360))))
cnt=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('mov') and re.match(r'mov\s+ds:0x',ts):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in kinds: cnt[a]+=1
print("W slots with exactly 1 mov-ds write: %d/252"%sum(1 for a in M['W'] if cnt[a]==1))
dump(0x4cad50,12,'tan wrapper')
dump(0x4cade0,12,'atan wrapper')
