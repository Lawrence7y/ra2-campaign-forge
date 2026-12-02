import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
def dump(va,n,label=''):
    i=va2i[va]; print("--- %s %08x ---"%(label,va))
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
dump(0x5452c0,20,'loop cmp 0xaa1070')
dump(0x56c4c0,14,'loop cmp 0xabd458')
print("=== BSS ===")
d=p.sections[2]
print(".data raw end %08x ; vsize end %08x ; slots %08x..%08x ; all uninitialized:%s"%(
 base+d.VirtualAddress+d.SizeOfRawData, base+d.VirtualAddress+d.Misc_VirtualSize, min(S),max(S),
 all(x>=base+d.VirtualAddress+d.SizeOfRawData for x in S)))
print("=== negatives ===")
for a in (0x87e28c,0x87e284,0xb78124,0xb7811c):
    w=[]
    for i,(v,b,t) in enumerate(ins):
        ts=t.strip()
        if 'ds:0x%x'%a not in ts: continue
        if ts.startswith(('fstp','fst')) or (ts.startswith('mov') and ts.split(None,1)[1].startswith('ds:')): w.append('%08x'%v)
    print("  non-slot %08x write sites: %d %s"%(a,len(w),w[:3]))
raw=open('ra2bench/gamemd.exe','rb').read()
print("  pi/180 exact copies:",raw.count(struct.pack('<d',0.017453292519943295)))
print("  near-miss 0.0174532925199433:",raw.count(struct.pack('<d',0.0174532925199433)))
print("  1/360 copies:",raw.count(struct.pack('<d',1.0/360)))
wc=sum(1 for a in M['W'] for i,(v,b,t) in enumerate(ins) if False)
cnt=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('mov') and re.match(r'mov\s+ds:0x',ts):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in kinds: cnt[a]+=1
print("  W slots with exactly 1 'mov ds:,eax' write:",sum(1 for a in M['W'] if cnt[a]==1),"/252")
dump(0x4cad50,12,'4cad50 tan wrapper')
dump(0x4cade0,12,'4cade0 atan wrapper')
