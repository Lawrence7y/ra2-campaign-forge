import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("=== a. remaining sentinel loops ===")
dump(0x5452b0,22,'5452b0 (cmp 0xaa1070)')
dump(0x56c4b0,16,'56c4b0 (cmp 0xabd458)')
print("=== b. BSS check: .data raw end vs slot range ===")
dat=p.sections[2]
rawend=base+dat.VirtualAddress+dat.SizeOfRawData; vaend=base+dat.VirtualAddress+dat.Misc_VirtualSize
print(".data raw-backed ends at %08x ; virtual ends %08x ; slots min %08x max %08x"%(rawend,vaend,min(S),max(S)))
print("all slots in uninitialized tail (>=rawend):",all(x>=rawend for x in S))
print("=== c. negatives ===")
for a in (0x87e28c,0x87e284,0xb78124,0xb7811c):
    w=[('%08x'%v) for i,(v,b,t) in enumerate(ins) if t.strip().startswith(('fstp','mov')) and 'ds:0x%x'%a in t.strip() and (t.strip().startswith('fstp') or t.strip().split(None,1)[1].startswith('ds:'))]
    print("  non-slot %08x write sites in .text: %d %s"%(a,len(w),w[:3]))
raw=open('ra2bench/gamemd.exe','rb').read()
print("  pi/180 near-miss (0.0174532925199433) copies:",raw.count(struct.pack('<d',0.0174532925199433)))
print("  pi/180 exact copies:",raw.count(struct.pack('<d',0.017453292519943295)))
print("  1/360 = 0.002777777777777778 copies:",raw.count(struct.pack('<d',1.0/360)))
print("=== d. W writer count per record (should be 252, one each) ===")
wc=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('mov') and re.match(r'mov\s+ds:0x',ts):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in kinds and kinds[a]=='W': wc[a]+=1
print("  W slots with exactly 1 'mov ds:' write:",sum(1 for a in M['W'] if wc[a]==1),"/252")
print("=== e. atan wrapper body (0x4cade0) and tan wrapper (0x4cad50) heads ===")
dump(0x4cad50,14,'4cad50 tan wrapper')
dump(0x4cade0,14,'4cade0 atan wrapper')
