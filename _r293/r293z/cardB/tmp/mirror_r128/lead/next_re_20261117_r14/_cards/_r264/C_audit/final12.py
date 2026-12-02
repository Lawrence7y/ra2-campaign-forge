import pickle,pefile,struct,re,json,bisect,math
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds); smin,smax=min(S),max(S)
print("=== A. rep stos / bulk-write ranges vs slot span %08x..%08x ==="%(smin,smax))
k=0
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('rep stos'):
        # find nearest preceding edi imm
        edi=None
        for j in range(max(0,i-40),i):
            m=re.match(r'(mov|lea)\s+edi,(0x[0-9a-f]{6,8})$',ins[j][2].strip())
            if m: edi=int(m.group(2),16); ecx=None
        cnt=None
        for j in range(max(0,i-40),i):
            m=re.match(r'mov\s+ecx,(0x[0-9a-f]+)$',ins[j][2].strip())
            if m: cnt=int(m.group(1),16)
        k+=1
        print("  %08x %s prev edi=%s ecx=%s"%(v,ts,('%08x'%edi) if edi else None,cnt))
print("  rep stos count:",k)
print("=== B. callers of 0x7c5ef0 (writer of 0x822d80) ===")
for tgt in (0x7c5ef0,):
    c=[('%08x'%v) for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x%x'%tgt]
    print("  callers of %08x: %d %s"%(tgt,len(c),c[:8]))
print("=== C. sqrt table extent ===")
for start in (0x8650bc,):
    raw=p.get_data(start-base,20000*4)
    r=struct.unpack('<20000I',raw)
    last=None
    for i in range(20000):
        ok = abs((1+r[i]/2**23)-math.sqrt(1+i/8192))<2e-7 if i<8192 else abs((1+r[i]/2**23)-math.sqrt(2*(1+(i-8192)/8192)))<2e-7
        if not ok: last=i; break
    print("  table %08x: first non-matching index=%s (entries=%s bytes=%s) ; after: %s"%(start,last,last,(last or 0)*4,list(struct.unpack('<8I',p.get_data(start-base+ (last or 0)*4,32)))))
print("=== D. tan/atan wrapper constants ===")
for a in (0x7e8970,0x8650b8,0x7e897c,0x7e1748):
    d=p.get_data(a-base,8)
    print("  %08x bytes=%s dbl=%.17g"%(a,d.hex(),struct.unpack('<d',d)[0]))
print("=== E. A/B gen func counts ===")
wr={}
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    ts0=ts.split(None,1); mn=ts0[0]; op=ts0[1] if len(ts0)>1 else ''
    if mn in ('fstp','fst') or (mn.startswith('mov') and op.startswith('ds:')):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',op):
            a=int(m.group(1),16)
            if a in S: wr.setdefault(a,[]).append(v)
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st))
from bisect import bisect_right
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def fof(va): return ins[st[bisect_right(st,va2i[va])-1]][0]
for nm in ('A','B','C','W'):
    fs={fof(wr[a][0]) for a in M[nm]}
    print("  %s: %d slots, %d distinct writer funcs, multi-site slots=%d"%(nm,len(M[nm]),len(fs),sum(1 for a in M[nm] if len(wr[a])>1)))
print("=== F. negatives for item6 (copies count under perturbation) ===")
raw=open('ra2bench/gamemd.exe','rb').read()
for val in (0.017453292519943295,0.017453292519943296,0.03490658503988659):
    print("  %r copies: %d"%(val,raw.count(struct.pack('<d',val))))
