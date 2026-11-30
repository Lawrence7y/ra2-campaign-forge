import re,struct
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t(.*)$')
recs=[]
for i,l in enumerate(lines):
    m=pat.match(l)
    if m: recs.append((int(m.group(1),16),m.group(2).strip(),i+1))
START,END=0x40ad60,0x40b400
sel=[r for r in recs if START<=r[0]<END]
IMM=re.compile(r'0x([0-9a-f]+)')
def slots_in(o):
    out=[]
    for m in IMM.finditer(o):
        v=int(m.group(1),16)
        if 0x800000<=v<0x900000: out.append(v)
    return out
# delimit functions on ret, but treat nop runs and jmp-ret tails separately
funcs=[];cur=None
for va,txt,ln in sel:
    mn=txt.split()[0]
    if cur is None: cur={'va':va,'ins':[]}
    cur['ins'].append((va,mn,txt,ln))
    if mn.startswith('ret'):
        funcs.append(cur);cur=None
if cur: funcs.append(cur)
print("ret-delimited blocks: %d (note: nop padding between ctor entries splits blocks)"%len(funcs))
# Merge: real functions start at ctor entry VA or after ret; report per ctor entry scope
CTOR=[0x40ad60,0x40ad90,0x40adc0,0x40ade0,0x40ae00,0x40ae20,0x40ae40,0x40ae60,0x40aea0,0x40aed0,0x40af00,0x40af30,0x40af40,0x40af60,0x40af80,0x40afa0,0x40b350,0x40b380,0x40b3a0,0x40b3c0]
addr2i={r[0]:k for k,r in enumerate(sel)}
hdr=re.compile(r'^\S+:')
res=[]
for ci,start in enumerate(CTOR):
    nxt=CTOR[ci+1] if ci+1<len(CTOR) else 0x40b400
    body=[r for r in sel if start<=r[0]<nxt]
    W=[];R=[];C=[]
    for va,txt,ln in body:
        mn,txt=txt.split()[0],txt
        parts=txt.split(None,1)
        ops=parts[1] if len(parts)>1 else ''
        sl=slots_in(ops)
        if mn.startswith('fst') or mn.startswith('mov'):
            first=ops.split(',')[0]
            for v in sl:
                (W if ('0x%x'%v) in first and '(%' not in first else R).append(v)
        else: R+=sl
        if mn in ('call','jmp'):
            for v in slots_in(ops): C.append((mn,v))
    res.append((start,body[-1][0],sorted(set(W)),sorted(set(R)),C,len(body)))
print("\nstart     end       nins writes                   reads                   calls")
for start,end,W,R,C,n in res:
    print("%08x %08x %4d W=%-22s R=%-22s C=%s"%(start,end,n,
        ",".join("%x"%x for x in W) or "-", ",".join("%x"%x for x in R) or "-",
        ",".join("%s:%x"%(m,v) for m,v in C) or "-"))
tot=set()
for start,end,W,R,C,n in res: tot|=set(W)
print("\ndistinct write slots across cluster: %d"%len(tot))
for k in sorted(tot): print("  %#010x"%k)
