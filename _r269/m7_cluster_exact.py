import re
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t(.*)$')
recs=[]
for i,l in enumerate(lines):
    m=pat.match(l)
    if m: recs.append((int(m.group(1),16),m.group(2).strip(),i+1))
addr2i={r[0]:k for k,r in enumerate(recs)}
IMM=re.compile(r'0x([0-9a-f]+)')
def slots_in(o):
    return [int(m.group(1),16) for m in IMM.finditer(o) if 0x800000<=int(m.group(1),16)<0x900000]
CTOR=[0x40ad60,0x40ad90,0x40adc0,0x40ade0,0x40ae00,0x40ae20,0x40ae40,0x40ae60,0x40aea0,0x40aed0,0x40af00,0x40af30,0x40af40,0x40af60,0x40af80,0x40afa0,0x40b350,0x40b380,0x40b3a0,0x40b3c0]
print("== exact per-ctor-entry body (entry..first ret) ==")
covered=set(); rows=[]
for start in CTOR:
    k=addr2i[start]; body=[]
    for j in range(k,len(recs)):
        va,txt,ln=recs[j]; body.append((va,txt,ln))
        if txt.split()[0].startswith('ret'): break
    for va,_,_ in body: covered.add(va)
    W=[];R=[];C=[]
    for va,txt,ln in body:
        p=txt.split(None,1); mn=p[0]; ops=p[1] if len(p)>1 else ''
        sl=slots_in(ops)
        if mn.startswith('fst') or mn.startswith('mov'):
            first=ops.split(',')[0]
            for v in sl:
                (W if ('0x%x'%v) in first and '(%' not in first else R).append(v)
        else: R+=sl
        if mn in ('call','jmp'):
            C+= [(mn,int(m.group(1),16)) for m in IMM.finditer(ops)]
    rows.append((start,body[-1][0],len(body),sorted(set(W)),sorted(set(R)),C))
    print("%08x-%08x n=%-3d W=%-22s R=%-24s C=%s"%(start,body[-1][0],len(body),
        ",".join("%x"%x for x in sorted(set(W))) or "-",
        ",".join("%x"%x for x in sorted(set(R))) or "-",
        ",".join("%s:%x"%(m,v) for m,v in C) or "-"))
inrange=[r for r in recs if 0x40ad60<=r[0]<=0x40b3ff]
nonctor=[r for r in inrange if r[0] not in covered]
print("\ninstrs in range %d ; covered by 20 ctor bodies %d ; NOT covered %d"%(len(inrange),len(covered),len(nonctor)))
# group non-ctor into contiguous blocks
blocks=[];cur=None
for va,txt,ln in nonctor:
    if cur and va==cur[1]: cur[1]=va+1
    else:
        if cur: blocks.append(cur)
        cur=[va,va+1]
if cur: blocks.append(cur)
print("non-ctor blocks (start-end):")
for a,b in blocks: print("  %08x..%08x"%(a,b))
