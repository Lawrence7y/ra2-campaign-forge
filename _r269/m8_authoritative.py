import re,struct,json
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t(.*)$')
recs=[]
for i,l in enumerate(lines):
    m=pat.match(l)
    if m: recs.append((int(m.group(1),16),m.group(2).strip()))
addr2i={r[0]:k for k,r in enumerate(recs)}
IMM=re.compile(r'\$?0x([0-9a-f]+)')
def slots_in(o):
    out=[]
    for m in IMM.finditer(o):
        v=int(m.group(1),16)
        if 0x800000<=v<0x900000: out.append((v,'$' in o[max(0,m.start()-1):m.start()+1]))
    return out
CTOR=[0x40ad60,0x40ad90,0x40adc0,0x40ade0,0x40ae00,0x40ae20,0x40ae40,0x40ae60,0x40aea0,0x40aed0,0x40af00,0x40af30,0x40af40,0x40af60,0x40af80,0x40afa0,0x40b350,0x40b380,0x40b3a0,0x40b3c0]
print("== authoritative: AT&T last-operand-is-destination; $imm = address-taken (NOT a write) ==")
rows=[]
for start in CTOR:
    k=addr2i[start]; body=[]
    for j in range(k,len(recs)):
        va,txt=recs[j]; body.append((va,txt))
        if txt.split()[0].startswith('ret'): break
    W=set();R=set();ADDR=set();C=[]
    for va,txt in body:
        p=txt.split(None,1); mn=p[0]; ops=p[1] if len(p)>1 else ''
        sl=[v for v,_ in slots_in(ops)]
        if not sl:
            if mn in ('call','jmp'):
                for m in IMM.finditer(ops):
                    v=int(m.group(1),16)
                    if 0x401000<=v<0x7e1000: C.append((mn,v))
            continue
        for v,isdollar in slots_in(ops):
            if isdollar: ADDR.add(v); continue
            if mn.startswith('fst'):
                W.add(v)
            elif mn.startswith('mov') or mn.startswith('add') or mn.startswith('sub'):
                dst=ops.split(',')[-1].strip()
                if dst.startswith('0x') or '(%' in dst and dst.startswith('0x'):
                    if ('0x%x'%v) in dst: W.add(v)
                    else: R.add(v)
                else: R.add(v)
            elif mn in ('call','jmp'):
                C.append((mn,v))
            else: R.add(v)
    rows.append(dict(entry=start,end=body[-1][0],n=len(body),W=sorted(W),R=sorted(R),ADDR=sorted(ADDR),C=C))
for r in rows:
    print("%08x-%08x n=%-3d W=%-20s R=%-30s ADDR=%-14s C=%s"%(r['entry'],r['end'],r['n'],
      ",".join("%x"%x for x in r['W']) or "-", ",".join("%x"%x for x in r['R']) or "-",
      ",".join("%x"%x for x in r['ADDR']) or "-", ",".join("%s:%x"%(m,v) for m,v in r['C']) or "-"))
json.dump(rows,open('_r269/m8_rows.json','w'),indent=1)
allW=sorted({x for r in rows for x in r['W']})
print("\ndistinct WRITE slots: %d -> %s"%(len(allW),",".join("%x"%x for x in allW)))
print("distinct ADDR-taken slots: %s"%sorted({x for r in rows for x in r['ADDR']}))
