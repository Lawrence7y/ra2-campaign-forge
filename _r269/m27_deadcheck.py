import re,struct
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-f]{6,8}):\t(.*)$')
ins=[(int(m.group(1),16),m.group(2).strip()) for l in lines for m in [pat.match(l)] if m]
print("total instructions parsed: %d"%len(ins))
SLOTS=[0x87f538,0x87f53c,0x87f540,0x87f544,0x87f548,0x87f54a,0x87f550,0x87f558,0x87f560,0x87f568,0x87f56c,0x87f570,0x87f578,0x87f580,0x87f588,0x87f590,0x87f594,0x87f598,0x87f59c,0x87f5a0,0x87f5a8,0x87f5c0,0x87f5c8,0x87f628,0x87f630,0x87f648]
CL_LO,CL_HI=0x40ad60,0x40b500   # widened well past 0x40b400 to include the B-group tail card A found
print("\n== widening the cluster window to %#x..%#x (card A's B-group tail included) =="%(CL_LO,CL_HI))
tot_out=0
for va in SLOTS:
    a='0x%x'%va
    site=[x for x,o in ins if a in o]
    out=[x for x in site if not (CL_LO<=x<CL_HI)]
    tot_out+=len(out)
    if out: print("  %#010x OUTSIDE sites: %s"%(va,[hex(x) for x in out]))
print("  total off-cluster sites across 26 slots: %d"%tot_out)
print("\n== is 0x87f538.. really contiguous 'one module' or several? group by write function ==")
groups={}
for va in SLOTS:
    a='0x%x'%va
    for x,o in ins:
        if a in o and (o.split(',')[-1].strip()==a):
            groups.setdefault(x,[]).append(va)
for x in sorted(groups): print("  writer %x -> %s"%(x,[hex(v) for v in groups[x]]))
print("\n== decisive: are these slots read by ANY code outside the init functions? ==")
read_out=[]
for va in SLOTS:
    a='0x%x'%va
    for x,o in ins:
        if a in o:
            dst=o.split(',')[-1].strip()
            isread = not (dst==a)
            if isread and not (CL_LO<=x<CL_HI): read_out.append((va,x))
print("  off-cluster READ sites: %d %s"%(len(read_out),[ (hex(a),hex(x)) for a,x in read_out]))
