import re
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-f]{6,8}):\t')
# build instruction list
ins=[]
for l in lines:
    m=pat.match(l)
    if m: ins.append((int(m.group(1),16),l))
addrs=[a for a,_ in ins]
def owner(va):
    k=0
    for j,a in enumerate(addrs):
        if a<=va: k=j
        else: break
    start=k
    while start>0 and not re.search(r'\bret(l)?\s*$',ins[start-1][1]):
        start-=1
    # walk back over nop padding
    while start>0 and re.search(r'\bnop\s*$',ins[start-1][1]): start-=1
    return ins[start][0]
SLOTS=[0x87f538,0x87f53c,0x87f540,0x87f544,0x87f548,0x87f54a,0x87f550,0x87f558,0x87f560,0x87f568,0x87f56c,0x87f570,0x87f578,0x87f580,0x87f588,0x87f590,0x87f594,0x87f598,0x87f59c,0x87f5a0,0x87f5a8,0x87f5c0,0x87f5c8,0x87f628,0x87f630,0x87f648]
print("slot        occ  sites(VA@func)                                            consumers_outside_cluster")
CL=set(range(0x40ad60,0x40b400))
for va in SLOTS:
    a='0x%x'%va
    site=[(x,l.strip()) for x,l in ins if a in l]
    outside=[(x) for x,_ in site if x not in CL]
    print("%#010x  %-4d %-52s %s"%(va,len(site),
        ",".join("%x@%x"%(x,owner(x)) for x,_ in site)[:50] or "-",
        ",".join("%x@%x"%(x,owner(x)) for x in outside) or "-"))
