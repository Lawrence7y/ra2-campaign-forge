# R266 m8: 26 个槽消费函数逐个定性（按调用的 helper 归类），验证「成对 = (vol,pan) 两字段」假设
import re,collections,bisect
ASM='_r265/work_A/full_text.asm'
A=[]
for l in open(ASM,errors='replace'):
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1].rstrip()))
SLOT={0x87e73c+4*i:i for i in range(8)}
FS=[];prev=True
for v,mn in A:
    if prev: FS.append(v); prev=False
    if mn.startswith('ret'): prev=True
def fs(v):
    i=bisect.bisect_right(FS,v)-1; return FS[i]
uses=collections.defaultdict(list)
for v,mn in A:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})',mn):
        t=int(m.group(1),16)
        if t in SLOT: uses[fs(v)].append((v,SLOT[t],mn))
print('== 26 slot-consumer functions: helper set + slot set ==')
for f in sorted(uses):
    helpers=set()
    for v,mn in A:
        if f<=v<f+0x600 and mn.startswith('call'):
            m=re.search(r'call\s+0x([0-9a-f]+)',mn)
            if m and 0x401000<=int(m.group(1),16)<0x401200: helpers.add(int(m.group(1),16))
    slots=sorted({s for _,s,_ in uses[f]})
    print('  %08x slots=%-14s ring_helpers=%s'%(f,str(slots),sorted(hex(h) for h in helpers)))
print('== helper semantics (0x401000..0x401200) ==')
for t,desc in [(0x401000,'ctor 3x0x78'),(0x401080,'dtor/reset'),(0x401170,'clear bit1 on +0/+0x28/+0x50'),(0x407100,'init one sub-buffer'),(0x407150,'set cap + bit0'),(0x407170,'resize cap, clr bit0'),(0x4071a0,'set rate/cap/ms')]:
    n=sum(1 for v,mn in A if re.search(r'call\s+0x%x\b'%t,mn))
    print('  0x%06x %-32s call sites=%d'%(t,desc,n))
