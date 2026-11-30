# R266 m10 canonical: correct function-entry rule (skip 90/cc padding) + final numbers to be quoted
import re,collections,bisect,hashlib
ASM='_r265/work_A/full_text.asm'
A=[]
for l in open(ASM,errors='replace'):
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m:
        parts=m.group(2).split('\t')
        A.append((int(m.group(1),16), parts[-1].rstrip(), parts[0].strip().replace(' ','')))
SLOT={0x87e73c+4*i:i for i in range(8)}
FS=[];prev=False
for v,mn,by in A:
    if prev:
        if by.lower() in ('90','cc'): continue    # skip padding
        FS.append(v); prev=False
    if mn.startswith('ret'): prev=True
print('== function starts (padding-skipping rule) = %d =='%len(FS))
def fs(v):
    i=bisect.bisect_right(FS,v)-1; return FS[i] if i>=0 else 0
uses=collections.defaultdict(set); wcnt=collections.Counter(); rcnt=collections.Counter()
for v,mn,by in A:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})',mn):
        t=int(m.group(1),16)
        if t not in SLOT: continue
        i=SLOT[t]; uses[fs(v)].add(i)
        if mn.startswith('mov    DWORD PTR ds:') or mn.startswith('mov    ds:'): wcnt[i]+=1
        else: rcnt[i]+=1
print('== per-slot W/R ==')
for i in range(8): print('  idx %d W=%d R=%d'%(i,wcnt[i],rcnt[i]))
print('  total W=%d R=%d'%(sum(wcnt.values()),sum(rcnt.values())))
print('== consumers (function entry -> slots) ==')
for f in sorted(uses): print('  %08x %s'%(f,sorted(uses[f])))
print('  n_functions=%d'%len(uses))
pairs=collections.Counter()
for f,s in uses.items():
    if len(s)==2: pairs[tuple(sorted(s))]+=1
print('  exactly-2 pairs:',dict(pairs))
print('== three named streams ==')
for v,mn,by in A:
    if re.search(r'call\s+0x407b(40|50)\b',mn):
        continue
print('  (see m3 output)')
print('== 0x87e2c0 all refs (dead-construction check) ==')
n=[ (v,mn) for v,mn,by in A if '0x87e2c0' in mn]
print('  count=%d'%len(n))
for v,mn in n: print('   %08x %s'%(v,mn))
print('== 8-slot whole-table loops ==')
for f in sorted(uses):
    if len(uses[f])==8:
        helpers=[mn for v,mn,by in A if f<=v<f+0x400 and mn.startswith('call')]
        print('  %08x helpers(first 6)=%s'%(f,helpers[:6]))
print('== hash of inputs ==')
print('  asm=%s'%hashlib.sha256(open(ASM,'rb').read()).hexdigest())
