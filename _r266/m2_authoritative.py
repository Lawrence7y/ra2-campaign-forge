# R266 m2 authoritative: slot W/R classification, function attribution, pair law + 3 controls
import re,collections,hashlib
ASM='_r265/work_A/full_text.asm'
SLOTS=[0x87e73c+4*i for i in range(8)]
SLOTIDX={s:i for i,s in enumerate(SLOTS)}
raw=open(ASM,errors='replace').read().split('\n')
A=[]
for l in raw:
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16), m.group(2)))
INS=[]
for addr,txt in A:
    parts=txt.split('\t')
    bytes_=parts[0].strip() if len(parts)>1 else ''
    mn=parts[-1].rstrip() if parts else ''
    INS.append((addr,bytes_,mn))
print('insn=%d asm_sha256=%s'%(len(INS),hashlib.sha256(open(ASM,'rb').read()).hexdigest()))
def is_write(b,mn):
    b=b.replace(' ','').lower()
    if b.startswith('c705') or b.startswith('a3'): return True
    # mov DWORD PTR ds:imm, imm  -> c7 05 handled above; a1/8b0d/8b15 are reads
    if re.match(r'^(89|a2|66a3)',b): return True
    return False
def site_kind(b,mn):
    if is_write(b,mn): return 'W'
    if re.search(r'(DWORD PTR ds:0x87e7|eax,ds:0x87e7)',mn): return 'R'
    return 'X'
recs=collections.defaultdict(list)
for addr,b,mn in INS:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})\b',mn):
        s=int(m.group(1),16)
        if s in SLOTIDX: recs[s].append((addr,site_kind(b,mn),mn))
print('== A per-slot site census ==')
for i,s in enumerate(SLOTS):
    r=recs[s]; w=[x for x in r if x[1]=='W']; rd=[x for x in r if x[1]=='R']
    print('  idx %d slot %08x sites=%2d W=%d R=%d'%(i,s,len(r),len(w),len(rd)))
    for a,k,mn in w: print('     W %08x %s'%(a,mn))
print('== B permutation ==')
perm={}
for i,s in enumerate(SLOTS):
    for a,k,mn in recs[s]:
        m=re.search(r'ds:0x%x,0x([0-9a-f]+)'%s,mn)
        if k=='W' and m: perm[i]=int(m.group(1),16)
print('  slot->obj:', ' '.join('%d:%s'%(i,('%08x'%perm[i]) if i in perm else 'NA') for i in range(8)))
print('  identity?', perm=={i:SLOTS[i] for i in range(8)}, ' distinct=',len(set(perm.values())))
print('== C ctor order from 0x406b10 (mov ecx,imm ; call 0x401000) ==')
ctorseq=[]
for k,(addr,b,mn) in enumerate(INS):
    bb=b.replace(' ','').lower()
    if bb.startswith('b9'):
        m=re.search(r'mov\s+ecx,0x([0-9a-f]+)',mn)
        if m:
            imm=int(m.group(1),16)
            for j in range(k+1,min(k+6,len(INS))):
                if re.search(r'call\s+0x401000\b',INS[j][2]):
                    ctorseq.append((addr,imm,INS[j][0])); break
print('  ctor sites:',len(ctorseq))
for c in ctorseq: print('    mov@%08x imm=%08x call@%08x slot_idx=%s'%(c[0],c[1],c[2], SLOTIDX and str({v:k for k,v in perm.items()}.get(c[1],'NONE'))))
# function attribution: previous ret-terminated boundary
funcstarts=[]
prev_end=True
for addr,b,mn in INS:
    if prev_end and not re.match(r'^(90|cc)$',b.replace(' ','')):
        funcstarts.append(addr); prev_end=False
    if re.match(r'^c[23]$',b.replace(' ','')) or mn.strip().startswith('ret'):
        prev_end=True
import bisect
FS=funcstarts
def fstart(v):
    i=bisect.bisect_right(FS,v)-1
    return FS[i] if i>=0 else None
print('== D function-level slot usage ==')
use=collections.defaultdict(set)
for i,s in enumerate(SLOTS):
    for a,k,mn in recs[s]:
        use[fstart(a)].add(i)
print('  functions=%d'%len(use))
for f in sorted(use): print('    %08x slots=%s'%(f,sorted(use[f])))
print('== E pair law (same function, exactly 2 slots) ==')
pc=collections.Counter()
for f,s in use.items():
    s=sorted(s)
    if len(s)==2: pc[(s[0],s[1])]+=1
print('  pairs:',dict(pc))
gap4=sum(c for p,c in pc.items() if p[1]-p[0]==4)
print('  i,i+4 hits=%d other=%d'%(gap4,sum(pc.values())-gap4))
print('== F controls ==')
# neg1: shift all slots +0x1000
recs2=0
for addr,b,mn in INS:
    for m in re.finditer(r'0x(87e8[0-9a-f]{2})\b',mn):
        t=int(m.group(1),16)
        if t in {s+0x1000 for s in SLOTS} and site_kind(b,mn)=='W': recs2+=1
print('  neg shift+0x1000 W sites=%d (expect 0)'%recs2)
# neg2: random 200 aligned .text addrs as fake slots (W form)
import random
random.seed(266)
fake=[0x400000+4*random.randrange(0,0xf0000) for _ in range(200)]
hit=sum(1 for addr,b,mn in INS for t in fake if 'ds:0x%x'%t in mn and site_kind(b,mn)=='W')
print('  neg random-200 fake slots W matches=%d'%hit)
# pos: known writer 0x406b2e present?
print('  pos known writer 0x406b2e present=%s'%(any(a==0x406b2e for a,_,_ in INS)))
