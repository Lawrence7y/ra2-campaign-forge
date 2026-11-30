# R266 m1: 9 槽表与 8 个流控对象普查（正反控自测）
import re,sys,collections,hashlib
ASM='_r265/work_A/full_text.asm'
SLOTS=[0x87e73c+4*i for i in range(8)]
OBJ=[0x87e2c0,0x87e4e0,0x87e578,0x87e450,0x87e340,0x87e6a0,0x87e5f8,0x87e3c0,0x87e1b8]
def load():
    L=open(ASM,errors='replace').read().split('\n')
    A=[]
    for l in L:
        m=re.match(r'^\s+([0-9a-f]{6,}):\t',l)
        if m: A.append((int(m.group(1),16),l))
    return A
A=load()
print('instructions=%d sha=%s'%(len(A),hashlib.sha256(open(ASM,'rb').read()).hexdigest()[:16]))
# 1) slot literal census, classify
def classify(line):
    t=line.strip()
    body=t.split('\t')[-1]
    if body.startswith('mov    DWORD PTR ds:') or body.startswith('mov    eax,ds:') or body.startswith('mov    ecx,DWORD PTR ds:') or body.startswith('mov    edx,DWORD PTR ds:'):
        return 'R'
    if body.startswith('c7 05') or body.startswith('a3'):
        return 'W'
    return '?'
per=collections.defaultdict(list)
for v,l in A:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})\b',l):
        t=int(m.group(1),16)
        if t in SLOTS:
            per[t].append((v,l.strip().split('\t')[-1]))
print('== 1 slot literal sites ==')
tot=0
for s in SLOTS:
    recs=per.get(s,[])
    w=[r for r in recs if r[1].startswith(('c7 05','a3','89 0','a1 3c')) or re.match(r'c7 05|a3 ',r[1])]
    print(' slot idx %d addr %08x sites=%d'%( (s-0x87e73c)//4, s, len(recs)))
    for v,t in recs:
        kind='W' if re.match(r'^(c7 05|a3)\b',t.split('\t')[-1]) else 'R'
        tot+=1
        print('    %08x %s %s'%(v,kind,t[:70]))
print(' total slot literal sites=%d'%tot)
# 2) permutation
W2O={}
for v,l in A:
    m=re.search(r'mov\s+DWORD PTR ds:0x(87e7[0-9a-f]{2}),0x([0-9a-f]+)',l)
    if m:
        s=int(m.group(1),16); val=int(m.group(2),16)
        if s in SLOTS: W2O[(s-0x87e73c)//4]=val
print('== 2 slot -> object ==')
for i in range(8):
    print('  idx %d slot %08x -> %s'%(i,0x87e73c+4*i, ('%08x'%W2O[i]) if i in W2O else 'UNSET'))
vals=[W2O.get(i) for i in range(8)]
print('  identity?', vals==[0x87e73c+4*i for i in range(8)])
print('  distinct objects=%d'%len(set(vals)))
print('  address-ascending index order:', [ (v,i) for i,v in sorted((i,v) for i,v in W2O.items()) ][:8])
