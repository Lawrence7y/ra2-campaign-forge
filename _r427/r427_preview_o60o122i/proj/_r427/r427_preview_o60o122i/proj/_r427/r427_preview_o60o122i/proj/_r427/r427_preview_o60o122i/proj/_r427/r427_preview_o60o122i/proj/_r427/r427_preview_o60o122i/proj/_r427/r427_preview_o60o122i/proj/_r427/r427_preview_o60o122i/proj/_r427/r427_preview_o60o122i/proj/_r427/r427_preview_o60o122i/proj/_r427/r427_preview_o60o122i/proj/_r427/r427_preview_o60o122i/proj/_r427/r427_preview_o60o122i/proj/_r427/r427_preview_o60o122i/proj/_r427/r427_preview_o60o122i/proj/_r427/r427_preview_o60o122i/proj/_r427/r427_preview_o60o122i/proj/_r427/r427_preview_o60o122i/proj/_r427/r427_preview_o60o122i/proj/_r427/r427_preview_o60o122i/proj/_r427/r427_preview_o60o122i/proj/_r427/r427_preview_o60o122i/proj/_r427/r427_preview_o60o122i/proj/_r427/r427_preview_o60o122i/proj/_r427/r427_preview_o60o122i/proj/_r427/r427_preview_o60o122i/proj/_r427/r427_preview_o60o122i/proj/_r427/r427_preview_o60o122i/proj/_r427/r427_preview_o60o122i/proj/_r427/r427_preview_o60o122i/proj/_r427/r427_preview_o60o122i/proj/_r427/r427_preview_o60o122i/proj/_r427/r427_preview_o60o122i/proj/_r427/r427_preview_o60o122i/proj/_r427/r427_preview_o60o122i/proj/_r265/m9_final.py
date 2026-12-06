import struct, pefile, re, bisect, json
from collections import Counter, defaultdict
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
pat=re.compile(r'^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
spans=[]
for ln in open('/tmp/text_r265.txt',errors='replace'):
    m=pat.match(ln)
    if not m: continue
    a=int(m.group(1),16); n=len(m.group(2).split()); spans.append((a,a+n,m.group(3).strip()))
spans.sort(); S=[s[0] for s in spans]
mn=lambda t: t.split()[0] if t else ''
# function starts by ret/int3 boundary, using span list
fsl=[]
for i in range(len(spans)-1):
    if mn(spans[i][2]) in ('ret','int3','jmp','iretd'):
        j=i+1
        while j<len(spans) and mn(spans[j][2]) in ('nop','int3','xchg'): j+=1
        if j<len(spans): fsl.append(spans[j][0])
fsl=sorted(set(fsl))
def fof(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else 0
def insn_at(va):
    k=bisect.bisect_right(S,va)-1
    if k<0: return None
    st,en,tx=spans[k]
    return (st,en,tx) if st<=va<en else None
def hits(t):
    p=struct.pack('<I',t); o=[]; i=0
    while True:
        i=raw.find(p,i)
        if i<0: break
        o.append(TB+i); i+=1
    return o
def classify(t):
    rows=[]; hexs='0x%x'%t
    for h in hits(t):
        ins=insn_at(h)
        if ins is None or hexs not in ins[2]:
            rows.append(dict(hit=h,ia=None,tx='',cls='NOSPAN/MISMATCH',f=None)); continue
        st,en,tx=ins; head=tx.split()[0]; rest=tx[len(head):].strip()
        ops=[o.strip() for o in rest.split(',')] if rest else []
        def ismem(o):
            o=o.lower()
            return ('ptr' in o) or ('[' in o) or o.startswith(('ds:','byte','word','dword','qword'))
        cls='?'
        if ops and hexs in ops[0]:
            if ismem(ops[0]):
                if head in ('cmp','test','push'): cls='R'
                elif head in ('mov','movzx','movsx','fst','fstp','fistp','fist'): cls='W'
                elif head in ('inc','dec','add','sub','or','and','xor'): cls='RW'
                else: cls='W?'
            else:
                cls='ADDR'
        elif len(ops)>1 and hexs in ops[1]:
            cls = 'R' if ismem(ops[1]) else 'IMMCONST'
        rows.append(dict(hit=h,ia=st,tx=tx,cls=cls,f=fof(st)))
    return rows
SLOTS=[0x87e180,0x87e250,0x87e1b8]+[0x87e28c+4*i for i in range(11)]
res={}; 
for t in SLOTS:
    r=classify(t); res['%08x'%t]=r
    c=Counter(x['cls'] for x in r); fns=sorted({x['f'] for x in r if x['f']})
    print('%08x n=%3d %-46s funcs=%d'%(t,len(r),str(dict(c)),len(fns)))
json.dump({k:v for k,v in res.items()}, open('m9.json','w'), indent=0)
tot=Counter(); 
for k,v in res.items(): tot.update(x['cls'] for x in v)
print('TOTAL', dict(tot))
print()
print('=== per-slot detail: gap 11 ===')
for t in [0x87e28c+4*i for i in range(11)]:
    print('== %08x'%t)
    for x in res['%08x'%t]:
        print('  %08x %-9s %-7s f=%s  %s'%(x['hit'],x['cls'],('%08x'%x['ia'] if x['ia'] else '-'),('%08x'%x['f'] if x['f'] else '-'),x['tx']))
print()
print('=== heads detail ===')
for t in (0x87e180,0x87e250,0x87e1b8):
    print('== %08x  classes=%s'%(t,dict(Counter(x['cls'] for x in res['%08x'%t]))))
    for x in res['%08x'%t]:
        print('  %08x %-9s f=%s  %s'%(x['hit'],x['cls'],('%08x'%x['f'] if x['f'] else '-'),x['tx']))
