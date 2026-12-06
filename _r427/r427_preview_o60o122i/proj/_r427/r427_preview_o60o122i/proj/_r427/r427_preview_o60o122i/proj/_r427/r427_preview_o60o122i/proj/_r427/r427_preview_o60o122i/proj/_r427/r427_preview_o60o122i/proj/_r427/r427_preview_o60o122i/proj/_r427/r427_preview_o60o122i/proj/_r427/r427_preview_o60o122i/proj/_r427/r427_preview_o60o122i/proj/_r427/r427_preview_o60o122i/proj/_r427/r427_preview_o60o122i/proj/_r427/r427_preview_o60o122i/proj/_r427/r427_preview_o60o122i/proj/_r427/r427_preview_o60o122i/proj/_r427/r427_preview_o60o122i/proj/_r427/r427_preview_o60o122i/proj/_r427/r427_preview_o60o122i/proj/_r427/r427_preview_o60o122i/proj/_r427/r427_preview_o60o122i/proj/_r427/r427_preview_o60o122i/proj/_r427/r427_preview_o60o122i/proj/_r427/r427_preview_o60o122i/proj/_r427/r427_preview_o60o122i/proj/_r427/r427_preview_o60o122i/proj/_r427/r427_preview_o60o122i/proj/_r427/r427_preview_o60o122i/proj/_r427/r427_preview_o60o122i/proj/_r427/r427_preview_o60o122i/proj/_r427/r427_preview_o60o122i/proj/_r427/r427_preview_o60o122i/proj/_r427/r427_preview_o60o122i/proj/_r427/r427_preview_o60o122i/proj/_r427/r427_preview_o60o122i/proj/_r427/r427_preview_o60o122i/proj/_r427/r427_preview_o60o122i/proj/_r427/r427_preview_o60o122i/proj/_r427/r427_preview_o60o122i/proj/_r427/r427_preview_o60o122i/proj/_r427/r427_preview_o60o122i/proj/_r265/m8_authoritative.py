import struct, pefile, re, bisect, json
from collections import Counter
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
# objdump spans: "  ADDR:\tBYTES\tTEXT"
pat=re.compile(r'^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
spans=[]  # (start, end, text)
for ln in open('/tmp/text_r265.txt',errors='replace'):
    m=pat.match(ln)
    if not m: continue
    a=int(m.group(1),16); n=len(m.group(2).split())
    spans.append((a, a+n, m.group(3).strip()))
spans.sort()
print('spans',len(spans))
S=[s[0] for s in spans]
def insn_at(va):
    k=bisect.bisect_right(S,va)-1
    if k<0: return None
    st,en,tx=spans[k]
    if st<=va<en: return (st,en,tx)
    return None
def hits(t):
    p=struct.pack('<I',t); o=[]; i=0
    while True:
        i=raw.find(p,i)
        if i<0: break
        o.append(TB+i); i+=1
    return o
def classify(t):
    rows=[]
    for h in hits(t):
        ins=insn_at(h)
        hexs='0x%x'%t
        if ins is None:
            rows.append((h,None,'<no span>','NOSPAN')); continue
        st,en,tx=ins
        if hexs not in tx:
            rows.append((h,st,tx,'MISMATCH')); continue
        head=tx.split()[0]
        # split operands
        rest=tx[len(head):].strip()
        first=rest.split(',')[0] if ',' in rest else rest
        hasfirst = hexs in first
        if head in ('mov','movzx','movsx','fst','fstp','fistp','fist','movd','movq'):
            cls='W' if hasfirst else 'R'
        elif head in ('inc','dec','add','sub','or','and','xor','neg','not'):
            cls='RW' if hasfirst else 'R'
        elif head in ('cmp','test','push'):
            cls='R'
        else:
            cls=('W' if hasfirst else 'R')
        if hexs in rest and not hasfirst and ',' in rest:
            # value used as immediate constant in an indexed operand => tag shape constant
            cls += '/CMPIMM' if head=='cmp' else ('/IMM' if head in ('mov','or','xor','sub','add') else '')
        rows.append((h,st,tx,cls))
    return rows
SLOTS=[0x87e180,0x87e250,0x87e1b8,0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4]
out={}
print('%-9s %4s %-40s %s'%('slot','n','classes','funcs'))
tot=Counter()
for t in SLOTS:
    r=classify(t); out['%08x'%t]=r
    c=Counter(x[3] for x in r); tot.update(c)
    fns=sorted({x[1] for x in r if x[1]})
    print('%08x %4d %-40s %d'%(t,len(r),str(dict(c)),len(fns)))
print('TOTAL classes',dict(tot))
json.dump({k:[[ '%08x'%x[0], ('%08x'%x[1] if x[1] else ''), x[2], x[3]] for x in v] for k,v in out.items()}, open('m8.json','w'), indent=0)
print()
print('=== negative controls ===')
for name,t in (('orig 0x87e28c',0x87e28c),('ctrl +4 0x87e290',0x87e290),('ctrl +0x100 0x87e38c',0x87e38c),('ctrl odd 0x87e2bd',0x87e2bd),('ctrl 0x87e2bc',0x87e2bc),('ctrl 0x87e1c0',0x87e1c0)):
    print('%-18s n=%d'%(name,len(hits(t))))
print()
print('=== 11 gap slots: full instruction list ===')
for t in (0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4):
    print('== %08x  n=%d'%(t,len(out['%08x'%t])))
    for h,st,tx,cls in out['%08x'%t]:
        print('   %08x  %-6s %08x  %s'%(h,cls,st or 0,tx))
