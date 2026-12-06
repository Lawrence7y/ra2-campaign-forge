import json,struct,sys
IMG='ra2bench/gamemd.exe'
b=open(IMG,'rb').read()
secs=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
      ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
      ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def sec_of(va):
    for nm,base,vsz,raw,rsz in secs:
        if base<=va<base+vsz: return nm,raw+(va-base)
    return None,None
def dw(va):
    nm,o=sec_of(va)
    if o is None or o+4>len(b): return None
    return struct.unpack_from('<I',b,o)[0]
def dwraw(o):
    return struct.unpack_from('<I',b,o)[0] if o+4<=len(b) else None

d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
tot=len(cl)
withvt=[(k,c) for k,c in cl.items() if c.get('vtable_va')]
print('total_classes',tot,'with_vtable',len(withvt),'without',tot-len(withvt))

okpre=vfok=0; badpre=[]; badvf=[]
pre_in_rdata=0; pre_in_data=0
colcol=0
for k,c in withvt:
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    vfs=[int(x,16) for x in c['vfuncs']]
    p=dw(vt-4)
    nm,_=sec_of(vt-4)
    if nm=='.rdata': pre_in_rdata+=1
    elif nm=='.data': pre_in_data+=1
    if p==col: okpre+=1
    else: badpre.append((k,hex(vt),hex(col),hex(p) if p is not None else None))
    got=[dw(vt+4*i) for i in range(len(vfs))]
    if got==vfs: vfok+=1
    else: badvf.append((k,hex(vt),[hex(x) if x else None for x in got[:6]],[hex(x) for x in vfs[:6]]))
print('PRE_PTR_EQ_COL',okpre,'/',len(withvt),' sec(.rdata)=',pre_in_rdata,'sec(.data)=',pre_in_data)
print('VFUNCS_BYTES_MATCH',vfok,'/',len(withvt))
print('BADPRE n=',len(badpre),badpre[:6])
print('BADVF  n=',len(badvf),badvf[:6])

# N1: negative control, shift +4
c1=sum(1 for k,c in withvt if [dw(int(c['vtable_va'],16)+4*i+4) for i in range(len(c['vfuncs']))]==[int(x,16) for x in c['vfuncs']])
# N2: negative control, wrong class's col as pre
import itertools
c2=0
sample=withvt[:300]
for k,c in sample:
    vt=int(c['vtable_va'],16)
    if dw(vt-4)==int(c['col_va'],16): c2+=1
print('NC shift+4 matches',c1,'(expect 0)  NC baseline',c2,'/',len(sample))

# how many distinct vtable_va / col_va
vts=set(c['vtable_va'] for k,c in withvt); cols=set(c['col_va'] for k,c in withvt)
print('distinct vtable_va',len(vts),'distinct col_va',len(cols))
# kind U entries
u=[(k,c) for k,c in cl.items() if c.get('kind')=='U']
print('kind U count',len(u),'sample',[(k,str(c)[:120]) for k,c in u[:3]])
