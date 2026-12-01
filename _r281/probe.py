import sys,struct,hashlib
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span,SECS,IMG
print('sha256',hashlib.sha256(B).hexdigest(),'len',len(B))

# --- COL identification, exactly as background spec ---
def valid_name(p):
    if dw(p)!=0x7f9594: return None
    nm,o=sec_of(p+8)
    if o is None: return None
    out=bytearray()
    for k in range(200):
        ch=B[o+k]
        if ch==0: break
        if ch<0x20 or ch>0x7e: return None
        out.append(ch)
    if not out: return None
    return out.decode('ascii')

COLs={}
for nm in ('.rdata','.data'):
    base,sz=raw_span(nm)
    for c in range(base,base+sz,4):
        if dw(c)!=0: continue
        p=dw(c+0xc)
        if p is None: continue
        s=valid_name(p)
        if s is not None:
            COLs[c]=(dw(c+4),dw(c+0x10),s)
print('COLs',len(COLs),'CHD',len(set(v[1] for v in COLs.values())))
cols_set=set(COLs)

# hypothesis A: vtable is at address of (dword pointing to COL)+4
VT=[]
for nm in ('.rdata','.data'):
    base,sz=raw_span(nm)
    for a in range(base,base+sz-4,4):
        if dw(a) in cols_set:
            v=a+4
            nm2,_=sec_of(dw(v))
            if nm2=='.text': VT.append((v,dw(a)))
print('VT-by-ref',len(VT),'unique v',len(set(v for v,_ in VT)))

# hypothesis B: vtable = c+0x14 if in .text
cntB=0
for c in COLs:
    v=c+0x14
    if sec_of(dw(v))[0]=='.text': cntB+=1
print('VT-by-COL+0x14',cntB)

# known HouseClass views
for v in (0x7ea884,0x7ea80c):
    c=dw(v-4)
    print('known',hex(v),'col',hex(c) if c else None,'inCOL',c in cols_set)
    if c in cols_set: print('  ',COLs[c])
    n=0
    while sec_of(dw(v+4*n))[0]=='.text': n+=1
    print('  slots',n,[hex(dw(v+4*i) or 0) for i in range(n)])

# thunk decoder
def thunk(p):
    nm,o=sec_of(p)
    if o is None: return None
    b=B[o:o+16]
    pats=[(b'\x81\x6c\x24',4,8,True),(b'\x83\x6c\x24',1,5,True),
          (b'\x81\xe9',4,5,False),(b'\x83\xe9',1,3,False)]
    for pre,isz,tot,stack in pats:
        if b[:len(pre)]!=pre: continue
        if b[len(pre)+isz:len(pre)+isz+1]!=b'\xe9': continue
        imm=struct.unpack_from('<i' if isz==4 else '<b',b,len(pre))[0]
        rel=struct.unpack_from('<i',b,len(pre)+isz+1)[0]
        return dict(kind=pre.hex(),imm=imm,tot=tot,dd=b[3] if stack else None,
                    target=p+tot+5+rel,raw=b[:tot+5].hex())
    return None
for v in (0x7ea884,0x7ea80c):
    n=0
    while sec_of(dw(v+4*n))[0]=='.text': n+=1
    for i in range(n):
        p=dw(v+4*i)
        t=thunk(p)
        if t: print('thunk',hex(v),i,hex(p),t)
