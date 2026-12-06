# R275 independent evidence line: MSVC RTTI BCD chain -> mdisp == COL offset field == ctor store disp
import json,struct,re,sys,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
def rd(va,n):
    nm,o=sec_of(va)
    if o is None or o+n>len(B): return None
    return B[o:o+n]
def dwords(va,n):
    x=rd(va,4*n)
    return None if x is None else list(struct.unpack('<%dI'%n,x))
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
def bcd_chain(col):
    chd=dw(col+0x10)
    if chd is None: return None
    ch=struct.unpack('<4I',rd(chd,16))
    sig,attr,nbase,parr=ch
    if nbase==0 or nbase>400: return None
    arr=dwords(parr,nbase)
    if arr is None: return None
    out=[]
    for p in arr:
        if p is None or p==0: out.append(None); continue
        b=dwords(p,6)
        if b is None: out.append(None); continue
        td, ncb, mdisp, pdisp, vdisp, tattr = b
        out.append((tdname(td), ncb, mdisp, pdisp, vdisp, hex(tattr)))
    return dict(sig=sig,attr=attr,nbase=nbase,parr=parr,bcds=out)
for nm in ('AbstractClass','InfantryClass','BuildingClass','CDFileClass'):
    c=cl[nm]; col=int(c['col_va'],16)
    print('==',nm,'col',c['col_va'],'vt',c['vtable_va'])
    for label,colp in (('symbols_col',col),('vt_minus4',dw(int(c['vtable_va'],16)-4))):
        ch=bcd_chain(colp)
        print('  ',label,hex(colp),'off=%s'%dw(colp+4),
              'nbase=%s'%(ch['nbase'] if ch else None),
              'sig=%s'%(hex(ch['sig']) if ch else None))
        if ch:
            for e in ch['bcds'][:8]:
                print('      ',(core(e[0]) if e[0] else None),'ncb',e[1],'mdisp',e[2],'pdisp',e[3],'vdisp',e[4])
