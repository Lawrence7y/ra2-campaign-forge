# -*- coding: utf-8 -*-
"""R281 m10: 律 T 严格式（目标 = 同类 mdisp==M-a 视图槽 i）的违例族字节级取证。
逐字节打印 6 个 Locomotion 类 mdisp=24 视图的槽 0..2 thunk 与其 jmp 目标，
并给出这些类的全部 COL mdisp 与各视图槽数，以及目标目标函数体首 24 字节。"""
import sys,struct,re,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
TIVFT=0x7f9594
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None or o+0xd8>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    if not n: return n
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); tdn=nm(td)
        if not tdn: continue
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10))
def runlen(vt,limit=4000):
    k=0
    while k<limit:
        v=dw(vt+4*k)
        if v is None or sec_of(v)[0]!='.text': break
        k+=1
    return k
VT={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base+4,base+span-4,4):
        c=dw(va-4)
        if c in COLS and va not in VT and dw(va) is not None and sec_of(dw(va))[0]=='.text':
            VT[va]=c
views=[dict(vt=v,col=c,name=COLS[c]['name'],m=COLS[c]['mdisp'],chd=COLS[c]['chd'],n=runlen(v)) for v,c in VT.items()]
byc=collections.defaultdict(list)
for v in views: byc[v['chd']].append(v)
p('Q0 global COL mdisp set: %s'%sorted({v['m'] for v in views}))
for name in ('DriveLocomotionClass','WalkLocomotionClass','HouseClass'):
    chd=[v['chd'] for v in views if v['name']==name and v['m']==0][0]
    p('')
    p('=== %s CHD=%s ==='%(name,hex(chd)))
    for v in sorted(byc[chd],key=lambda x:-x['m']):
        p('  mdisp=%-6d vt=%s slots=%d'%(v['m'],hex(v['vt']),v['n']))
    v24=[v for v in byc[chd] if v['m']==24 or v['m']==40]
    for v in v24:
        p('  --- dump mdisp=%d view vt=%s'%(v['m'],hex(v['vt'])))
        for i in range(min(5,v['n'])):
            t=dw(v['vt']+4*i); o=sec_of(t)[1]
            p('     slot%d tgt=%s bytes=%s'%(i,hex(t),B[o:o+16].hex(' ')))
            # decode thunk
            b=B[o:o+8]
            if b[0]==0x81 and b[1]==0x6c and b[2]==0x24:
                imm=struct.unpack_from('<I',B,o+4)[0]; ln=8
            elif b[0]==0x83 and b[1]==0x6c and b[2]==0x24:
                imm=b[3]; ln=5
            else: imm=None; ln=None
            if imm is not None and B[o+ln]==0xe9:
                rel=struct.unpack_from('<i',B,o+ln+1)[0]
                jt=t+ln+5+rel
                p('        THUNK imm=%d (0x%x) -> jmp %s'%(imm,imm,hex(jt)))
                jo=sec_of(jt)[1]
                p('        jmp target bytes=%s'%B[jo:jo+24].hex(' '))
                p('        M-a=%d ; class views at that mdisp: %s'%(v['m']-imm,
                    [hex(x['vt']) for x in byc[chd] if x['m']==v['m']-imm]))
# HouseClass mdisp=40/44 unwrap chain bytes
p('')
p('=== HouseClass chained unwrap evidence ===')
chd=[v['chd'] for v in views if v['name']=='HouseClass'][0]
for M in (44,40,36,4):
    v=[x for x in byc[chd] if x['m']==M][0]
    for i in range(3):
        t=dw(v['vt']+4*i); o=sec_of(t)[1]
        b=B[o:o+8]
        if b[0]==0x81 and b[1]==0x6c and b[2]==0x24: imm=struct.unpack_from('<I',B,o+4)[0]; ln=8
        elif b[0]==0x83 and b[1]==0x6c and b[2]==0x24: imm=b[4]; ln=5
        else: continue
        rel=struct.unpack_from('<i',B,o+ln+1)[0]; jt=t+ln+5+rel
        p('  M=%-2d slot%d thunk@%s imm=%d -> %s'%(M,i,hex(t),imm,hex(jt)))
p('')
p('=== primary(mdisp=0) view slot 0..4 bodies for these classes ===')
for name in ('DriveLocomotionClass','HouseClass'):
    chd=[v['chd'] for v in views if v['name']==name and v['m']==0][0]
    v=[x for x in byc[chd] if x['m']==0][0]
    p('  %s primary vt=%s slots=%d'%(name,hex(v['vt']),v['n']))
    for i in range(5):
        t=dw(v['vt']+4*i); o=sec_of(t)[1]
        p('     slot%d %s %s'%(i,hex(t),B[o:o+12].hex(' ')))
open('_r281/m10.txt','w').write('\n'.join(P)+'\n')
