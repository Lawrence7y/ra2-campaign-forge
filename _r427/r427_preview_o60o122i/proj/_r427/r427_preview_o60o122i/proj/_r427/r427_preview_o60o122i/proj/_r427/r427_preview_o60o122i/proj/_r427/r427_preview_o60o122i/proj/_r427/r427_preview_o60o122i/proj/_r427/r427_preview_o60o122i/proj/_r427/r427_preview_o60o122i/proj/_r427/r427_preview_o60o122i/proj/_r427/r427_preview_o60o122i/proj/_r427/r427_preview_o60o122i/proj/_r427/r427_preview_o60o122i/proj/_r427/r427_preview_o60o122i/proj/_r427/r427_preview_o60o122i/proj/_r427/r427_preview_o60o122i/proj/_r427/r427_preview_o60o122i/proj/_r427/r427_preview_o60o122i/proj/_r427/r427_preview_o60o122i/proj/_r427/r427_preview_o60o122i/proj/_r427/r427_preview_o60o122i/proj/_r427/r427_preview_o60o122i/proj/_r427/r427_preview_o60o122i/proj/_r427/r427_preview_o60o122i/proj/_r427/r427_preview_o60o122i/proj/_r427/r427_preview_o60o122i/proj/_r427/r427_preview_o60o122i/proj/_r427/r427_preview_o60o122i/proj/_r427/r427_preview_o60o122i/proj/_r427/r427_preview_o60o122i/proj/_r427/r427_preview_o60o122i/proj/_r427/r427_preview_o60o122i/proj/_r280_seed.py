# -*- coding: utf-8 -*-
"""R280 seed: 1728-view 6 real functions — body fingerprint + reverse refs.
Q: are the 6 implementations independent, or byte-identical to some main-table slot?
Discriminator: exact body bytes+length match, and reverse slot references."""
import sys,struct,re,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),mdisp=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        if dw(va-4) in COLS: VTS[va]=dw(va-4)
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
def body(f,maxins=400):
    """linear disasm until padding(int3/int 3)/ret-then-padding; stop at 4 consecutive int3."""
    nm,o=sec_of(f)
    code=B[o:o+maxins*8]
    out=[];calls=set()
    for i in md.disasm_lite(code,f):
        a,sz,mn,op=i
        out.append((a,mn,op))
        if mn=='int3' or mn=='int 3':
            # padding => end
            if len(out)>=2 and out[-2][1] in ('ret','retn','jmp','int3'):
                out.pop(); break
            break
        if mn=='call':
            m=re.match(r'0x([0-9a-f]+)$',op)
            if m: calls.add(int(m.group(1),16))
        if mn in ('ret','retn') or mn.startswith('ret '):
            break
        if mn=='jmp':
            break
        if len(out)>maxins: break
    if not out: return None
    end=out[-1][0]+4
    raw=B[sec_of(f)[1]:sec_of(f)[1]+(out[-1][0]-f)+8]
    return dict(f=f,end=end,size=end-f,head=raw[:32],mn=out,calls=calls)
F6=[0x41b6a0,0x41b760,0x41b7d0,0x41b7f0,0x41b840,0x41b860]
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
MAIN=0x7e22a4; MQ=VTS.get(MAIN)
mn_=COLS[MQ]['name'] if MQ else '?'
p('S0 main',hex(MAIN),mn_,'slots',runlen(MAIN))
mslots=[dw(MAIN+4*i) for i in range(runlen(MAIN))]
fpb={}
for f in F6:
    b=body(f); fpb[f]=b
    p('S1 %s size=%d head=%s'%(hex(f),b['size'],b['head'].hex()))
    p('   mn', ' ; '.join('%s %s'%(m2,m3) for _,m2,m3 in b['mn'][:14]))
    p('   calls', sorted(hex(x) for x in b['calls']))
# index main slots by body bytes
idx=collections.defaultdict(list)
for sl,f in enumerate(mslots):
    b=body(f)
    if b: idx[b['head']+bytes([b['size']&0xff])].append((sl,f,b))
p('S2 main slot bodies hashed',len(idx))
for f in F6:
    b=fpb[f];k=b['head']+bytes([b['size']&0xff])
    hit=[(sl,hex(a),bb['size']) for sl,a,bb in idx.get(k,[]) if bb['size']==b['size'] and bb['head']==b['head']]
    p('S3 %s exact-body main matches: %s'%(hex(f),hit if hit else 'NONE'))
# reverse refs: every vtable slot in image equal to each F6 addr
inv=collections.defaultdict(list)
for vt,col in VTS.items():
    n=runlen(vt)
    for i in range(n):
        v=dw(vt+4*i)
        if v in F6: inv[v].append((vt,i,COLS[col]['name'],COLS[col]['mdisp']))
for f in F6:
    r=inv.get(f,[])
    p('S4 refs %s count=%d'%(hex(f),len(r)))
    for vt,i,cn,mdsp in r: p('    vt %s slot %d  %s mdisp=%d'%(hex(vt),i,cn,mdsp))
p('S5 classes with a 1728-mdisp view:')
for vt,col in sorted(VTS.items()):
    if COLS[col]['mdisp']==1728: p('    vt',hex(vt),COLS[col]['name'],'slots',runlen(vt))
open('_r280/seed.txt','w').write('\n'.join(P)+'\n') if False else None
