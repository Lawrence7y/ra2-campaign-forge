# -*- coding: utf-8 -*-
"""R208 m14：站点/调用者 -> 所属函数（严格回扫到函数入口）-> vftable 槽类名
正控：0x6c2551（0x6f06e0 的调用点）必须归属 TeamTypeClass 或其派生；0x6f1c40 属 TeamTypeClass 槽3
负控：0x12345678 无归属"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200); return nm.decode('latin1') if nm.startswith(b'.?A') else None
FUNC=collections.defaultdict(list)
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=list(struct.unpack_from('<%dI'%cnt,DATA,raw))
    for k in range(1,cnt):
        if sec_of(w[k])!='.text': continue
        for j in range(k-1,max(-1,k-129),-1):
            col=w[j]
            if sec_of(col)!='.rdata': continue
            try: sig,off,ncd,td,rcd=struct.unpack_from('<5I',DATA,f2o(col))
            except Exception: continue
            nm=tdname(td)
            if nm: FUNC[w[k]].append((base+4*(j+1),nm,k-j-1)); break
SLOTS=sorted(FUNC)
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[]; callers=collections.defaultdict(list)
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a)
    if mn=='call' and ops.startswith('0x'):
        try: callers[int(ops,16)].append(a)
        except ValueError: pass
del code
def owner(c):
    i=bisect.bisect_right(SLOTS,c)-1
    return SLOTS[i] if i>=0 else None
def cls(f):
    h=FUNC.get(f,[])
    return ' | '.join('%s 槽[%d]'%(nm,i) for v,nm,i in h) if h else 'NO_SLOT'
print('=== 正负控 ===')
for t in (0x6f1c40,0x410260,0x12345678):
    o=owner(t); print(' %s -> owner %s 类 %s'%(hex(t),hex(o) if o else None, cls(o) if o else '-'))
TARGETS=[0x408080,0x4dc760,0x5de360,0x68e598,0x68e613,0x68e6c6,0x68e77c,0x6f06e0,
         0x6f1357,0x6f1595,0x7bd6b0,0x7bd9e9,0x7be670,0x7c3710,0x7c2654]
print('\n=== 站点函数的调用者类归属（严格回扫）===')
for t in TARGETS:
    cs=callers.get(t,[])
    out=[]
    for c in cs[:20]:
        o=owner(c); out.append('%s->(%s)%s'%(hex(c),hex(o) if o else '?',cls(o) if o else '?'))
    print('\n#### %s 调用点 %d'%(hex(t),len(cs)))
    for x in out: print('   ',x)
print('\n=== 0x7be670/0x7bd6b0/0x7bd9e9/0x7c3710/0x408080 的 imm32 引用点 ===')
for t in (0x7be670,0x7bd6b0,0x7bd9e9,0x7c3710,0x408080,0x7c2654):
    hits=[]
    for n,va,vs,raw,rs in SECS:
        if n!='.text': continue
        pat=struct.pack('<I',t); i=raw
        while True:
            j=DATA.find(pat,i,raw+rs)
            if j<0: break
            hits.append(va+IMAGEBASE+(j-raw)); i=j+1
    print(' %s -> %s'%(hex(t),[hex(x) for x in hits[:8]]))
