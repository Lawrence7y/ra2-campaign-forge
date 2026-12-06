# -*- coding: utf-8 -*-
"""R208 m20：6 个未取得类的函数体 -> .text 内 imm32 注册点 -> 注册点所属函数类（同 R224 手法）
正控：0x6f06e0 的注册点应含 0x6c2551 等（本次以 imm32 为准，预期 0 处，用作反控）"""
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
starts=[]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0): starts.append(a)
del code
def owner(c):
    i=bisect.bisect_right(SLOTS,c)-1
    return SLOTS[i] if i>=0 else None
T=[0x408080,0x4dc760,0x5de360,0x68e598,0x68e613,0x68e6c6,0x68e77c,0x7bd6b0,0x7be670,0x7c3710,0x6f06e0]
for t in T:
    hits=[]
    pat=struct.pack('<I',t); i=TR[3]
    while True:
        j=DATA.find(pat,i,TR[3]+TR[4])
        if j<0: break
        va=IMAGEBASE+TR[1]+(j-TR[3]); hits.append(va); i=j+1
    print('\n#### %s .text imm32 命中 %d: %s'%(hex(t),len(hits),[hex(x) for x in hits[:8]]))
    for h in hits[:8]:
        o=owner(h)
        # 该 imm32 是否在指令起点之后（真实指令内）
        k=bisect.bisect_right(starts,h)-1
        atstart = (starts[k]==h)
        print('   %s 指令起点=%s 所属函数 %s 类 %s'%(hex(h),atstart,hex(o) if o else '-',
            ' | '.join('%s 槽[%d]'%(nm,i) for v,nm,i in FUNC.get(o,[])) if o else '-'))
