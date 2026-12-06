# -*- coding: utf-8 -*-
"""R208 m19：13 个含站点函数体的入口资质核验（前驱字节 / 是否 call-jmp 目标 / 是否 vftable 槽）
正控：0x6f1090、0x6f1550 必须在槽；负控：0x7bd9e9 前驱=mov 非 ret 必须判「非入口」"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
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
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];ALIGNED=set()
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: ALIGNED.add(int(ops,16))
        except ValueError: pass
del code
S=set(starts)
BODIES=[(0x408080,1),(0x4dc760,1),(0x5de360,1),(0x68e598,1),(0x68e613,1),(0x68e6c6,1),(0x68e77c,1),
        (0x6f06e0,2),(0x6f1090,4),(0x6f1550,2),(0x7bd6b0,4),(0x7be670,4),(0x7c3710,2)]
print('=== 13 个含站点函数体入口资质 ===')
tot=0
for fa,n in BODIES:
    ok=fa in S; tgt=fa in ALIGNED
    pre=byt(fa-8,8).hex(); preb=byt(fa-1,1)
    after_ret = preb==b'\xc3'
    cls=' | '.join('%s 槽[%d]'%(nm,i) for v,nm,i in FUNC.get(fa,[])) or '-'
    print(' %s 站点%d 起点=%s 直接目标=%s 前1字节=%s(after_ret=%s) 类=%s'%(
        hex(fa),n,ok,tgt,preb.hex(),after_ret,cls))
    tot+=n
print(' 站点合计',tot)
print('\n=== 负控 0x7bd9e9 ===')
print(' in STARTS=%s  前1字节=%s  是直接目标=%s  槽=%s'%(0x7bd9e9 in S,byt(0x7bd9e8,1).hex(),0x7bd9e9 in ALIGNED,FUNC.get(0x7bd9e9,'-')))
print('\n=== 正控/反控汇总 ===')
print(' 正控 0x6f1090 in FUNC:',bool(FUNC.get(0x6f1090)),' 0x6f1550 in FUNC:',bool(FUNC.get(0x6f1550)))
print(' 反控 0x12345678 in FUNC:',bool(FUNC.get(0x12345678)))
