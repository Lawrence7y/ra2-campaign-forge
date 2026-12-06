# R278: same CFG (call/jcc/fallthrough) closure applied to xyr.dll -- is the R277 claim that
# 0x10026000 (the three-stage copy) is unreachable still correct under a proper CFG?
import struct, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
for FN,roott in (('ra2bench/XYR.dll',0x1000bb90),('ra2bench/XYR.dll',0x10026000),('ra2bench/XYR.dll',0x10025910)):
    pass
def load(P):
    D=open(P,'rb').read()
    pe=struct.unpack_from('<I',D,0x3c)[0]
    nsec=struct.unpack_from('<H',D,pe+6)[0]; optsz=struct.unpack_from('<H',D,pe+20)[0]
    IB=struct.unpack_from('<I',D,pe+0x34)[0]; entry=IB+struct.unpack_from('<I',D,pe+0x28)[0]
    secs=[]
    for i in range(nsec):
        o=pe+0x18+optsz+i*0x28
        nm=D[o:o+8].rstrip(b'\0').decode('latin1')
        vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
        secs.append((nm,IB+va,vs,rs,pr))
    return D,IB,entry,secs
D,IB,entry,secs=load('ra2bench/XYR.dll')
T=[s for s in secs if s[0]=='.text'][0]; TV,TS,TP=T[1],T[2],T[4]
print('xyr IB=%08x entry=%08x .text %08x+%x'%(IB,entry,TV,TS))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis1(va):
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+16],va): return ins
par={}; q=collections.deque([entry])
while q:
    a=q.popleft()
    if a in par or not (TV<=a<TV+TS): continue
    par[a]=True
    ins=dis1(a)
    if ins is None: continue
    if ins.mnemonic!='ret': q.append(a+ins.size)
    if ins.operands and ins.operands[0].type in (1,2) and ins.operands[0].imm:
        t=ins.operands[0].imm&0xffffffff
        if ins.mnemonic in ('call','jmp') or ins.mnemonic.startswith('j'): q.append(t)
print('xyr CFG-reachable insns from PE entry =',len(par))
for t in (0x1000bb90,0x10025fc0,0x10025c80,0x10025910,0x10026000,0x1002600f,0x1002609d):
    print('  reachable %08x ? %s'%(t,t in par))
# also: any E8 caller of 0x10026000 anywhere in .text
hits=[]
for i in range(len(D)-5):
    if D[i]!=0xe8: continue
nb=0
body=D[TP:TP+T[2]]
for i in range(len(body)-5):
    if body[i]!=0xe8: continue
    rel=struct.unpack_from('<i',body,i+1)[0]; src=TV+i; tgt=(src+5+rel)&0xffffffff
    if tgt==0x10026000: nb+=1
print('E8 callers of 0x10026000 in .text: %d'%nb)
