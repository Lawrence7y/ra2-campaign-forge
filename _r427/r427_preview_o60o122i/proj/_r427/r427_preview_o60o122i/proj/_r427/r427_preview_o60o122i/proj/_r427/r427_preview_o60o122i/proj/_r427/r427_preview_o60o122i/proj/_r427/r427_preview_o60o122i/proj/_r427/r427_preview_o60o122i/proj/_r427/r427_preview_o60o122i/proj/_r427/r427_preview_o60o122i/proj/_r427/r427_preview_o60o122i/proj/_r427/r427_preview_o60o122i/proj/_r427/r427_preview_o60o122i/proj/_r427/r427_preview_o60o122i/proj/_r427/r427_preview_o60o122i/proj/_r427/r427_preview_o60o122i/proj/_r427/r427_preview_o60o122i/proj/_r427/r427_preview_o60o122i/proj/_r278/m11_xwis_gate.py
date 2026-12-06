# R278: complete hop list from PE entry to 0x10034131 with the gating conditions, and prove the
# "no E8 caller" claim of the subagent is a measurement artifact (thunk chain reachable by fallthrough).
import struct, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
D=open('ra2bench/xwis.dll','rb').read()
pe=struct.unpack_from('<I',D,0x3c)[0]
nsec=struct.unpack_from('<H',D,pe+6)[0]; optsz=struct.unpack_from('<H',D,pe+20)[0]
IB=struct.unpack_from('<I',D,pe+0x34)[0]; entry=IB+struct.unpack_from('<I',D,pe+0x28)[0]
secs=[]
for i in range(nsec):
    o=pe+0x18+optsz+i*0x28
    nm=D[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
    secs.append((nm,IB+va,vs,rs,pr))
T=[s for s in secs if s[0]=='.text'][0]; TV,TS,TP=T[1],T[2],T[4]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis1(va):
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+16],va): return ins
par={}
q=collections.deque([(entry,None)])
while q:
    a,src=q.popleft()
    if a in par or not (TV<=a<TV+TS): continue
    par[a]=src
    ins=dis1(a)
    if ins is None: continue
    if ins.mnemonic!='ret': q.append((a+ins.size,a))
    if ins.operands and ins.operands[0].type in (1,2) and ins.operands[0].imm:
        t=ins.operands[0].imm&0xffffffff
        if ins.mnemonic in ('call','jmp') or ins.mnemonic.startswith('j'): q.append((t,a))
p=[]; cur=0x10033ce0
while cur is not None:
    p.append(cur); cur=par.get(cur)
p.reverse(); p=[x for x in p if x is not None]
print('full path PE entry -> reader (%d nodes):'%len(p))
for va in p:
    ins=dis1(va)
    print('  %08x  %-8s %-32s %s'%(va,ins.mnemonic if ins else '?',(ins.op_str if ins else '?'),
          D[TP+(va-TV):TP+(va-TV)+(ins.size if ins else 1)].hex(' ')))
