# R278: real control-flow reachability in xwis.dll (E8 + jcc + fallthrough), from PE entry and TLS cb.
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
T=[s for s in secs if s[0]=='.text'][0]
TV,TR,TS,TP=T[1],T[2],T[3],T[4]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis1(va):
    b=D[TP+(va-TV):TP+(va-TV)+16]
    for ins in md.disasm(b,va):
        return ins
    return None
seen=set(); q=collections.deque(); edges=collections.Counter()
def push(a):
    if TV<=a<TV+TS and a not in seen:
        seen.add(a); q.append(a)
for root in (entry,0x10038480):
    print('root %08x'%root); push(root)
while q:
    a=q.popleft()
    ins=dis1(a)
    if ins is None: continue
    nxt=a+ins.size
    m=ins.mnemonic; op=ins.op_str
    if m=='ret' or m=='jmp' and ins.operands and ins.operands[0].type!=1:
        if m=='ret': pass
        continue
    if ins.operands and ins.operands[0].type in (1,2) and ins.operands[0].imm:
        t=ins.operands[0].imm & 0xffffffff
        # handle jmp thunk
        if m=='jmp' and ins.operands[0].type==1:
            push(t); edges['jmp']+=1; continue
        if m!='call' and m!='jmp': push(t); edges['jcc']+=1
        if m=='call': push(t); edges['call']+=1
    if m not in ('jmp',): push(nxt)
print('reachable insns=%d'%len(seen))
for t in (0x10033ce0,0x10034131,0x10032ffd,0x10033030,0x100332aa):
    print('  reachable %08x ? %s'%(t,t in seen))
# does any reachable insn call 0x10034131 indirectly via reg (call reg) after loading from table?
