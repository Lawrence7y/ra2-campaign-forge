# R278: shortest concrete path entry/TLS-cb -> reader, with per-hop bytes.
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
T=[s for s in secs if s[0]=='.text'][0]; TV,TR,TS,TP=T[1],T[2],T[3],T[4]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis1(va):
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+16],va): return ins
par={}; seen={}
def bfs(root):
    q=collections.deque([(root,None,None,0)])
    while q:
        a,src,how,kind=q.popleft()
        if a in par or not (TV<=a<TV+TS): continue
        par[a]=(src,how); seen[a]=kind
        ins=dis1(a)
        if ins is None: continue
        nxt=a+ins.size; m=ins.mnemonic
        cand=[]
        if m!='ret': cand.append((nxt,hex(a)+' fallthrough','flow'))
        if ins.operands and ins.operands[0].type in (1,2) and ins.operands[0].imm:
            t=ins.operands[0].imm & 0xffffffff
            if m=='call': cand.append((t,hex(a)+' call',  'call'))
            elif m=='jmp': cand.append((t,hex(a)+' jmp',   'jmp'))
            else: cand.append((t,hex(a)+' '+m,'jcc'))
        for c in cand: q.append((c[0],a,c[1],c[2]))
bfs(entry)
for tgt in (0x10034131,0x10033ce0):
    print('== target %08x present=%s'%(tgt,tgt in par))
    if tgt not in par: continue
    p=[]; cur=tgt
    while cur is not None and cur in par:
        src,how=par[cur]; p.append((cur,how)); cur=src
    p.reverse()
    print('   path length (nodes)=%d'%len(p))
    for va,how in p[:20]:
        ins=dis1(va)
        print('   %08x  %-10s %-6s %-40s via %s'%(va,(ins.mnemonic if ins else '?'),(ins.op_str if ins else '?'),'',how))
