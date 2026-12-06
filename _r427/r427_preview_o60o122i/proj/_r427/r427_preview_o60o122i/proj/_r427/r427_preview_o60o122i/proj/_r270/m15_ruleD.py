# -*- coding: utf-8 -*-
# 规则D：主会话独立复算卡 A/B 的全部数字
import pefile,struct,math,hashlib
from collections import Counter,defaultdict
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def f32(va):
    o=r2o(va); return struct.unpack('<f',data[o:o+4])[0] if o else None
def u32(va):
    o=r2o(va); return struct.unpack('<I',data[o:o+4])[0] if o else None
print("R-D1 sha256:",hashlib.sha256(data).hexdigest())
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
DL,DH=0x7e1000,0xc00000
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def sig(ins):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                t.append('D' if (m.base==0 and m.index==0 and DL<=m.disp<DH) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm; t.append('D' if DL<=v<DH else ('K%x'%v if 0x401000<=v<DH else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,sig(ins))
print("R-D2 (卡A O1) distinct classes:",len({I[k][2] for k in range(1,tbln)}))
print("R-D3 (卡A O3) unit template matches:")
UNIT=['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93','d537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
heads=[k for k in range(1,tbln) if I[k][2]==UNIT[0] and all(I.get(k+j,(0,0,''))[2]==UNIT[j] for j in range(13))]
print("   unit heads=%d  strict seq ok=%d"%(len(heads),len(heads)))
# R-D4: trig helper call census from ctors
cnt=Counter()
for k in range(1,tbln):
    for i in I[k][1]:
        if i.mnemonic=='call' and i.operands and i.operands[0].type==X86_OP_IMM:
            t=i.operands[0].imm
            if t in (0x4cad50,0x4cade0,0x7c5f00): cnt[hex(t)]+=1
print("R-D4 (卡A 1292) ctor helper calls:",dict(cnt),"total",sum(cnt.values()))
# R-D5: global call site census over whole .text using disasm_lite streaming
TEXT_VA=0x401000; TEXT_RD=r2o(0x401000)
md2=Cs(CS_ARCH_X86,CS_MODE_32)
sites=defaultdict(list)
CH=0x10000; total=0
for off in range(0,0x3df38d,CH):
    chunk=data[TEXT_RD+off:TEXT_RD+min(off+CH,0x3df38d)]
    for i in md2.disasm_lite(chunk, TEXT_VA+off):
        total+=1
        a,mn,ops=i[0],i[1],i[2]
        if mn=='call':
            # direct call target form: call 0x........
            if ops.startswith('0x'):
                try: t=int(ops,16)
                except: continue
                if t in (0x4cad50,0x4cade0): sites[hex(t)].append(a)
print("R-D5 (卡B Q4) whole-.text insns=%d  call sites: %s"%(total,{k:len(v) for k,v in sites.items()}))
for k,v in sites.items(): print("   %s first10 %s"%(k,[hex(x) for x in v[:10]]))
# R-D6: table boundary + closed form recheck
T=[f32(0x8610b4+4*i) for i in range(4097)]
v=0.024413354694843292
err=[abs(T[i]-math.atan(i*v)) for i in range(4097)]
print("R-D6 atan fit: max abs err %.6e  max rel %.4e  bitwise %d/4097"%(
    max(err), max(abs(T[i]-math.atan(i*v))/abs(math.atan(i*v)) for i in range(1,4097)),
    sum(1 for i in range(4097) if struct.unpack('<f',struct.pack('<f',math.atan(i*v)))[0]==T[i])))
print("    T[0]=%r T[4096]=%r monotone=%s"%(T[0],T[4096],all(T[i]<=T[i+1] for i in range(4096))))
print("    0x8650b8 f32=0x%08x  bytes=%s"%(u32(0x8650b8),data[r2o(0x8650b8):r2o(0x8650b8)+4].hex()))
print("    atan(4096*v) deg=%.9f   atan(4097*v) deg=%.9f"%(math.degrees(math.atan(4096*v)),math.degrees(math.atan(4097*v))))
print("R-D7 table ranges: tan [0x85d0a4,0x85f0a4) len2048 ; angle [0x8610b4,0x8650b8) len4097 ; overlap=%s"%(
    not (0x85f0a4<=0x8610b4 or 0x8650b8<=0x85d0a4)))
print("R-D8 0x7e1748 f32=%r f64=%r  0x7e1740=%r 0x7e1750=%r"%(f32(0x7e1748),
    struct.unpack('<d',data[r2o(0x7e1748):r2o(0x7e1748)+8])[0], f32(0x7e1740), f32(0x7e1750)))
