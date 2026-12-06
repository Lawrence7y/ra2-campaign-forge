import struct, pefile, bisect, json
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs and (va-rva)<rs:
            o=pr+(va-rva); return data[o:o+n]
    return b''
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
import re
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t(?:[0-9a-f]{2} )+\s*\t(.*)$')
ins=[]
for ln in open('/tmp/text_r265.txt',errors='replace'):
    m=pat.match(ln)
    if m: ins.append((int(m.group(1),16), m.group(2).strip()))
ins.sort(); A=[a for a,_ in ins]
idx=bisect.bisect_left
mn=lambda t:t.split()[0] if t else ''
fsl=sorted({ins[i+1][0] for i in range(len(ins)-1) if mn(ins[i][1]) in ('ret','int3')})
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
WRM={'mov','movzx','movsx','fst','fstp','fist','fistp','fisttp','xchg','inc','dec','add','sub','or','and','xor','not','neg','shl','shr','sar','imul','div','idiv'}
for t in ():
    pass
def classify(t):
    pat4=struct.pack('<I',t); out=[]; i=0
    while True:
        i=raw.find(pat4,i)
        if i<0: break
        out.append(TB+i); i+=1
    rows=[]
    for h in out:
        code=rd(h-16,40); best=None
        for i2 in md.disasm(code,h-16):
            if i2.address<=h<i2.address+i2.size: best=i2; break
            if i2.address>h: break
        if best is None:
            rows.append(dict(hit=h, ia=None, txt='', cls='MISALIGN', f=None)); continue
        cls='?'
        ops=best.operands
        def memt(o):
            return o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and (o.mem.disp&0xffffffff)==t
        if ops:
            if memt(ops[0]):
                cls = 'W' if best.mnemonic in WRM else ('R' if best.mnemonic in ('cmp','test','push','call','jmp') else 'RW?')
            elif len(ops)>1 and memt(ops[1]):
                cls='R'
            elif len(ops)>1 and ops[1].type==X86_OP_IMM and (ops[1].imm&0xffffffff)==t:
                cls='IMMVAL'
            elif ops[0].type==X86_OP_IMM and (ops[0].imm&0xffffffff)==t:
                cls='IMMVAL'
            elif len(ops)>1 and ops[1].type==X86_OP_MEM and ops[1].mem.base==0:
                cls='OTHERABS'
            else: cls='OTHER'
        rows.append(dict(hit=h, ia=best.address, txt='%s %s'%(best.mnemonic,best.op_str), cls=cls, f=func_of(best.address)))
    return rows
SLOTS=[0x87e180,0x87e250,0x87e1b8,0x87e190,0x87e1a0,0x87e1a8,0x87e1b0,0x87e238,0x87e240,0x87e248,0x87e260,0x87e268,0x87e270,0x87e274,0x87e278,0x87e27c,0x87e280,0x87e288,0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4,0x87e2b8,0x87e2bc,0x87e2c0,0x87e1c0]
res={}
for t in SLOTS:
    r=classify(t); res['%08x'%t]=r
    c=Counter(x['cls'] for x in r); fns=sorted({'%x'%x['f'] for x in r if x['f']})
    print('%08x n=%3d %-34s funcs=%-3d %s'%(t,len(r),str(dict(c)),len(fns),' '.join(fns[:14])))
json.dump(res, open('m7.json','w'), indent=0)
print('--- detail for 11 gap slots ---')
for t in (0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4):
    print('== %08x'%t)
    for x in res['%08x'%t]:
        print('   hit %08x  ia %s  f %s  %-4s  %s'%(x['hit'], ('%08x'%x['ia'] if x['ia'] else '-'), ('%08x'%x['f'] if x['f'] else '-'), x['cls'], x['txt']))
