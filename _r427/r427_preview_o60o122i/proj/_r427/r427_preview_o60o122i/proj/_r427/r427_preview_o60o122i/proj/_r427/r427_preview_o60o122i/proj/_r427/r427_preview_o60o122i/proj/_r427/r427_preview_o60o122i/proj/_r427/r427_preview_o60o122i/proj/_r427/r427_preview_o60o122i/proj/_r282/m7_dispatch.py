#!/usr/bin/env python3
# R282 main: (1) exact dump of MouseClass ctor 0x40d290 with all vptr stores;
# (2) refine the "who dispatches slot 0" question for INoticeSink (bool f(a,b), ret 8):
#     find call dword ptr [reg+disp] whose return (al) is tested within the next 3 insns.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

def ctor_mouse():
    o=sec_of(0x40d290)[1]
    print('=== MouseClass-family ctor 0x40d290 (+0xa0 bytes) ===')
    for ins in md.disasm(B[o:o+0xa0],0x40d290):
        txt='%s %s'%(ins.mnemonic,ins.op_str)
        mark=''
        raw=ins.bytes
        if len(raw)>=10 and raw[0]==0xc7 and (raw[1]>>6)==2:
            imm=struct.unpack_from('<I',raw,6)[0]
            if 0x7e1000<=imm<0x7e1000+0x30074: mark='   <-- vptr store'
        print('  0x%x  %-26s %-34s%s'%(ins.address,raw.hex(' '),txt,mark))
    print('  --- is 0x40d290 reachable only via abstract ctor? check padding before ---')
    o2=sec_of(0x40d270)[1]
    print('  bytes 0x40d260..0x40d292:', B[o2-0x10:o2+0x22].hex(' '))

def slot0_al_test():
    """stream .text: call dword ptr [reg+disp] followed within 3 insns by test/or/cmp on al."""
    from common import raw_span
    tb=sec_of(0x401000)[1]; TSZ=0x3df38d; text=B[tb:tb+TSZ]
    out=collections.Counter(); samples=collections.defaultdict(list)
    pos=0
    while pos<TSZ:
        chunk=text[pos:pos+0x8000]
        pend=None; pendn=0
        for ins in md.disasm(chunk,0x401000+pos):
            if pendn>0:
                pendn-=1
                if ins.mnemonic in ('test','or','cmp','movzx') and 'al' in ins.op_str.split(',')[0].strip():
                    out[pend]+=1
                    if len(samples[pend])<4: samples[pend].append((ins.address,ins.mnemonic+' '+ins.op_str))
                    pend=None
                elif pendn==0: pend=None
            if ins.mnemonic=='call' and ins.operands[0].type==X86_OP_MEM:
                m=ins.operands[0].mem
                if m.base!=0 and m.index==0 and 0<m.disp<0x10000:
                    pend=m.disp; pendn=3
        pos+=0x8000
        del chunk
    print('=== call [reg+disp] with al tested within 3 insns: disp histogram top15 ===')
    print('  ', out.most_common(15))
    print('  total_sites %d'%sum(out.values()))
    for k,v in out.most_common(6):
        print('   disp 0x%x : %d  samples %s'%(k,v,samples[k]))

def ovr():
    print('=== INoticeSink overrides ===')
    for va in (0x41bc30,0x522a60,0x746100):
        o=sec_of(va)[1]
        print(' --- 0x%x'%va)
        n=0
        for ins in md.disasm(B[o:o+0x60],va):
            print('    0x%x %-22s %s %s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str))
            n+=1
            if ins.mnemonic in ('ret','retf') or n>14: break

ctor_mouse(); slot0_al_test(); ovr()
