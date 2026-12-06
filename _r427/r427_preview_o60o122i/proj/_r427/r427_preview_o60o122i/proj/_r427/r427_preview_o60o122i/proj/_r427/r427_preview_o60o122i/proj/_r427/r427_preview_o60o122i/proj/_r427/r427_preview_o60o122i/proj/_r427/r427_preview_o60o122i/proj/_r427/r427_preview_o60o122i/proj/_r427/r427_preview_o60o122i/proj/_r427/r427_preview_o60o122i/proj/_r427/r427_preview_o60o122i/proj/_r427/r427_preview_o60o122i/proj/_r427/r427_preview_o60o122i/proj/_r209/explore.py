import os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
os.makedirs(ROOT+'/_r209', exist_ok=True)
print('=== pe185.py ===')
print(open(ROOT+'/_r185/pe185.py').read()[:6000])
import pefile
from capstone import *
from capstone.x86 import *
pe=pefile.PE(ROOT+'/ra2bench/gamemd.exe')
IB=pe.OPTIONAL_HEADER.ImageBase
data=open(ROOT+'/ra2bench/gamemd.exe','rb').read()
def r2o(va):
    rva=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            o=s.PointerToRawData+(rva-s.VirtualAddress)
            if o<len(data): return o
    return None
def cstr(va):
    o=r2o(va)
    if o is None: return None
    e=data.find(b'\0',o)
    if e<0 or e-o>200: return None
    return data[o:e].decode('latin1')
def where(va):
    rva=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize:
            return s.Name.decode().rstrip('\0')
    return '?'
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
for name,start,end in [('load',0x6f1090,0x6f1542),('save',0x6f1550,0x6f1861)]:
    blob=data[r2o(start):r2o(start)+(end-start)]
    insns=list(md.disasm(blob,start))
    print(f'=== {name} insns={len(insns)} bytes={end-start} ===')
    with open(ROOT+f'/_r209/explore_{name}.asm','w') as f:
        for i in insns:
            f.write(f'{i.address:08x}  {i.bytes.hex():<20} {i.mnemonic:<8} {i.op_str}\n')
    print('--- pushed strings ---')
    ks=[]
    for i in insns:
        if i.mnemonic=='push' and i.operands and i.operands[0].type==X86_OP_IMM:
            v=i.operands[0].imm
            s=cstr(v)
            if s and where(v) in ('.data','.rdata') and 0<len(s)<60:
                ks.append(s)
                print(f'{i.address:08x} {v:08x} {where(v)} {s!r}')
    print('unique',len(set(ks)))
    print('--- rets ---')
    for i in insns:
        if i.mnemonic.startswith('ret'):
            print(f'{i.address:08x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    print('--- calls ---')
    for i in insns:
        if i.mnemonic=='call':
            print(f'{i.address:08x} {i.op_str}')
