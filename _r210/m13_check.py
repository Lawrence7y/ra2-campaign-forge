# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
def show(va,n=26,lb=''):
    print('--- %s 0x%08x ---'%(lb,va))
    o=r2o(va)
    for k in md.disasm(RAW[o:o+n*8],va):
        print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
show(0x429360,20,'ApplicationClass slot0 (installed QI? )')
show(0x4f4230,14,'GScreenClass vptr write ctx 0x4f4233')
show(0x4e7dc0,12,'VersionClass installer 0x4e7de0 ctx')
def relcallers(t):
    n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; r=[]
    i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel==t: r.append((hex(va),'E8' if RAW[i]==0xe8 else 'E9'))
        i+=1
    return r
print('== rel32 callers ==')
for t,lb in ((0x7cbdaf,'CRT init table runner (0x812000)'),(0x7cbed3,'table walker'),(0x429360,'AppClass slot0'),(0x4f4240,'GScreen slot0'),(0x6bb9a0,'78-CLSID registrar')):
    print('   0x%08x %-34s <- %s'%(t,lb,relcallers(t)))
print('== is 0x42920x inside CreateInstance of 0x429270? ==')
print('   AppClass installer 0x429200: is it a named stub also in init table? index=%d'%((0x8125d4-0x812004)//4))
print('   0x8125d4 value = 0x%08x'%(dw(0x8125d4) or 0))
print('== init table entries pointing at 0x429200/0x4e7ce0 neighbours ==')
for a in range(0x8125c8,0x8125e0,4): print('   0x%x -> 0x%08x'%(a,dw(a) or 0))
for a in range(0x8132b0,0x8132c0,4): print('   0x%x -> 0x%08x'%(a,dw(a) or 0))
