# -*- coding: utf-8 -*-
# 规则D：复算审计 #901 的八条判定
import pefile,struct
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
print("=== D-A4: idx1 0x403ce0..0x403d07 逐字节 ===")
o=r2o(0x403ce0)
print("bytes:",data[o:o+0x27].hex())
md=Cs(CS_ARCH_X86,CS_MODE_32)
for i in md.disasm(data[o:o+0x27],0x403ce0):
    print("  %08x  %-16s %-6s %s"%(i.address,data[r2o(i.address):r2o(i.address)+i.size].hex(),i.mnemonic,i.op_str))
print()
print("=== 关键字节核对 ===")
print("0x403cf1 处字节 =",data[r2o(0x403cf1):r2o(0x403cf1)+2].hex()," (dcc0 = fadd st(0),st(1) ; dcc0? 查表)")
# ground truth from objdump text (third party)
import subprocess
print()
print("=== 第三方 objdump (AT&T) 对 0x403cf1 的解读 ===")
out=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x403ce0','--stop-address=0x403d08','ra2bench/gamemd.exe'],capture_output=True,text=True).stdout
print(out)
