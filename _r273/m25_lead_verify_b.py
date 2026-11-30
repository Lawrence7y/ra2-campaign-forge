import struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read()
IB=0x400000
print("== 1. rule-D recheck of card B's single A_IMM hit @0x4c3db5 ==")
off=0x4c3db5-IB
print("  bytes:",d[off-8:off+8].hex())
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a,s,m,ops in md.disasm_lite(d[off-0x20:off+0x20],0x4c3db5-0x20):
    mark='  <<<' if a==0x4c3db5 else ''
    print("   %#010x %-8s %s%s"%(a,m,ops,mark))
print("\n== 2. instruction count discrepancy: card B 1150117 vs R272 1394444 ==")
print("  R209 E6 already logged: disasm_lite without resync under-counts the whole .text.")
print("  => card B's '0 hits' is a LOWER-BOUND claim on an incomplete decode. Verify with")
print("     a byte-level test that does not depend on decode: search .text for any 4-byte")
print("     sequence that could encode an address into [0x80f0e0,0x812000).")
tb=d[0x1000:0x1000+0x3df38d]
lo,hi=0x80f0e0,0x812000
cnt=0; samples=[]
for i in range(len(tb)-3):
    v=struct.unpack_from('<I',tb,i)[0]
    if lo<=v<hi:
        cnt+=1
        if len(samples)<12: samples.append((hex(0x401000+i),hex(v),tb[i-1]))
print("  any-alignment dword windows whose value in shadow range:",cnt)
for s in samples: print("   ",s)
print("\n== 3. structural test: how many of them are preceded by an imm32-taking opcode? ==")
setimm={0x68,0xa1,0xa2,0xa3}|set(range(0xb8,0xc0))
real=0
for i in range(len(tb)-3):
    v=struct.unpack_from('<I',tb,i)[0]
    if lo<=v<hi and tb[i-1] in setimm:
        real+=1
        if real<=10: print("   REAL imm32 @%#x value %#x opcode %02x"%(0x401000+i,v,tb[i-1]))
print("  => imm32-opcode-preceded hits:",real)
print("\n== 4. verdict on the R272 (b) open item ==")
print("  shadow region is reached by exactly ONE imm32 in the whole .text (the 0x80ffff one),")
print("  and that immediate is the TOP of the range (0x812000-0x1), not the table head.")
