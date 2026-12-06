import struct
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
TV=0x401000
tb=data[0x1000:0x1000+0x3e0000]
def scan(disp_val, opcode):
    out=[]
    for i in range(len(tb)-10):
        if tb[i]==opcode:
            m=tb[i+1]
            if (m&0xC0)==0x80 and ((m>>3)&7)==0:
                d=struct.unpack("<I",tb[i+2:i+6])[0]
                if d==disp_val:
                    imm=struct.unpack("<I",tb[i+6:i+10])[0]
                    out.append((TV+i,imm,m))
    return out
print("== 修正 modrm 判据（mod=10 且 reg=0）后重扫 0x5518 ==")
s=scan(0x5518,0xC7)
print("  c7 /0 [reg+0x5518],imm32 站点:",len(s))
for va,imm,m in s: print("   %#x  mov [reg+0x5518],%#x  modrm=%#x"%(va,imm,m))
print()
print("== 对照：审计说 6 条，我 m12 用逐字节 find 找到 8 处 imm 0x5518，其中 3 处是 c7 存点 ==")
print("  我的 m12 只挑了 3 个（0x40d29b/0x5be9cd/0x6922cb）写进卡面，漏了 0x5bda68/0x5be0b4/0x5be9bd")
print()
print("== 全部 8 处 imm32==0x5518 的上下文逐个定性 ==")
pat=struct.pack("<I",0x5518); k=0
while True:
    p=tb.find(pat,k)
    if p<0: break
    va=TV+p
    print("   %#x  bytes: %s"%(va, data[0x1000+p-6:0x1000+p+8].hex(' ')))
    k=p+1
