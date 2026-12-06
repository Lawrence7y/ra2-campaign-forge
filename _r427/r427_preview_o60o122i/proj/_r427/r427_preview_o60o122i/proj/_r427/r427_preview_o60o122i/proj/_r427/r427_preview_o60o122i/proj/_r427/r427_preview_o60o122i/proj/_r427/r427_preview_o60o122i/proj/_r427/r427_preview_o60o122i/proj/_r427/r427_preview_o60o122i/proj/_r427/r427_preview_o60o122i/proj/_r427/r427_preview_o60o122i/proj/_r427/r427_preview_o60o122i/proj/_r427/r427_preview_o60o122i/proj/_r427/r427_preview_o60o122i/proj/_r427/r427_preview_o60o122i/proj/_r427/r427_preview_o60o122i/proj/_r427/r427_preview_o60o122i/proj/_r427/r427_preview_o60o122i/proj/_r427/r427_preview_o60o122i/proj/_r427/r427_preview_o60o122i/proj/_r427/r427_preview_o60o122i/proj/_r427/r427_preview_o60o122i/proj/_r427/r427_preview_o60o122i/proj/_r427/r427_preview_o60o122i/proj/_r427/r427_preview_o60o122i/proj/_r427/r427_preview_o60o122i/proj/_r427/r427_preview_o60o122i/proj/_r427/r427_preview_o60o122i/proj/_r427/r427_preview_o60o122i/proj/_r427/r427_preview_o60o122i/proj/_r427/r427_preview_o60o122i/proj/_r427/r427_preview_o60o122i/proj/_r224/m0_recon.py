import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# global rel32 call/jmp graph over .text (linear)
edges={}
i=0;n=len(buf)
while i<n-5:
    b=buf[i]
    if b in (0xE8,0xE9):
        src=TVA+i; tgt=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        if TVA<=tgt<TVA+TRSZ: edges.setdefault(tgt,[]).append(src)
        i+=5; continue
    i+=1
for t in (0x7c7371,0x7c7350,0x7c7428,0x7c77f0,0x7c7bc0,0x7c6620):
    print("callers 0x%x:"%t,[hex(x) for x in edges.get(t,[])])
# dword literal + disp32 references for two globals
for g in (0x87f90c,0x87f910,0x8759a8,0x8759ac):
    lit=[];i=0
    while i<n-4:
        if struct.unpack('<I',buf[i:i+4])[0]==g: lit.append(TVA+i)
        i+=1
    print("imm32/dword-literal 0x%x: %d %s"%(g,len(lit),[hex(x) for x in lit[:12]]))
print("--- 0x7c7371 head 64 bytes ---")
print(data[f2o(0x7c7371):f2o(0x7c7371)+64].hex())
print("--- 0x7c7350 head 48 ---")
print(data[f2o(0x7c7350):f2o(0x7c7350)+48].hex())
