import capstone, pefile, struct, re
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(va,size,label=""):
    print("\n==== %s %08x ===="%(label,va))
    for a,sz,mn,op in md.disasm_lite(data[r2o(va):r2o(va)+size],va):
        print("%08x: %-30s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x533f40,0x90,"slot8 exec-by-name func body")
show(0x55e000,0x40,"0x55e015 context")
# globals census: 0x87f668, 0x87f65c
for t,name in [(0x87f668,"cnt_87668"),(0x87f65c,"arr_8765c"),(0x87f660,"g_87660"),(0x87f664,"g_87664"),(0x87f66c,"g_8766c")]:
    p=struct.pack("<I",t); idx=0; hits=[]
    while True:
        i=data.find(p,idx)
        if i<0: break
        hits.append(i); idx=i+1
    print("\n%08x %-10s dword-imm total=%d"%(t,name,len(hits)))
