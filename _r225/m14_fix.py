import struct,re,capstone,pefile,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
print("== E1: why m13 C2 said 1 per section ==")
pe=pefile.PE(P,fast_load=True)
for s in pe.sections:
    print("  %-8s VA=%08x raw_off=%08x raw_size=%08x vsize=%08x"%(s.Name.rstrip(b'\0').decode(),
        s.VirtualAddress+0x400000, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize))
pat=struct.pack('<I',0x7bea40)
for s in pe.sections:
    raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    occ=[m.start() for m in re.finditer(re.escape(pat),raw)]
    print("  %-8s count=%d offs=%s"%(s.Name.rstrip(b'\0').decode(),len(occ),['%08x'%(s.PointerToRawData+k) for k in occ][:6]))
print("  TOTAL file-wide occurrences of dword 0x7bea40:", len(re.findall(re.escape(pat),data)))
print()
print("== E2: fixed byte asserts ==")
def hx(a,n): return data[f2o(a):f2o(a)+n].hex()
print("  0x7be71f:",hx(0x7be71f,6), " expect 83e902 0f8502010000  ->", hx(0x7be71f,3),hx(0x7be722,6))
print("  0x7be7da:",hx(0x7be7da,5), " expect 80f904 754b ->", hx(0x7be7da,3),hx(0x7be7dd,2))
print()
print("== E3: structural diff of 0x7bf0b0 vs 0x7bf190 (instruction aligned) ==")
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
def ins(lo,hi):
    return [(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in md.disasm(data[f2o(lo):f2o(hi)],lo)]
A=ins(0x7bf0b0,0x7bf134); B=ins(0x7bf190,0x7bf20b)
print("  A: %d insns, B: %d insns"%(len(A),len(B)))
sa=[x[1]+'|'+x[2] for x in A]; sb=[x[1]+'|'+x[2] for x in B]
import difflib
for line in difflib.unified_diff(sa,sb,'A@7bf0b0','B@7bf190',lineterm='',n=1):
    print("   "+line)
print()
print("== E4: 0x7be940 and 0x7bea80 bodies ==")
def body(lo,tag):
    print("  --- %s 0x%x ---"%(tag,lo))
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+0x400],lo):
        print("   %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); end=i.address+i.size
        if i.mnemonic in ('ret','retf'): break
    print("   len %d"%(end-lo))
body(0x7be940,'0x7be940')
body(0x7bea80,'0x7bea80')
body(0x7befe0,'0x7befe0')
