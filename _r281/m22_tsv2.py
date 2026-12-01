import sys,capstone,pefile,hashlib
sys.path.insert(0,'_r279')
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(EXE,'rb').read()
sec=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
va0=IB+sec.VirtualAddress; raw=sec.PointerToRawData; sz=sec.SizeOfRawData
blob=data[raw:raw+sz]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.skipdata=True
out=open('_r281/insn2.tsv','w')
n=0; bad=0
for ins in md.disasm_lite(blob, va0):
    a,size,mn,op=ins
    out.write(f"{a:x}\t{blob[a-va0:a-va0+size].hex()}\t{mn}\t{op}\n"); n+=1
    if mn=='.byte': bad+=1
out.close()
print("text",hex(va0),hex(sz),"insns",n,"dotbyte",bad)
print("sha256 insn2", hashlib.sha256(open('_r281/insn2.tsv','rb').read()).hexdigest()[:16])
