import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TG=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230,0x7be940,0x7bea80,0x7befe0]
TEXT_LO,TEXT_HI=0x401000,0x7e1000
txt=data[f2o(TEXT_LO):f2o(TEXT_HI)]
print("== exhaustive arrival scan over .text raw bytes ==")
res={t:{'rel32':0,'rel8':0,'rel8jcc':0} for t in TG}
for off in range(len(txt)-6):
    b=txt[off]
    if b in (0xe8,0xe9):
        dst=TEXT_LO+off+5+struct.unpack('<i',txt[off+1:off+5])[0]
        if dst in res: res[dst]['rel32']+=1
    elif b==0x0f and 0x80<=txt[off+1]<=0x8f:
        dst=TEXT_LO+off+6+struct.unpack('<i',txt[off+2:off+6])[0]
        if dst in res: res[dst]['rel32']+=1
    elif b==0xeb:
        dst=TEXT_LO+off+2+struct.unpack('<b',txt[off+1:off+2])[0]
        if dst in res: res[dst]['rel8']+=1
    elif 0x70<=b<=0x7f:
        dst=TEXT_LO+off+2+struct.unpack('<b',txt[off+1:off+2])[0]
        if dst in res: res[dst]['rel8jcc']+=1
for t in TG: print("   %08x  %s"%(t,res[t]))
print()
print("== .detour section dump (0x3000 bytes) head ==")
det=data[0x497000:0x497000+0x3000]
print("   nonzero bytes:",sum(1 for x in det if x!=0),"of",len(det))
print("   first 64:",det[:64].hex())
print()
print("== instruction-level diff 0x7bea40 vs 0x7bf140 ==")
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
def ins(lo,hi): return [(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in md.disasm(data[f2o(lo):f2o(hi)],lo)]
A=ins(0x7bea40,0x7bea79); B=ins(0x7bf140,0x7bf183)
print("   A %d insns / %d B, bytes %d vs %d"%(len(A),len(B),0x7bea79-0x7bea40,0x7bf183-0x7bf140))
import difflib
sa=[x[1]+'|'+x[2] for x in A]; sb=[x[1]+'|'+x[2] for x in B]
for line in difflib.unified_diff(sa,sb,'A','B',lineterm='',n=0): print("    "+line)
