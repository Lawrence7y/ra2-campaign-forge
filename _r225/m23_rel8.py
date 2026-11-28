import struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
txt=data[f2o(TEXT_LO):f2o(TEXT_HI)]
TG=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230,0x7c3eb0,0x7c3d60,0x7c6fc8]
print("== rel8 (eb) and jcc (70..7f) arrival scan over .text ==")
res={t:[] for t in TG}
for off in range(len(txt)-2):
    b=txt[off]
    src=TEXT_LO+off
    if b==0xeb:
        dst=src+2+struct.unpack('<b',txt[off+1:off+2])[0]
        if dst in res: res[dst].append((src,'eb'))
    elif 0x70<=b<=0x7f:
        dst=src+2+struct.unpack('<b',txt[off+1:off+2])[0]
        if dst in res: res[dst].append((src,'j%x'%(b&0xf)))
for t in TG:
    print("   %08x  %d  %s"%(t,len(res[t]),['%08x/%s'%x for x in res[t]][:8]))
print()
print("== sanity: what does the byte 0x7c at 0x7c400a actually decode to? ==")
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
for src in (0x7c400a,):
    for i in md.disasm(data[f2o(src):f2o(src)+8],src):
        print("   %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); break
print("   byte at 0x7c400a = 0x%02x  (audit G1 claimed a rel8 'arrival' at 0x7c3eb0 from 8142474)"%data[f2o(0x7c400a)])
print("   0x7c400a + 2 + 0x7c = 0x%x  (NOT 0x7c3eb0)"%(0x7c400a+2+0x7c))
