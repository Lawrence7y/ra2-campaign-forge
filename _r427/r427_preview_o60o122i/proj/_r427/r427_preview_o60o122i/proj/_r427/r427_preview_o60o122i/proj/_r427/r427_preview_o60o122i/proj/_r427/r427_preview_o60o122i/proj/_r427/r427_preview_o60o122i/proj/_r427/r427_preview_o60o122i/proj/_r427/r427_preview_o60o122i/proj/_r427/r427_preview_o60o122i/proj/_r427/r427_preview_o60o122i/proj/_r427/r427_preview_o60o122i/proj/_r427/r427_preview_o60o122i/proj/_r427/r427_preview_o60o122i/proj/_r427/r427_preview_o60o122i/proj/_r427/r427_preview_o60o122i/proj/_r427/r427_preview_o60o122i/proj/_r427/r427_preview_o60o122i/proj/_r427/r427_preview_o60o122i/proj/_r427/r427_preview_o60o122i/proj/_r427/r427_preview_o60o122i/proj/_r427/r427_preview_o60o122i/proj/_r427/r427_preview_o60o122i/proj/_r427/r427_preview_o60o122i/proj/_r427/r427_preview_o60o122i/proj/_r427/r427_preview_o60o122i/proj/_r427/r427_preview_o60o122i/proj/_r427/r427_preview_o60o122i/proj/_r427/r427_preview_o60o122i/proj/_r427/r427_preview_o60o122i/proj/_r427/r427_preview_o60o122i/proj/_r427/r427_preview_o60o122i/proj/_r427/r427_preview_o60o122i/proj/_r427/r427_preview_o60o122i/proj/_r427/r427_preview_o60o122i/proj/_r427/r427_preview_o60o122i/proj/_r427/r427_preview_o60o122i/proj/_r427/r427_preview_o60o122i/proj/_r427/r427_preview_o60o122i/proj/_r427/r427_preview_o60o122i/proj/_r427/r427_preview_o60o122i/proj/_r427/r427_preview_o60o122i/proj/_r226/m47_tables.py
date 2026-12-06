import struct,hashlib,capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== 0x7bf374 jump table (9 entries, from cmp ecx,8 / ja) ===")
for k in range(9):
    a=0x7bf374+4*k
    v=struct.unpack('<I',data[f2o(a):f2o(a)+4])[0]
    print("   case %d  @%08x -> %08x %s"%(k+1,a,v,'.text' if 0x401000<=v<0x7e1000 else '??'))
print()
print("=== strings at 0x84e7c0 / 0x84e7c4 ===")
for a in (0x84e7c0,0x84e7c4,0x84e7ec):
    s=data[f2o(a):f2o(a)+40]
    z=s.split(b'\0')[0]
    print("   %08x  %r"%(a,z))
print()
print("=== factory descriptor copy: 0x7c2648..0x7c2656 (rep movsd count 0x22 from esi) ===")
for i in md.disasm(data[f2o(0x7c2640):f2o(0x7c2672)],0x7c2640):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("   => 0x22 dwords = %d B copied from [esi] to [ebx+0x40]"%(0x22*4))
print()
print("=== 0x7bf240: which switch cases map to what (first insn of each target) ===")
for k in range(9):
    a=0x7bf374+4*k
    v=struct.unpack('<I',data[f2o(a):f2o(a)+4])[0]
    ins=list(md.disasm(data[f2o(v):f2o(v)+12],v))[:2]
    print("   case %d -> %08x  %s"%(k+1,v,' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in ins)))
