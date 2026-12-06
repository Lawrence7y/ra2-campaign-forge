import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x7c269d,0x7c2720,'after descriptor copy: string parse + 2nd copy')
print()
print("=== .data strings around 0x84e7c0 (VQA banner) ===")
seg=data[f2o(0x84e6c0):f2o(0x84e900)]
st=0; out=[]
while st<len(seg):
    e=seg.find(b'\0',st)
    if e<0: break
    s=seg[st:e]
    if len(s)>=4 and all(32<=c<127 for c in s): out.append((0x84e6c0+st,s))
    st=e+1
for a,s in out[:25]: print("   %08x  %r"%(a,s))
print()
print("=== factory writes to ebx+0x100..0x10a? all [ebx+0x1..] stores ===")
for i in md.disasm(data[f2o(0x7c2590):f2o(0x7c2c54)],0x7c2590):
    o=(i.op_str or '').replace(' ','')
    if i.mnemonic in ('mov','or','and') and o.split(',')[0].startswith(('byteptr[ebx+0x1','wordptr[ebx+0x1','dwordptr[ebx+0x1')):
        print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
