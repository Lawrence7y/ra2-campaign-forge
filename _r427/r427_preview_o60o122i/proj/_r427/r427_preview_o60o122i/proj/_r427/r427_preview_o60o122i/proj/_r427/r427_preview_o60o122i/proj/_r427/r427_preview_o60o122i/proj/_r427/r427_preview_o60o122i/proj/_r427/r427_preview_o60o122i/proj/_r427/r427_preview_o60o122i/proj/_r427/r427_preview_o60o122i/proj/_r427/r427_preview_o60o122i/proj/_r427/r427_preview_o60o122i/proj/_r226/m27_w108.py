import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
w=[];r=[]
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        for fld in ('+0x108]','+0xea]'):
            if fld in ops and (ops.startswith('byteptr[') or ops.startswith('wordptr[') or ops.startswith('dwordptr[') or '[e' in ops.split(',')[0]):
                pass
        if '+0x108]' in ops:
            is_store = ops.split(',')[0].endswith('+0x108]') and mn in ('mov','or','and','xor','add','sub','inc','dec')
            (w if (mn=='mov' and ops.startswith(('byteptr[','wordptr[','dwordptr['))) else r).append((a,mn,i[3]))
    addr=end
print("=== all instructions touching [reg+0x108] (writes first) ===")
for a,mn,o in sorted(w): print("  W %08x  %-6s %s"%(a,mn,o))
print("  --- writes total:",len(w))
print("=== reads ===")
for a,mn,o in sorted(r): print("  R %08x  %-6s %s"%(a,mn,o))
print("  --- reads total:",len(r))
