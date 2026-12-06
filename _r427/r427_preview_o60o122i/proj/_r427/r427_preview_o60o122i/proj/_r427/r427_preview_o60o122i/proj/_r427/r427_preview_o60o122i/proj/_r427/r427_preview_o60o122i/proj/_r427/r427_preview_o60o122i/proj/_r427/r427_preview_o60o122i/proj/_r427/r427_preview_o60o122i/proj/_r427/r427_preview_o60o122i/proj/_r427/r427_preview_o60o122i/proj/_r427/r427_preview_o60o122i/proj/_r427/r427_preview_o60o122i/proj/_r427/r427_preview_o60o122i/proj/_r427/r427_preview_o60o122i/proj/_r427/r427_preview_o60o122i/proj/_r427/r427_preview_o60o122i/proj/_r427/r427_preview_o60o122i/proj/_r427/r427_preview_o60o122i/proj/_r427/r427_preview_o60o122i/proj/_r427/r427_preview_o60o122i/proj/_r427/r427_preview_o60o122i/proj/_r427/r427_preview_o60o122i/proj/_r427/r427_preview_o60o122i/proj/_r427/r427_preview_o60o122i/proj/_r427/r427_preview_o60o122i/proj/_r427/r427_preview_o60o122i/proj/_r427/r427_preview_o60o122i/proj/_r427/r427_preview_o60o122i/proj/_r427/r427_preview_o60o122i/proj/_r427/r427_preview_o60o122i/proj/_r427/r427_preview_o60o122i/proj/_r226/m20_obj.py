import capstone,hashlib,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== A: allocator 0x7be5d0 jump table @0x7be620 (5 dwords) ===")
tab=[struct.unpack('<I',data[f2o(0x7be620)+4*k:f2o(0x7be620)+4*k+4])[0] for k in range(5)]
print("  ",['%08x'%t for t in tab])
print("  same in .text? all in .text:",all(0x401000<=t<0x7e1000 for t in tab))
print()
print("=== B: 4 alloc sites in factory 0x7c2590 (bytes incl. following call) ===")
for a in (0x7c25e9,0x7c260a,0x7c2629,0x7c2685):
    print("  site %08x: %s"%(a,data[f2o(a):f2o(a)+26].hex()))
    for i in md.disasm(data[f2o(a):f2o(a)+26],a):
        print("     %08x %-14s %-6s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== C: field census over factory+registrar+consumers, and obj size check 0x7dc ===")
def fields(lo,hi,base_vars):
    out={}
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        for m in re.finditer(r'\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+))?\]', i.op_str or ''):
            b=m.group(1); o=m.group(2)
            if b in base_vars and o:
                v=int(o,16); out.setdefault(v,[]).append(i.address)
    return out
tot={}
for tag,lo,hi,bv in (("factory",0x7c2590,0x7c2c5f,{'ebx'}),
                    ("registrar",0x7be670,0x7be759,{'esi','edi'}),
                    ("consA",0x7c2d00,0x7c30bf,{'esi'}),
                    ("consB",0x7c3750,0x7c37f0,{'esi'})):
    f=fields(lo,hi,bv)
    print("  %-10s fields=%d max off=0x%x"%(tag,len(f),max(f) if f else -1))
    for k in sorted(f): tot.setdefault(k,[]).append((tag,len(f[k])))
mx=max(tot)
print("  UNION max field offset = 0x%x ; obj size = 0x%x ; fits = %s"%(mx,0x7dc,mx<0x7dc))
print("  union offsets >=0x700:",['0x%x'%k for k in sorted(tot) if k>=0x700])
print("  fields present in >=2 components:")
for k in sorted(tot):
    if len(tot[k])>=2: print("     +0x%03x %s"%(k,tot[k]))
