import struct,hashlib,capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
SECS=[(".text",0x401000,0x1000,0x3e0000),(".rdata",0x7e1000,0x3e1000,0x31000),
      (".data",0x812000,0x412000,0x6c000),(".rsrc",0xb7a000,0x47e000,0x19000),(".detour",0xb93000,0x497000,0x3000)]
def a2o(a):
    for n,va,off,sz in SECS:
        if va<=a<va+sz: return off+(a-va),n
    return None,None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for vt,label in ((0x7f6bf4,'container obj+0x00 (from 0x75ea3f)'),(0x7ed9bc,'container obj+0x1f0 (from 0x75ea25)')):
    o,n=a2o(vt); print("=== vtable %s @%08x (in %s) first 12 dwords ==="%(label,vt,n))
    for k in range(12):
        a=vt+4*k; oo,_=a2o(a)
        if oo is None: break
        v=struct.unpack('<I',data[oo:oo+4])[0]
        tag='.text' if 0x401000<=v<0x7e1000 else ('%s'%a2o(v)[1] if a2o(v)[1] else '??')
        ins=''
        if 0x401000<=v<0x7e1000:
            ii=list(md.disasm(data[a2o(v)[0]:a2o(v)[0]+8],v))[:1]
            ins=(' %s %s'%(ii[0].mnemonic,ii[0].op_str)) if ii else ''
        print("   +0x%02x %08x -> %08x (%s)%s"%(4*k,a,v,tag,ins))
    print()
print("=== is 0x7f6bf4 dword-referenced? (search .text/.data for it) ===")
pat=struct.pack('<I',0x7f6bf4); tot=0; hits=[]
for n,va,off,sz in SECS:
    seg=data[off:off+sz]; st=0
    while True:
        i=seg.find(pat,st)
        if i<0: break
        hits.append((n,va+i)); tot+=1; st=i+1
print("  count",tot,[('%s@%08x'%h) for h in hits][:10])
print()
print("=== 0x1f0 usage: reads of [reg+0x1f0] in .text ===")
addr=0x401000; c=0; ex=[]
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[a2o(addr)[0]:a2o(end)[0]],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if '+0x1f0]' in ops: c+=1; ex.append((a,mn,i[3]))
    addr=end
print("  total",c); [print("   %08x %-6s %s"%(a,mn,o)) for a,mn,o in ex[:12]]
