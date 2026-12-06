import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
TG={0x7c35c0,0x7c3670,0x7c3690,0x7c36c0,0x7c36d0,0x7c36f0,0x7c3710,0x7c3740}
arr={t:[] for t in TG}
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').strip()
        if mn in ('call','jmp') and ops.startswith('0x'):
            try: v=int(ops.split(',')[0],16)
            except: continue
            if v in arr: arr[v].append(a)
    addr=end
for t in sorted(TG):
    print("  %08x arrivals %d %s"%(t,len(arr[t]),['%08x'%x for x in arr[t]][:12]))
print()
print("=== .rdata dwords into .text [0x7c0000,0x7e1000) ===")
seg=data[0x3e1000:0x3e1000+0x31000]; hits=[]
for k in range(0,len(seg)-3,4):
    v=struct.unpack('<I',seg[k:k+4])[0]
    if 0x7c0000<=v<0x7e1000: hits.append((0x7e1000+k,v))
print("  count",len(hits),['%08x->%08x'%(a,b) for a,b in hits][:12])
