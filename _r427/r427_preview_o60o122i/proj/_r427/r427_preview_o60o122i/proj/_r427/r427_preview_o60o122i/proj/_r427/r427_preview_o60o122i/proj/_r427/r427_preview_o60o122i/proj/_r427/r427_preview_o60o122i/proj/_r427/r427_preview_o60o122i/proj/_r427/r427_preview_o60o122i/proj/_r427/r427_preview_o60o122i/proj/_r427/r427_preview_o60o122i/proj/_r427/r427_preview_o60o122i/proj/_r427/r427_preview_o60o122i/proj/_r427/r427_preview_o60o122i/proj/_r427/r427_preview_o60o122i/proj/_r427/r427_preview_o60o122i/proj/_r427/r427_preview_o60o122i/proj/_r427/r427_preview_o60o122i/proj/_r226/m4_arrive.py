import capstone,struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
TG={0x7c2d00:'A',0x7c3750:'B',0x7c2c60:'C',0x7c30d0:'D',0x7c3740:'E'}
arr={k:[] for k in TG}
align={k:0 for k in TG}
n=0
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1; a,sz,mn,ops=i[0],i[1],i[2],i[3] or ''
        if mn in ('call','jmp') or mn.startswith('j'):
            t=ops.strip()
            if t in ('ecx','eax','edx','ebx','esi','edi'):
                continue
            if t.startswith('0x'):
                try: v=int(t.split(',')[0],16)
                except: continue
                if v in arr: arr[v].append((a,mn,t))
    addr=end
print("lite instr total",n)
for k,v in arr.items():
    print("  %08x (%s) rel32/jcc arrivals: %d"%(k,TG[k],len(v)), [('%08x'%a,mn) for a,mn,t in v][:10])
# vtable membership: .rdata dwords pointing into .text range 0x7c0000-0x7e1000
seg=data[0x3e1000:0x3e1000+0x31000]
hits=[]
for k in range(0,len(seg)-3):
    v=struct.unpack('<I',seg[k:k+4])[0]
    if 0x7c2000<=v<0x7c5000 and v%1==0:
        hits.append((0x7e1000+k,v))
print("  .rdata dwords pointing into [0x7c2000,0x7c5000):",len(hits))
print("  targets:",sorted(set('%08x'%v for _,v in hits))[:40])
