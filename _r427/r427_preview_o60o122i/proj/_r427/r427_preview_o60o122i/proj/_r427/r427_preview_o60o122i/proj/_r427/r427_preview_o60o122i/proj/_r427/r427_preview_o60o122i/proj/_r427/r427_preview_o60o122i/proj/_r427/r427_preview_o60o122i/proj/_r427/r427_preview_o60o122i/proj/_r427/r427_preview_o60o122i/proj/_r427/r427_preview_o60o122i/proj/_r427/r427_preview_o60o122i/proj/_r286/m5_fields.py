import pefile, capstone, struct, gc
from collections import defaultdict
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for n,vb,vs,pr in secs:
        if vb<=va<vb+vs: return (n,vb,vs,pr)
TEXT=0x401000; TEXTEND=0x7e038d; TOFF=sec_of(TEXT)[3]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
TARGETS={0x5518,0x551c,0x552c,0x5534,0x5538,0x5540,0x5544,0x5545,0x5546}
CH=0x10000
def scan(lo,hi,targets):
    hits=[]
    addr=lo
    while addr<hi:
        end=min(addr+CH,hi)
        chunk=data[TOFF+(addr-TEXT):TOFF+(end-TEXT)+16]
        for ins in md.disasm(chunk,addr):
            if ins.address>=end: break
            if ins.id==0: continue
            for op in ins.operands:
                if op.type==capstone.x86.X86_OP_MEM:
                    d=op.mem.disp
                    if d in targets:
                        w = bool(op.access & capstone.CS_AC_WRITE); r=bool(op.access & capstone.CS_AC_READ)
                        hits.append((ins.address,ins.mnemonic,ins.op_str,hex(d),'W' if w else ('R' if r else '?'),ins.size))
        addr=end; gc.collect()
    return hits
hits=scan(TEXT,TEXTEND,TARGETS)
print('total hits=%d (targets 0x5518/0x551c/0x552c/0x5534/0x5538/0x5540/0x5544/0x5545/0x5546)'%len(hits))
for h in hits: print('  %08x %-8s %-32s disp=%s %s sz=%d'%h)
g=defaultdict(list)
for h in hits: g[h[3]].append(h)
for k in sorted(g,key=lambda x:int(x,16)):
    print('disp=%s n=%d : %s'%(k,len(g[k]),' '.join('%08x(%s)'%(x[0],x[4]) for x in g[k])))
print('=== neg control: same scan with disp 0x5f5f5f set ===')
print(' n=%d'%len(scan(TEXT,TEXTEND,{0x5f5f5f,0x5f5f60})))
print('=== positive control: disp 0x2d (known many) ===')
print(' n=%d (expect >0)'%len(scan(TEXT,0x420000,{0x2d})))
