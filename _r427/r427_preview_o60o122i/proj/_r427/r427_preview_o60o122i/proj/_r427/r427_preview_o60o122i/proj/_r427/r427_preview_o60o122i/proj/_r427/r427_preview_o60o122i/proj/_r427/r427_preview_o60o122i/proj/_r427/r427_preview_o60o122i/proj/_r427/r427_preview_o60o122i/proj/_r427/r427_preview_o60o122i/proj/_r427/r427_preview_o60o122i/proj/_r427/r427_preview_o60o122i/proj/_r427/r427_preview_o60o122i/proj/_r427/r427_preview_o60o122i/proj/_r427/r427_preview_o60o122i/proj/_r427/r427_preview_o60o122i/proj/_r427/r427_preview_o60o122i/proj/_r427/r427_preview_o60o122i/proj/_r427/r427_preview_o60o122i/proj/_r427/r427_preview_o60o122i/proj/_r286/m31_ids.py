import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1):
    out=[]; a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            out.append((ins.address,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: a+=1
    return out
# 0x80ef 是否被任何分支处理：逐条检查分配
ins=dis(0x6d0680,0x6d09b6)
print('=== range gates ===')
for a,m,o in ins:
    if m in ('jl','jge','jne','je','jg','jmp') and ('0x6d08' in o or '0x6d09' in o): print('  %08x %-4s %s'%(a,m,o))
print('  0x80d6..0x80ee count = %d'%(0x80ee-0x80d6+1))
print('  0xc0d6..0xc0ee count = %d'%(0xc0ee-0xc0d6+1))
print('  0x80ef in any cmp?', any(m=='cmp' and o=='eax, 0x80ef' for a,m,o in ins))
print('  branches after 0x80ef gate: 0x6d083d cmp 0x80f0, 0x6d08ee cmp 0x80f1')
print('=== [slot+0x2d] all operand sites (.text, chunked) ===')
TEXT=0x401000; END=0x7e1000; CH=0x10000
hits=[]; a=TEXT
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdl.detail=True; mdl.skipdata=True
import gc
while a<END:
    e=min(a+CH,END); blob=data[va2off(a):va2off(a)+CH+16]
    for i in mdl.disasm(blob,a):
        if i.address>=e: break
        if i.id==0: continue
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x2d and op.mem.index==0 and op.mem.base!=0:
                hits.append((i.address,i.mnemonic,i.op_str,bool(op.access&capstone.CS_AC_WRITE)))
    a=e; gc.collect()
print('  total [reg+0x2d] sites = %d'%len(hits))
for h in hits: print('    %08x %-7s %-34s %s'%(h[0],h[1],h[2],'W' if h[3] else 'R'))
