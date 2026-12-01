# R287 开局侦察：分发器调用点、6 个直连处理函数入口/长度、槽字段读写概貌
import pefile, capstone, struct, hashlib
PE='ra2bench/gamemd.exe'
raw=open(PE,'rb').read()
print('SHA256', hashlib.sha256(raw).hexdigest(), 'SIZE', len(raw))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va)
    return None if t is None else t[3]+(va-t[1])
def backed(va):
    t=sec_of(va); return t is not None and (va-t[1])<t[4]
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
print('SECTIONS', [(t[0],hex(t[1]),hex(t[2])) for t in secs])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
# 1) 分发器全文
ins=dec(0x6d0680,0x6d09b6)
print('DISPATCH n=',len(ins),'end=',hex(ins[-1][0]+ins[-1][1]) if ins else None)
calls=[(hex(a),m,o) for a,s,m,o in ins if m in ('call','jmp')]
print('DISPATCH call/jmp count', len(calls))
for c in calls: print('  ',c)
