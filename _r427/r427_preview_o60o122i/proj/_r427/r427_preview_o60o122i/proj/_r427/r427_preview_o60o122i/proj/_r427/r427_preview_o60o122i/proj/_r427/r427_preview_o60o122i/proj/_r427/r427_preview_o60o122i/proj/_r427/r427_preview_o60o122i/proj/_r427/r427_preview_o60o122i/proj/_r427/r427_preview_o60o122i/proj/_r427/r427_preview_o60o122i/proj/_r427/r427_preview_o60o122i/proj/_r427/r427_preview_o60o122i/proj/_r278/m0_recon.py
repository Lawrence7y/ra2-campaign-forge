# R278 m0：两处 25 槽遍历循环周边代码全量反汇编 + 邻近函数边界（ret/0xCC 填充）探测
import pefile, capstone, hashlib, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
print('SHA256', hashlib.sha256(raw).hexdigest(), 'SIZE', len(raw))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
print('SECTIONS',[(t[0],hex(t[1]),hex(t[2])) for t in secs])
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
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
print('=== region 0x6d0380..0x6d0620 (loops) ===')
ins=dec(0x6d0380,0x6d0620)
for a,s,m,o in ins: print(hex(a),m,o)
print('=== padding/ret markers in 0x6cf000..0x6d1000 ===')
a=0x6cf000
while a<0x6d1000:
    b=rd(a,1)[0]
    if b in (0xcc,0xc3,0xc2):
        # find run length of cc
        n=0
        while rd(a+n,1)[0]==0xcc: n+=1
        print('MARK',hex(a),hex(b),'ccrun',n)
        a+=max(n,1)
    else:
        a+=1
