# R287 核心订正取证：0x6d0680 的全镜像 dword 站点 + TabClass 主视图 vtable 0x7edfb4 的 .text 装载站点
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def off2va(off):
    for t in secs:
        if t[3]<=off<t[3]+t[4]: return t[1]+(off-t[3])
    return None
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
T0,T1=0x401000,0x7e1000
def img_scan(val):
    pat=struct.pack('<I',val); out=[]; i=raw.find(pat)
    while i!=-1:
        out.append((i,off2va(i))); i=raw.find(pat,i+1)
    return out
for v in (0x6d0680,0x7edfb4,0x7edfe0,0x7edfdc,0x7edfac):
    hits=img_scan(v)
    intext=[h for h in hits if h[1] and T0<=h[1]<T1]
    print('VAL',hex(v),'total',len(hits),'text',len(intext))
    for h in hits[:20]:
        va=h[1]; sec=sec_of(va)[0] if va else '?'
        print('   fileoff',hex(h[0]),'va',hex(va) if va else '?',sec)
    if len(hits)>20: print('   ... more',len(hits)-20)
print()
# .text 中装载 0x7edfb4 的指令（按指令边界锚定）
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
tgt=struct.pack('<I',0x7edfb4); found=[]
a=T0
while a<T1:
    o=va2off(a)
    for ins in md.disasm(raw[o:o+16],a):
        if tgt in ins.bytes:
            found.append((ins.address,ins.mnemonic+' '+ins.op_str,ins.bytes.hex()))
        a=ins.address+ins.size; break
    else: a+=1
print('ANCHORED 0x7edfb4 in .text:',len(found))
for f in found: print('   ',hex(f[0]),f[1],f[2])
