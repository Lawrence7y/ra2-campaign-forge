# R278 m5：disasm_lite 快速槽调用站点普查（防 OOM、不占 CPU 过久）
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def cstr(va):
    o=va2off(va); e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
TEXT=sec_of(0x401000); T0=TEXT[1]; TLEN=TEXT[4]; TOFF=TEXT[3]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
# 单遍 lite 反汇编，同时收集 8 个 disp 的 call/jmp [reg+disp]
want={0x2c,0x34,0x48,0x54,0x5c,0x60,0x6c,0x1c}
res={d:[] for d in want}
a=T0; CH=0x40000
while a<T0+TLEN:
    e=min(a+CH,T0+TLEN); o=va2off(a); buf=raw[o:o+(e-a)]
    for addr,size,mn,ops in md.disasm_lite(buf,a):
        if mn in ('call','jmp') and ops.startswith('dword ptr ['):
            for d in want:
                if ('+ 0x%x]'%d) in ops or ('+0x%x]'%d) in ops:
                    res[d].append((addr,mn+' '+ops))
    a=e
print('TEXT',hex(T0),'len',hex(TLEN))
for d in sorted(want):
    print('disp',hex(d),'n=',len(res[d]))
    for x in res[d][:8]: print('    ',hex(x[0]),x[1])
print()
print('=== resolve 0x4e1a00 occurrence -> vtable base (slot 0x5c) ===')
pat=struct.pack('<I',0x4e1a00); i=0; occ=[]
while True:
    i=raw.find(pat,i)
    if i<0: break
    for s in secs:
        if s[3]<=i<s[3]+s[4]: occ.append(s[1]+(i-s[3]))
    i+=1
for a2 in occ:
    vb=a2-0x5c; col=dw(vb-4); cs=sec_of(col)
    info='base=%s COL=%s'%(hex(vb),hex(col))
    if cs and cs[0]=='.rdata':
        ptd=dw(col+12)
        info+=' sig=%d off=0x%x pTD=%s'%(dw(col),dw(col+4),cstr(ptd))
    print('  ',info)
print()
print('=== 0x4886a0 slots: which offsets hang off it (scan +-0x20) ===')
for base_guess in set(x[0] for x in [(a2-0x5c,) for a2 in occ]):
    pass
