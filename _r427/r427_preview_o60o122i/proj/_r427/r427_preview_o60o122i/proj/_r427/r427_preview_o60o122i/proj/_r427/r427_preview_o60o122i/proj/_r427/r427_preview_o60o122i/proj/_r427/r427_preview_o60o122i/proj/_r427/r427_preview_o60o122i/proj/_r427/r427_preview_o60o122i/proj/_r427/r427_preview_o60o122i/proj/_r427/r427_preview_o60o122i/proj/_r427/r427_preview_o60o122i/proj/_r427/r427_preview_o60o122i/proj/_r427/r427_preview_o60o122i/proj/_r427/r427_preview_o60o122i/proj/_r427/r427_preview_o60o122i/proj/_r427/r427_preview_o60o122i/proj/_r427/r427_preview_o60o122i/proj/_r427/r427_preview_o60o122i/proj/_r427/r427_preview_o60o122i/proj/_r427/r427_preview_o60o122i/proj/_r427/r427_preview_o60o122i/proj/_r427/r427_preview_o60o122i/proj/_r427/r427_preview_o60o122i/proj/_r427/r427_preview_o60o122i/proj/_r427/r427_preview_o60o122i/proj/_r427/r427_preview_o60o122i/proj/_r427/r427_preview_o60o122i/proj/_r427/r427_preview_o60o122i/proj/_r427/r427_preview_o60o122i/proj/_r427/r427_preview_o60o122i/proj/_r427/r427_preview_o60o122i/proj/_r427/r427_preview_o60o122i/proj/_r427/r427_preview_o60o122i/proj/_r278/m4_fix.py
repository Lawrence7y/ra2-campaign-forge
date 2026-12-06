# R278 m4：修正 m3 的段绑定 bug；重扫 call [reg+0x5c]/[reg+0x60]；解析 20 张含 (0x4e1a00,0x4886a0) 对的虚表基址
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
TEXT=sec_of(0x401000); T0,T1,T2=TEXT[1],TEXT[1]+TEXT[2],TEXT[2]
print('TEXT',hex(T0),hex(T1))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def scan_slotcalls(disp):
    hits=[]; a=T0; CH=0x10000
    want='+ 0x%x]'%disp
    while a<T1:
        e=min(a+CH,T1); o=va2off(a); buf=raw[o:o+(e-a)]
        try:
            for ins in md.disasm(buf,a):
                if ins.mnemonic in ('call','jmp') and ins.op_str.startswith('dword ptr [') and want in ins.op_str:
                    hits.append((ins.address,ins.mnemonic+' '+ins.op_str))
        except capstone.CsError: pass
        a=e
    return hits
print('=== slot call sites ===')
res={}
for d in (0x1c,0x2c,0x34,0x48,0x54,0x5c,0x60,0x6c):
    h=scan_slotcalls(d); res[d]=h
    print(' disp',hex(d),'n=',len(h))
    for x in h[:12]: print('    ',hex(x[0]),x[1])
print()
print('=== resolve vtable base for each 0x4e1a00 occurrence ===')
occ=[]
pat=struct.pack('<I',0x4e1a00); i=raw.find(pat)
while i!=-1:
    for s in secs:
        if s[3]<=i<s[3]+s[4]: occ.append(s[1]+(i-s[3]))
    i=raw.find(pat,i+1)
for a in occ:
    vb=a-0x5c
    col=dw(vb-4)
    cs=sec_of(col)
    info='COL=%s'%hex(col)
    if cs and cs[0]=='.rdata':
        sig=dw(col); off=dw(col+4); ptd=dw(col+12)
        nm=cstr(ptd) if sec_of(ptd) else '?'
        info+=' sig=%d off=0x%x pTD=%s'%(sig,off,nm)
    print('  pair@',hex(a),'base',hex(vb),info)
