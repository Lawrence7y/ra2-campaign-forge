# R278 m9：COL/PMD 布局精确定标（原始字节输出）
import pefile, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
print('RVA check: .data range',hex(0x812000),hex(0x812000+0x367be4))
print()
print('=== COL at 0x7fffb8 raw 32 bytes ===')
print(' ',rd(0x7fffb8,32).hex())
for k in range(8): print('   +0x%02x=%s'%(k*4,hex(dw(0x7fffb8+k*4))))
print(' string@0x8202b8 ->',repr(cstr(0x8202b8)))
print('=== PMD at 0x7fffa8 raw 64 bytes ===')
print(' ',rd(0x7fffa8,64).hex())
for k in range(16): print('   +0x%02x=%s'%(k*4,hex(dw(0x7fffa8+k*4))))
print()
print('=== full COL->PMD->numBase+chain for 0x7e8088 ===')
col=dw(0x7e8084); ptd=dw(col+0xc); pmd=dw(col+0x10)
print(' col',hex(col),'pTD',hex(ptd),cstr(ptd),'pPMD',hex(pmd))
n=dw(pmd+0xc)
print(' numBase(dw(pmd+0xc))=',n)
if n and n<40:
    for j in range(n):
        e=pmd+0x10+j*0x10
        pd=dw(e); mdisp=dw(e+4)
        print('    [%d] pTD=%s mdisp=0x%x'%(j,cstr(pd) if pd else '?',mdisp or 0))
