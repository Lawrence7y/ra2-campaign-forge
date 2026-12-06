# R278 m3：+0x1c 读者反汇编 + 虚槽 0x5c/0x60 调用站点普查 + 0x4e1450/0x4e1460 共享体判定
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== reader A slot23 0x4e1a00 ===')
for a,s,m,o,h in dec(0x4e1a00,0x4e1a20): print('  ',hex(a),h,m,o)
print('=== reader B slot24 0x4886a0 ===')
for a,s,m,o,h in dec(0x4886a0,0x4886c0): print('  ',hex(a),h,m,o)
print('=== 0x4e1450 (slot16) vs 0x4e1460 (slot15) shared body ===')
for a,s,m,o,h in dec(0x4e1450,0x4e1480): print('  ',hex(a),h,m,o)
print()
print('=== full-image dword census: readers & key impls ===')
text=[t for t in secs if t[0]=='.text'][0]
rdata=[t for t in secs if t[0]=='.rdata'][0]
print('rdata',hex(rdata[1]),hex(rdata[1]+rdata[2]))
for tgt in (0x4e1a00,0x4886a0,0x4e1960,0x4e1450,0x4e1460,0x5565f0,0x4e1920,0x4e1570):
    pat=struct.pack('<I',tgt); occ=[]
    i=raw.find(pat)
    while i!=-1:
        va=None
        for t in secs:
            if t[3]<=i<t[3]+t[4]: va=t[1]+(i-t[3])
        if va is not None: occ.append(va)
        i=raw.find(pat,i+1)
    print(' DWORD',hex(tgt),'n=',len(occ),[hex(x) for x in occ][:20])
print()
print('=== call [reg+0x5c] / [reg+0x60] sites in .text ===')
# 用字节模式：ff 5X 5c (call [eax/edx/ecx+0x5c]) 与 ff 5X 60
pres={0x5c:'ff5X5c',0x60:'ff5X60'}
for off,label in pres.items():
    hits=[]
    t0,t1,tlen=t[1],t[1]+t[2],text[2]
    a=t0
    CH=0x10000
    while a<t1:
        e=min(a+CH,t1); o=va2off(a); buf=raw[o:o+(e-a)]
        try:
            for ins in md.disasm(buf,a):
                if ins.mnemonic=='call' and ins.op_str.startswith('dword ptr [') and ('+ 0x%x]'%off) in ins.op_str:
                    hits.append((ins.address,ins.op_str))
        except capstone.CsError: pass
        a=e
    print(' ',hex(off),'n=',len(hits))
    for h in hits[:30]: print('    ',hex(h[0]),h[1])
