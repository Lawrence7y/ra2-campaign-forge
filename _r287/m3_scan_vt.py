# R287：0x7edfac / 0x7edfe0 等指针的 .text 站点普查（分块 detail，防 OOM）
import pefile, capstone, struct, sys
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
tgts=(0x7edfac,0x7edfe0,0x7edfbc,0x7e1fbc)
text=sec_of(0x401000); t0,t1=text[1],text[1]+text[2]
print('TEXT',hex(t0),hex(t1),'size',hex(t1-t0))
for tgt in tgts:
    pat=struct.pack('<I',tgt); start=va2off(t0); hits=[]
    i=raw.find(pat,start)
    while i!=-1 and i<start+text[2]:
        hits.append(t0+(i-start)); i=raw.find(pat,i+1)
    print('RAW',hex(tgt),'n=',len(hits),[hex(h) for h in hits])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
found={t:[] for t in tgts}
CH=0x10000
a=t0
while a<t1:
    e=min(a+CH,t1); o=va2off(a); buf=raw[o:o+(e-a)]
    try:
        for ins in md.disasm(buf,a):
            v=None
            if ins.size>=5 and ins.bytes[0] in (0xb8,0xc7,0x68,0x8d,0x8b,0x89,0xa1,0xa3,0x35,0x3d,0xb9,0xba,0xbe,0xbf):
                for w in range(1,ins.size-3):
                    cand=struct.unpack('<I',ins.bytes[w:w+4])[0]
                    if cand in found: found[cand].append((ins.address,ins.mnemonic+' '+ins.op_str,ins.bytes.hex()))
    except capstone.CsError:
        pass
    a=e
for k in tgts:
    print('ANCHORED',hex(k),'n=',len(found[k]))
    for e2 in found[k][:40]: print('   ',hex(e2[0]),e2[1],e2[2])
