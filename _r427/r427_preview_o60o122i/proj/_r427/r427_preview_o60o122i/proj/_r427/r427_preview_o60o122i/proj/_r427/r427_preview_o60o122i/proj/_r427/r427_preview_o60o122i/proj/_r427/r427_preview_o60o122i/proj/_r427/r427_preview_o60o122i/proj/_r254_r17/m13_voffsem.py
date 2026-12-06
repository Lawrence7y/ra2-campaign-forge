import struct, pefile, json, collections
from capstone import *
from capstone.x86 import *
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs and d+4<=len(data): return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True

def find_uses(imm):
    """all instructions in .text whose immediate operand == imm; returns (addr, disp_of_mem_dst or None, text)"""
    pat=struct.pack("<I",imm); hits=[]
    if TPR+TRS>len(data): return hits
    blob=data[TPR:TPR+TRS]
    start=0
    while True:
        i=blob.find(pat,start)
        if i<0: break
        va=TV+i
        start=i+1
        # disassemble a 16-byte window ending at the immediate
        w0=max(TV,va-15)
        o=off(w0)
        try: ins=list(md.disasm(data[o:o+(va-w0)+8],w0))
        except: ins=[]
        for x in ins:
            if x.address<=va<x.address+x.size:
                disp=None; dst=None
                if len(x.operands)>1 and x.operands[-1].type==X86_OP_MEM:
                    m=x.operands[-1].mem
                    dst=(m.base,m.index,m.scale)
                    disp=m.disp
                hits.append((x.address,x.mnemonic,x.op_str,disp,dst,bytes(x.bytes)))
                break
    return hits

tests={
 ".?AVUnitClass@@":[0x7f5c44,0x7f5c4c,0x7f5c54,0x7f5c70],
 ".?AVHouseClass@@":[0x7ea7f4,0x7ea80c,0x7ea834,0x7ea874,0x7ea87c,0x7ea884,0x7ea8a0],
 None:None}
res={}
for nm,vas in tests.items():
    if not vas: continue
    print("=== %s  (COL+4 offsets from RTTI: %s)"%(nm,[dw(v-4+4) for v in vas]))
    per={}
    for v in vas:
        hs=find_uses(v)
        per[v]=hs
        print("  vtable 0x%x  imm-hits=%d"%(v,len(hs)))
        for a,m,o,d,dst,by in hs[:8]:
            print("      0x%06x %s %s  disp=%s dst=%s  bytes=%s"%(a,m,o,d,dst,by.hex()))
    res[nm]={hex(v):[[h[0],h[1],h[2],h[3]] for h in per[v]] for v in vas}
    # displacement multiset
    dm=collections.Counter(h[3] for v in vas for h in per[v] if h[3] is not None)
    print("  disp membership:",dict(dm))
json.dump(res,open("_r254_r17/m13.json","w"))
