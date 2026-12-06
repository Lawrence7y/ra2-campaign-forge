import struct, pefile, json, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def blk(va,n):
    o=off(va); return data[o:o+n] if o is not None else b""
TV,TVSZ=0x401000,0x3df38d
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
VSET={V-4:V for V in VT}   # COL -> V
# raw imm32 refs to each COL and to each V
print("== 1. raw imm32 refs to the trio's COL and V ==")
for V in (0x7e195c,0x7edfac,0x7f108c):
    for tgt,label in ((V-4,"COL"),(V,"V")):
        pat=struct.pack("<I",tgt); hits=[]
        for name,v,vs,pr,rs in secs:
            s=data[pr:pr+rs]; k=0
            while True:
                p=s.find(pat,k)
                if p<0: break
                hits.append((name,v+p)); k=p+1
        print("  %#x (%s) refs=%d %s"%(tgt,label,len(hits),[("%s@%#x"%(n,a)) for n,a in hits[:8]]))
print()
print("== 2. disasm windows around each ref (<=64B, detail ok) ==")
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=False
def win(va,n=40):
    o=off(va); code=data[o:o+n]
    return [(i.address,i.bytes,i.mnemonic,i.op_str) for i in md.disasm(code,va)]
cand=[0x40d1c2,0x40d2a1,0x5bda6e,0x5be0ba]
for c in cand:
    print(" -- ref at %#x --"%c)
    for a,b,m,o in win(c-16,48):
        print("    %#x  %-14s %-7s %s"%(a,b.hex(' '),m,o))
print()
print("== 3. does any store use disp 0x5518 with a vtable imm? scan whole .text for imm32==0x7e195c context ==")
for tgt in (0x7e195c,0x7edfac,0x7f108c):
    pat=struct.pack("<I",tgt); tb=data[0x1000:0x1000+0x3e0000]; k=0
    while True:
        p=tb.find(pat,k)
        if p<0: break
        va=TV+p
        o=off(va); print("  store-site %#x bytes %s"%(va,data[o-4:o+8].hex(' ')))
        k=p+1
print()
print("== 4. independent: scan for immediate 0x5518 anywhere in .text and show context ==")
pat=struct.pack("<I",0x5518); tb=data[0x1000:0x1000+0x3e0000]; k=0; n=0
while True:
    p=tb.find(pat,k)
    if p<0: break
    va=TV+p; o=off(va); n+=1
    print("  %#x ctx %s"%(va,data[o-10:o+6].hex(' ')))
    k=p+1
print("  total imm32==0x5518 in .text:",n)
print()
print("== 5. find stores of ANY vtable with large disp (>0x1000) ==")
# search for c7 8x disp32 imm32 pattern where imm32 is a known V
big=[]
for V in VT:
    pat=struct.pack("<I",V)
    k=0
    while True:
        p=tb.find(pat,k)
        if p<0: break
        va=TV+p; o=off(va)
        pre=data[o-6:o]
        # c7 8x dd dd dd dd  => modrm with mod=10
        if len(pre)==6 and pre[0]==0xc7 and (pre[1]&0xC7)==0x80:
            disp=struct.unpack("<I",pre[2:6])[0]
            if disp>0x1000: big.append((va,V,disp))
        k=p+1
print("  vtable stores with disp>0x1000:",len(big))
for va,V,disp in big[:20]: print("   %#x -> V=%#x disp=%#x (%d)"%(va,V,disp,disp))
