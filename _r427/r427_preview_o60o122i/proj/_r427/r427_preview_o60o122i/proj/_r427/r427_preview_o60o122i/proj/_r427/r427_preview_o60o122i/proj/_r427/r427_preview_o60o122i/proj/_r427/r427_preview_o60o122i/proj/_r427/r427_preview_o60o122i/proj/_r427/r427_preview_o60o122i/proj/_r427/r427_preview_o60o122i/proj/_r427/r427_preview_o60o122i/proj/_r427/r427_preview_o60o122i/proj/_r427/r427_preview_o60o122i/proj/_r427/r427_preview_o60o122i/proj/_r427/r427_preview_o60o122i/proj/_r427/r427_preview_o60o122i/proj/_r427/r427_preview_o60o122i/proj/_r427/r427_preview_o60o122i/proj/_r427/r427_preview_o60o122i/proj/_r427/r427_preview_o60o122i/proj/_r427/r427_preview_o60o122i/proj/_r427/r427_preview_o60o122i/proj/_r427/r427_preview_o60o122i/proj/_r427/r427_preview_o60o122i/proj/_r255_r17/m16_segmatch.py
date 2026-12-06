import struct, pefile, json, collections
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
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
TV,TVSZ=0x401000,0x3df38d
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
print("== 决定性判据：DUP 内每段是否 == 某个 DLL 的 IAT 槽段中值为 .text 指针的极大连续段 ==")
# per-dll slot ranges
ranges=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base; n=len(e.imports)
    ranges.append((e.dll.decode(),ft,ft+4*n,n))
segs_exp=[]
for dll,a,b,n in ranges:
    if not (IAT<=a<IAT+ISZ): continue
    lo=IAT; hi=min(b,IAT+ISZ)
    x=lo; cur=None
    while x<hi:
        w=dw(x)
        if w is not None and TV<=w<TV+TVSZ:
            cur=[x,x+4] if cur is None else [cur[0],x+4]
        else:
            if cur: segs_exp.append((dll,cur[0],cur[1])); cur=None
        x+=4
    if cur: segs_exp.append((dll,cur[0],cur[1]))
print("  predicted segments from IAT per-dll scan:",len(segs_exp))
for dll,a,b in segs_exp: print("   %-14s IAT %#x..%#x len %d -> DUP %#x"% (dll,a,b,(b-a)//4, DUP+(a-IAT)))
# compare with the measured runs at DUP
def runs_at(base_va,size):
    out=[];x=base_va;cur=None
    while x<base_va+size:
        w=dw(x)
        if w is not None and TV<=w<TV+TVSZ:
            cur=[x,x+4] if cur is None else [cur[0],x+4]
        else:
            if cur and (cur[1]-cur[0])>=12: out.append(tuple(cur))
            cur=None
        x+=4
    if cur and (cur[1]-cur[0])>=12: out.append(tuple(cur))
    return out
meas=runs_at(DUP,ISZ)
print("  measured runs>=3 at DUP (any window):",len(meas))
for a,b in meas: print("   DUP %#x..%#x len %d"%(a,b,(b-a)//4))
print()
exp=[(DUP+(a-IAT),DUP+(b-IAT)) for dll,a,b in segs_exp if (b-a)//4>=3]
print("  predicted (shifted to DUP):",[(hex(a),hex(b),(b-a)//4) for a,b in exp])
print("  EXACT SET EQUAL:", set(exp)==set(meas))
print("  predicted n segs:",len(exp),"measured:",len(meas))
print("  predicted total pointers:",sum((b-a)//4 for a,b in exp),"measured:",sum((b-a)//4 for a,b in meas))
print()
print("== 与 R254 记录的 11 段/330 指针 对照 ==")
r254=[(0x80f220,9),(0x80f250,5),(0x80f278,22),(0x80f2d4,6),(0x80f2f0,162),(0x80f5b4,96),(0x80f738,3),(0x80f748,5),(0x80f7b0,13),(0x80f7e8,15)]
print("  R254 列出 %d 段，指针合计 %d（R254 正文写 330）"%(len(r254),sum(n for _,n in r254)))
print("  本次实测 %d 段，指针合计 %d"%(len(meas),sum((b-a)//4 for a,b in meas)))
print("  差集 R254 有而本次无:",set(r254)-set(meas))
print("  差集 本次有而 R254 无:",set(meas)-set(r254))
