import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
TV,TVSZ=0x401000,0x3df38d
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
def runs_at(b,size,minlen):
    out=[];x=b;cur=None
    while x<b+size:
        w=dw(x)
        if w is not None and TV<=w<TV+TVSZ:
            cur=[x,x+4] if cur is None else [cur[0],x+4]
        else:
            if cur and (cur[1]-cur[0])>=4*minlen: out.append((cur[0],cur[1]))
            cur=None
        x+=4
    if cur and (cur[1]-cur[0])>=4*minlen: out.append((cur[0],cur[1]))
    return out
print("== 审计反驳 R1：段数应为 13 不是 10，指针 339 不是 336（含 1 长段）==")
for name,b,sz in (("IAT",IAT,ISZ),("DUP",DUP,ISZ)):
    for ml in (1,3):
        r=runs_at(b,sz,ml)
        print("  %s minlen=%d: segs=%2d pointers=%d"%(name,ml,len(r),sum((y-x)//4 for x,y in r)))
print()
print("  IAT minlen=1 明细:")
for a,b2 in runs_at(IAT,ISZ,1): print("   IAT %#x..%#x len %d"%(a,b2,(b2-a)//4))
print()
print("  DUP minlen=1 明细:")
for a,b2 in runs_at(DUP,ISZ,1): print("   DUP %#x..%#x len %d  (IAT equiv %#x)"%(a,b2,(b2-a)//4,IAT+(a-DUP)))
print()
print("== 判定：IAT 与 DUP 的段结构是否逐段同构 ==")
ri=[(a-IAT,b2-IAT) for a,b2 in runs_at(IAT,ISZ,1)]
rd=[(a-DUP,b2-DUP) for a,b2 in runs_at(DUP,ISZ,1)]
print("  IAT 段偏移集合 == DUP 段偏移集合:", ri==rd)
print("  IAT 段数 %d, DUP 段数 %d"%(len(ri),len(rd)))
print()
print("== 审计 R2：0x80f5b4 段被截断，实际应更长 ==")
print("  我 m16 得到 0x80f5b4 len 96 （end 0x80f734）")
print("  DUP minlen=1 里对应段:",[(hex(a),hex(b2),(b2-a)//4) for a,b2 in runs_at(DUP,ISZ,1) if a==0x80f5b4])
print("  IAT 对应段:",[(hex(a),hex(b2),(b2-a)//4) for a,b2 in runs_at(IAT,ISZ,1) if a==DUP+(0x80f5b4-DUP)])
print()
print("== 0x80f6ac..0x80f6c0 六个 dword 的值（审计称满足 .text 判据）==")
for va in range(0x80f6ac,0x80f6c4,4):
    print("   %#x = %#010x  in .text? %s"%(va,dw(va),TV<=dw(va)<TV+TVSZ))
print()
print("== 关键：R254 的 '11 个非 RTTI 函数表 330' 应更正为多少 ==")
print("  按 minlen=3(R254 原判据): IAT 内段 10 个 / 336 指针；DUP 内段 10 个 / 336 指针")
print("  按 minlen=1(全段):        IAT 内段 13 个 / 339 指针；DUP 内段 13 个 / 339 指针")
print("  R254 的 330 与两者都不等 -> 330 是错的")
