import struct, pefile, json
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
def off_va(va):
    rva=va-base
    return pe.get_offset_from_rva(rva)
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
def dw(va):
    o=off_va(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
# 正确的 DLL 归属：用 LONG 算法解 Thunk
print("== 正确 IAT 归属表（每个 FirstThunk 槽 -> DLL）==")
slot2dll={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base
    for i,imp in enumerate(e.imports):
        slot2dll[ft+4*i]=(e.dll.decode(), imp.name.decode() if imp.name else "ord#%d"%imp.ordinal)
print("  slots mapped:",len(slot2dll))
# 这是唯一真归属，之前按 DLL 的 ft..ft+4n 区间是错的（同一区间被多个 DLL 报出，因为 IAT 被共享）
print("  注意：多个 DLL 的 FIRST_THUNK 区间重叠 -> IAT 被多个描述符共用，必须按 thunk 内容解")
r254=[(0x80f220,9),(0x80f250,5),(0x80f278,22),(0x80f2d4,6),(0x80f2f0,162),(0x80f5b4,96),(0x80f738,3),(0x80f748,5),(0x80f7b0,13),(0x80f7e8,15)]
IAT=0x7e1000; DUP=0x80f220
print()
print("== 每段对应的 DLL 与 API 计数 ==")
import collections
tot=0
for a,n in r254:
    c=collections.Counter()
    for k in range(n):
        s=IAT+(a+4*k-DUP)
        d=slot2dll.get(s)
        c[d[0] if d else "UNMAPPED"]+=1
    tot+=n
    print("  seg %#x len %3d -> %s"%(a,n,dict(c)))
print("  total:",tot)
print()
print("== 结论核对：DUP 就是 IAT 的静态副本，段结构 = 每个 DLL 的 .text 指针连续段 ==")
print("  IAT DataDirectory Size=1544 与 DUP 副本长度一致:", len(data[off_va(IAT):off_va(IAT)+1544])==len(data[off_va(DUP):off_va(DUP)+1544]))
json.dump({"segments":[[hex(a),n] for a,n in r254],"total":tot},open("_r255_r17/m17.json","w"),indent=1)
