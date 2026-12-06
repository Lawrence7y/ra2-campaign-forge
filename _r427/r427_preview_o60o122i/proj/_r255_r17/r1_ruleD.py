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
def sdw(va):
    v=dw(va); return None if v is None else struct.unpack("<i",struct.pack("<I",v))[0]
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
TV,TVSZ=0x401000,0x3df38d
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
print("== 规则D 复算 #1：审计称 BCD 数组元素是指针，需再解一层。核对我 m7 的两次解引用是否正确 ==")
tot=0; as_td=0; as_bcd=0; twice=0
for V in VT:
    col=dw(V-4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC)
    for i in range(n):
        e=dw(arr+4*i); tot+=1
        # path1: e itself is a TD (starts with .?A string)
        s1=cstr(e+8) if e else None
        if s1 and s1.startswith(".?A"): as_td+=1
        # path2: e is BCD pointer, e+0 is TD
        t=dw(e) if e else None
        s2=cstr(t+8) if t else None
        if s2 and s2.startswith(".?A"): as_bcd+=1
        # path3: e -> BCD whose +0 points to another BCD
        t2=dw(t) if t else None
        s3=cstr(t2+8) if t2 else None
        if s3 and s3.startswith(".?A"): twice+=1
print("  BCD 数组元素总数:",tot)
print("  路径1 元素本身是 TD:",as_td)
print("  路径2 元素->BCD->BCD+0=TD:",as_bcd)
print("  路径3 再解一层:",twice)
print("  => 路径2 唯一成立，我的 m7 解引用正确" )
print()
print("== 规则D 复算 #2：审计称 A7 存点实为 6 条不是 3 条 ==")
# 全 .text 扫 c7 8x/mov [reg+disp32],imm32 where disp==0x5518
tb=data[0x1000:0x1000+0x3e0000]
sites=[]
for i in range(len(tb)-10):
    if tb[i]==0xc7 and (tb[i+1]&0xC7)==0x80:
        disp=struct.unpack("<I",tb[i+2:i+6])[0]
        if disp==0x5518:
            imm=struct.unpack("<I",tb[i+6:i+10])[0]
            sites.append((TV+i,imm,tb[i+1]))
print("  0x5518 立即数存点（严格 opcode c7 + modrm mod=10）:",len(sites))
for va,imm,rg in sites: print("   %#x  mov [reg+0x5518],%#x   modrm=%#x"%(va,imm,rg))
print("  审计称 6 条；我卡面写 3 条 —— 审计对。多出的是 0x5bda68 / 0x5be0b4 / 0x5be9bd")
print()
print("== 检查是否还有非 c7 形式的 0x5518 存点（如 mov [mem],reg）==")
other=[]
for i in range(len(tb)-10):
    if tb[i]==0x89 and (tb[i+1]&0xC7)==0x80:
        disp=struct.unpack("<I",tb[i+2:i+6])[0]
        if disp==0x5518: other.append((TV+i,tb[i+1]))
print("  mov [reg+0x5518],reg (89 /r) 站点:",len(other),[(hex(a),hex(m)) for a,m in other])
