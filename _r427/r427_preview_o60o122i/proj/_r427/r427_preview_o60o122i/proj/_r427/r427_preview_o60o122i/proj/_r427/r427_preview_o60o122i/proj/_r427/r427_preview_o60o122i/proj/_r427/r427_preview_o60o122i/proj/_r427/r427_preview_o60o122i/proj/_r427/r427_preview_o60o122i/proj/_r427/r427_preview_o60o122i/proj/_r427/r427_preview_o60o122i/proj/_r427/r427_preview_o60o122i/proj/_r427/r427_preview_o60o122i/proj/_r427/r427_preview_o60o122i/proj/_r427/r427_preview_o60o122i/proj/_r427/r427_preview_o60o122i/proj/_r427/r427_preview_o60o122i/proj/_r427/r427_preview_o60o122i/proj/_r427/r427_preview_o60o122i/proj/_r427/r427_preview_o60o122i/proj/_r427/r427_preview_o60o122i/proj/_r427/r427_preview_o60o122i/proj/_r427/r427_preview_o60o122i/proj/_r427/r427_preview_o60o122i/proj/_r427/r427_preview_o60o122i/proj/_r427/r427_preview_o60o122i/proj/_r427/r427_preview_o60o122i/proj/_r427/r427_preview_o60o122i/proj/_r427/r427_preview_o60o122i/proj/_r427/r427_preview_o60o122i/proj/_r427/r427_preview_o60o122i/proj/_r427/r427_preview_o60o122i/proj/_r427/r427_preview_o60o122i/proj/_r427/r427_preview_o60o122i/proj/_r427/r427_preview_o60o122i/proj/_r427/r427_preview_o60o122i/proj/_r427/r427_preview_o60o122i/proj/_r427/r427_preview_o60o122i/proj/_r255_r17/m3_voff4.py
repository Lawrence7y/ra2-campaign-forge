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
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
T={}
for V in VT:
    col=dw(V-4); T[V]=dict(col=col,voff=dw(col+4) if col else None,name=tdn(dw(col+0xC)) if col else None,slots=slots(V))
print("tables:",len(T))
# the 21784 mystery: which tables have voff 21784 and what names
odd=[(V,T[V]) for V in VT if T[V]["voff"]==21784]
print("tables with voff==21784:",len(odd))
for V,d in odd: print("  V=%#x col=%#x voff=%d slots=%d name=%s"%(V,d["col"],d["voff"],d["slots"],d["name"]))
# all voff values around it
c=collections.Counter(d["voff"] for d in T.values())
print("distinct voff values:",len(c))
print("top voffs:",c.most_common(12))
print("voffs >4096:",sorted(v for v in c if v and v>4096)[:20])
for v in sorted(set(d["voff"] for d in T.values() if d["voff"] and d["voff"]>4096)):
    names=[d["name"] for d in T.values() if d["voff"]==v]
    print(" voff %d (%#x) tables=%d names=%s"%(v,v,len(names),names[:6]))
# the 44 residual disp==0 voff==4 forms - what do they look like
print()
print("== 4 tables whose terminator dword is in .data ==")
CP=sorted(V-4 for V in VT)
import bisect
for V in VT:
    e=V+4*T[V]["slots"]; w=dw(e)
    if secname(e)==".data" or (w is not None and secname(w)==".data"):
        print("  V=%#x end=%#x endsec=%s word=%s wordsec=%s slots=%d name=%s"%(V,e,secname(e),hex(w) if w else None,secname(w) if w else None,T[V]["slots"],T[V]["name"]))
