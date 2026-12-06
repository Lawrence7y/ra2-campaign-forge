import struct, pefile, capstone, json, sys
pe = pefile.PE("ra2bench/gamemd.exe", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
data = open("ra2bench/gamemd.exe","rb").read()
def off(va):
    for n,v,vs,pr,rs in secs:
        if v <= va < v+vs:
            d = va-v
            if d < rs: return pr+d
    return None
def dword(va):
    o = off(va)
    return None if o is None else struct.unpack("<I", data[o:o+4])[0]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v <= va < v+vs: return n
    return "?"
text = [s for s in secs if s[0]==".text"][0]
tv, tvs = text[1], text[2]
def is_text(va): return tv <= va < tv+tvs and secname(va)==".text"
out = {}
# 1) slot counts for all vtables: recompute total + per-table
# find vtables: scan .rdata for runs? use R253 extent.json as candidate list
ext = json.load(open("_r253_r17/m/extent.json"))
print("extent keys:", list(ext.keys())[:10] if isinstance(ext,dict) else type(ext))
