#!/usr/bin/env python3
# R255-E1 diagnostics: resolve descriptor VA, FT outlier, G=922 vs R254 702, copy alignment.
import struct, json
import pefile
BIN = "ra2bench/gamemd.exe"
raw = open(BIN, "rb").read()
pe = pefile.PE(BIN)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode("ascii","replace"), base+s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for n,v,vs,pr,rs in secs:
        if v <= va < v+vs: return (n,v,vs,pr,rs)
    return None
def dv(va):
    s=sec_of(va)
    if not s: return None
    o=s[3]+va-s[2]
    return struct.unpack_from("<I",raw,o)[0] if 0<=o<=len(raw)-4 else None
def rb(va,n):
    s=sec_of(va)
    if not s: return None
    o=s[3]+va-s[2]
    return raw[o:o+n] if 0<=o<=len(raw)-n else None

print("=== IMPORT DESCRIPTORS raw ===")
for i,e in enumerate(pe.DIRECTORY_ENTRY_IMPORT):
    st=e.struct
    print("[%02d] dll=%-18s OFT=%#x FT=%#x NameRVA=%#x min_oft?=%s descVAguess=%#x" %
          (i+1,e.dll.decode("ascii","replace"),st.OriginalFirstThunk,st.FirstThunk,st.Name,
           hex(base+st.OriginalFirstThunk), base+st.Name))
# Scan all sections' raw bytes for 20-byte descriptor matching Name and FirstThunk
print("=== descriptor VA scan (all sections) ===")
for i,e in enumerate(pe.DIRECTORY_ENTRY_IMPORT):
    st=e.struct
    hits=[]
    for n,v,vs,pr,rs in secs:
        b=raw[pr:pr+rs]
        for off in range(0,len(b)-19,4):
            oft,tds,fw,nm,ft=struct.unpack_from("<IIIII",b,off)
            if nm==st.Name and ft==st.FirstThunk:
                hits.append((hex(v+off),n))
    print("[%02d] %-18s hits=%s" % (i+1,e.dll.decode("ascii","replace"),hits[:4]))

print("=== FirstThunk slots ===")
ents=[]
for i,e in enumerate(pe.DIRECTORY_ENTRY_IMPORT):
    ft=base+e.struct.FirstThunk
    for j,imp in enumerate(e.imports):
        ents.append((i+1,e.dll.decode("ascii","replace"),ft+4*j,imp.name.decode("ascii","replace") if imp.name else "ord#%d"%imp.ordinal))
print("entries=%d" % len(ents))
IAT_LO,IAT_HI=0x7e1000,0x7e1000+0x608
inside=[x for x in ents if IAT_LO<=x[2]<IAT_HI]
outside=[x for x in ents if not(IAT_LO<=x[2]<IAT_HI)]
print("inside=%d outside=%d" % (len(inside),len(outside)))
print("outside list=%s" % [(x[1],hex(x[2])) for x in outside][:12])
print("inside span=[%#x,%#x) dwords=%d" % (min(x[2] for x in inside),max(x[2] for x in inside)+4,(max(x[2] for x in inside)+4-min(x[2] for x in inside))//4))
print("all span=[%#x,%#x) dwords=%d" % (min(x[2] for x in ents),max(x[2] for x in ents)+4,(max(x[2] for x in ents)+4-min(x[2] for x in ents))//4))

print("=== .rdata .text-pointer runs ===")
RD_VA,RD_PR,RD_RS=0x7e1000,0x3e1000,0x31000
rdb=raw[RD_PR:RD_PR+RD_RS]
TLO,THI=0x401000,0x401000+0x3df38d
isT=[]
for off in range(0,RD_RS//4*4,4):
    v=struct.unpack_from("<I",rdb,off)[0]
    isT.append(TLO<=v<THI)
runs=[];i=0
while i<len(isT):
    if isT[i]:
        j=i
        while j<len(isT) and isT[j]: j+=1
        runs.append((RD_VA+4*i,RD_VA+4*j,j-i))
        i=j
    else: i+=1
print("runs total=%d dwords_in_runs=%d" % (len(runs),sum(r[2] for r in runs)))
for th in (1,2,3,4):
    rr=[r for r in runs if r[2]>=th]
    print("  runs>=%d: count=%d dwords=%d" % (th,len(rr),sum(r[2] for r in rr)))
print("longest 5=%s" % [(hex(a),hex(b),n) for a,b,n in sorted(runs,key=lambda r:-r[2])[:5]])

print("=== G variants ===")
lawA=json.load(open("_r253_r17/m/extent.json"))["lawA"]
slots=set()
for k,cnt in lawA.items():
    V=int(k,16)
    for j in range(cnt): slots.add(V+4*j)
def calc(only_runs_min=None):
    G=set()
    for off in range(0,RD_RS//4*4,4):
        a=RD_VA+off
        if not isT[off//4] or a in slots: continue
        if only_runs_min:
            # check membership in a run >= threshold
            ok=False
            for ra,rb_,rn in runs:
                if rn>=only_runs_min and ra<=a<rb_: ok=True; break
            if not ok: continue
        G.add(a)
    iat=sum(1 for a in G if IAT_LO<=a<IAT_HI)
    cp=sum(1 for a in G if 0x80f20b<=a<0x80f828)
    return G,iat,cp
for th in (None,1,2,3,4):
    G,iat,cp=calc(th)
    print("G runs>=%s: |G|=%d in_IAT=%d in_copy=%d rest=%d" % (th,len(G),iat,cp,len(G)-iat-cp))

print("=== IAT-block specific ===")
for lo,hi,tag in [(0x7e1000,0x7e1600,"R254 block"),(0x7e1000,0x7e1608,"declared")]:
    vals=[(a,dv(a)) for a in range(lo,hi,4)]
    ptr=[(a,v) for a,v in vals if v is not None and TLO<=v<THI]
    uncovered=[(a,v) for a,v in ptr if a not in slots]
    print("%s [%#x,%#x): dwords=%d ptr2text=%d uncovered=%d" % (tag,lo,hi,len(vals),len(ptr),len(uncovered)))

print("=== copy-interval aligned raw hits ===")
scan=["text","data","rsrc","detour"]
for clo,chi,tag in [(0x80f20c,0x80f828,"aligned full"),(0x80f220,0x80f600,"p2 window")]:
    tot=0; hits={}
    for adr in range(clo,chi,4):
        pat=struct.pack("<I",adr)
        for n,v,vs,pr,rs in secs:
            if n==".rdata": continue
            b=raw[pr:pr+rs]
            st=0
            while True:
                p=b.find(pat,st)
                if p<0: break
                tot+=1
                hits[n]=hits.get(n,0)+1
                st=p+1
    print("%s [%#x,%#x): total=%d %s" % (tag,clo,chi,tot,hits))

print("=== copy+4 shift variants ===")
for shift in (4,16):
    clo,chi=0x80f20b+shift,0x80f828
    G,iat,cp=calc(None)
    cp2=sum(1 for a in G if clo<=a<chi)
    print("copy lo +%d bytes: in_copy_window=%d (orig=%d)" % (shift,cp2,cp))
print("=== 0x80f20c dword ===")
print("dw(0x80f20c)=%s" % (hex(dv(0x80f20c)) if dv(0x80f20c) is not None else "?"))
print("=== G at exact copy-aligned addresses (for R254 330) ===")
G,iat,cp=calc(None)
for lo,hi,tag in [(0x80f220,0x80f600,"p2 window"),(0x80f20b,0x80f828,"ident run")]:
    sub=[a for a in G if lo<=a<hi]
    print("%s: %d dwords" % (tag,len(sub)))
print("DONE")
