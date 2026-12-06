# R279 main: RTTI base-class array walk for the three slot-54 tables (entries are absolute VAs, tested)
import n_util as U
def nm_td(td):
    b=U.rd(td+8,200) if td else None
    return b.split(b'\0')[0].decode('latin1') if b else None
def s32(x): return None if x is None else (x-2**32 if x>=2**31 else x)
TP={0x7e1964:"MouseClass",0x7edfb4:"TabClass",0x7f1094:"ScrollClass",0x7e8088:"ShapeButton(contrast)"}
res=[]
for vt,nm in TP.items():
    col=U.u32(vt-4); chd=U.u32(col+0x10)
    nb=U.u32(chd+8); bca=U.u32(chd+0xc)
    print(f"\n== {nm}: vt={vt:#x} COL={col:#x} CHD={chd:#x} numBase={nb} BCA={bca:#x}")
    modes={'abs':[], 'relCHD':[], 'relBCA':[]}
    for i in range(nb):
        raw=U.u32(bca+4*i)
        for k,base in (('abs',0),('relCHD',chd),('relBCA',bca)):
            bcd=raw+base
            ptd=U.u32(bcd) if bcd else None
            n=nm_td(ptd)
            if n and n.startswith('.?A'): modes[k].append(i)
    for k,v in modes.items(): print(f"   decode mode {k}: valid-name entries {len(v)}/{nb}")
    good=max(modes,key=lambda k:len(modes[k])); base={'abs':0,'relCHD':chd,'relBCA':bca}[good]
    res.append((nm,nb,good,len(modes[good])))
    print(f"   -> using {good}")
    for i in range(nb):
        bcd=U.u32(bca+4*i)+base
        ptd=U.u32(bcd); ncb=U.u32(bcd+4)
        mdisp=s32(U.u32(bcd+8)); pdisp=s32(U.u32(bcd+0xc)); vdisp=s32(U.u32(bcd+0x10)); battr=U.u32(bcd+0x14)
        print(f"   [{i:2d}] bcd={bcd:#010x} class={str(nm_td(ptd)):46s} nContained={ncb} mdisp={mdisp} pdisp={pdisp} vdisp={vdisp} attr={battr:#x}")
print("\nsummary:", res)
