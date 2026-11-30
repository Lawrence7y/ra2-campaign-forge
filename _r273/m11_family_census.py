import struct,hashlib,os,glob
print("== census: which files in ra2bench carry the .detour / Dtr manifest ? ==")
rows=[]
for p in sorted(glob.glob('ra2bench/*.exe')+glob.glob('ra2bench/*.dll')):
    d=open(p,'rb').read()
    if len(d)<0x40 or d[:2]!=b'MZ': continue
    el=struct.unpack_from('<I',d,0x3c)[0]
    if el+24>len(d) or d[el:el+4]!=b'PE\0\0': continue
    ns=struct.unpack_from('<H',d,el+6)[0]; opt=el+24; optsz=struct.unpack_from('<H',d,el+20)[0]
    ib=struct.unpack_from('<I',d,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+40*i
        nm=d[o:o+8].rstrip(b'\0').decode('latin1')
        vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        secs.append((nm,va+ib,vs,pr,rs))
    det=[s for s in secs if s[0]=='.detour']
    dz=[i for i in range(len(d)-4) if d[i:i+4]==b'Dtr\0']
    if not det and not dz: continue
    dd=[struct.unpack_from('<II',d,opt+96+8*i) for i in range(16)]
    info={"file":p,"size":len(d),"sha":hashlib.sha256(d).hexdigest()[:16],"secs":[s[0] for s in secs],
          "detour":det[0] if det else None,"Dtr_at":[hex(x) for x in dz],
          "DD1":dd[1],"DD12":dd[12],
          "first_dll":None}
    if det:
        d0,dv,dsz,dpr,drsz=det[0]
        raw=d[dpr:dpr+drsz]
        info["manifest"]=[hex(x) for x in struct.unpack_from('<12I',raw,0)]
        tva=dd[1][0]+ib
        def r2o(va):
            for nm,v0,vs,pr,rs in secs:
                if v0<=va<v0+vs: return pr+(va-v0)
            return None
        o=r2o(tva)
        oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o)
        if name:
            oo=r2o(name+ib); e=d.index(b'\0',oo)
            info["first_dll"]=(d[oo:e].decode('latin1'),hex(oft),hex(ft))
        # count descriptors
        n=0
        while n<40:
            oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o+20*n)
            if oft==0 and name==0: break
            n+=1
        info["ndesc"]=n
    rows.append(info); print(" ",info)
print("\n== summary ==")
print(" files with .detour:",sum(1 for r in rows if r['detour']))
print(" first-imported dll per exe:",{os.path.basename(r['file']):(r['first_dll'][0] if r['first_dll'] else None) for r in rows})
