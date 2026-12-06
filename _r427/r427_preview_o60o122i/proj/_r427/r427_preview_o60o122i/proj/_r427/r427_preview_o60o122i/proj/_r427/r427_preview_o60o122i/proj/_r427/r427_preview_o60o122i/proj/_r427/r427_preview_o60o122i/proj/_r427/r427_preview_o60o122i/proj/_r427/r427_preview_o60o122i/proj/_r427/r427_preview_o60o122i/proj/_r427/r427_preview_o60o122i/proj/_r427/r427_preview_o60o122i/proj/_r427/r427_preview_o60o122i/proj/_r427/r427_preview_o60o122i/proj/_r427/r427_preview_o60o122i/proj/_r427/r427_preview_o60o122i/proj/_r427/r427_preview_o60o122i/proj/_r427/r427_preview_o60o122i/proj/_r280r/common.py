import re,struct,pefile
ROOT='/home/t628/projects/ra2-campaign-forge'
PE=ROOT+'/ra2bench/gamemd.exe'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
CALL={}
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
_jts=set()
for a,b,m,o in rows:
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o): _jts.add(int(o,16))
def find_start(a):
    """Walk back to a point that is a call target, a jmp target landing after padding, or after ret+padding."""
    i=IDX[a]; j=i; best=None
    while j>0:
        j-=1
        pa,pb,pm,po=rows[j]
        if pa in CALL:
            return pa
        if pm=='ret' or pm=='jmp':
            k=j+1
            while k<len(rows) and rows[k][2]=='nop': k+=1
            if k<len(rows) and rows[k][0]<=a: return rows[k][0]
            return None
    return None
_pe=pefile.PE(PE,fast_load=True)
_img=None
_pe.parse_data_directories()
SEC=[]
for s in _pe.sections:
    SEC.append((s.VirtualAddress+_pe.OPTIONAL_HEADER.ImageBase,
                s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\0').decode()))
def rd(va,n):
    for base,vs,raw,rawsz,nm in SEC:
        if base<=va<base+vs:
            off=raw+(va-base)
            if (va-base)>=rawsz: return None
            with open(PE,'rb') as f:
                f.seek(off); d=f.read(n)
            return d if len(d)==n else None
    return None
def cstr(va,maxlen=200):
    d=rd(va,maxlen)
    if d is None: return None
    return d.split(b'\0')[0].decode('latin1')
def insn(a):
    i=IDX.get(a); return rows[i] if i is not None else None
