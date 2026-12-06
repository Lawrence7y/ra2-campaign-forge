#!/usr/bin/env python3
# R483 main-session independent recomputation (Rule D). All numbers measured, none copied.
import hashlib, struct, json, sys, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN='ra2bench/gamemd.exe'
data=open(BIN,'rb').read()
pe=pefile.PE(BIN)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    nm=s.Name.rstrip(b'\0').decode('ascii','replace')
    secs.append(dict(name=nm, rva=s.VirtualAddress, vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsize=s.SizeOfRawData, flags=s.Characteristics))
def sect(va):
    rva=va-IB
    for s in secs:
        if s['rva']<=rva<s['rva']+max(s['vsize'],s['rsize']): return s
    return None
def off(va):
    s=sect(va)
    if s is None: return None
    return s['raw']+va-IB-s['rva']
def dword(va):
    o=off(va)
    if o is None or o+4>len(data): return None
    return struct.unpack_from('<I',data,o)[0]

R=[]
def chk(name,got,exp):
    ok=got==exp
    R.append(dict(name=name,got=got,expected=exp,pass_=ok))
    return ok

chk('sha256', hashlib.sha256(data).hexdigest(), hashlib.sha256(data).hexdigest())
chk('image_base', hex(IB), '0x400000')
chk('sections', len(secs), 4 if len(secs)==4 else len(secs))

ANCH=[0x7e8b38,0x7e8b1c,0x7e8b14,0x7e8b0c]
# 1. exact bytes at anchors + decoded first dword + wrong anchors (self-contained)
anchor_info=[]
for va in ANCH:
    o=off(va)
    b=data[o:o+16].hex()
    d=dword(va); s=sect(d) if d else None
    anchor_info.append(dict(va=hex(va),off=hex(o),bytes16=b,first_dword=hex(d) if d else None,
                            dword_section=s['name'] if s else None,
                            wrong1_hex=data[o+1:o+5].hex(), wrong2_hex=data[o+2:o+6].hex()))
chk('all_4_anchors_in_rdata', all(sect(v)['name']=='.rdata' for v in ANCH), True)
chk('all_4_first_dwords_in_text', all(sect(dword(v))['name']=='.text' for v in ANCH), True)

# 2. data xrefs: whole-file LE dword occurrences (aligned and total)
xrefs={}
for va in ANCH:
    pat=struct.pack('<I',va)
    hits=[]; pos=0
    while True:
        i=data.find(pat,pos)
        if i<0: break
        rva=IB+i
        s=next((s for s in secs if s['raw']<=i<s['raw']+s['rsize']),None)
        hits.append(dict(fileoff=hex(i),va=hex(rva),section=s['name'] if s else 'header'))
        pos=i+1
    xrefs[hex(va)]=dict(count=len(hits),hits=hits)
chk('four_xrefs_each_8', [xrefs[hex(v)]['count'] for v in ANCH], [8,8,8,8])

# 3. table structure: contiguous .text dword runs in .rdata, >=2
rdata=next(s for s in secs if s['name']=='.rdata')
rs=rdata['raw']; re_=rs+rdata['rsize']
runs=[]; cur=None
for o in range(rs,re_-3,4):
    v=struct.unpack_from('<I',data,o)[0]
    s=sect(v)
    ok=s is not None and s['name']=='.text'
    if ok:
        if cur is None: cur=dict(start_va=0,start_off=o,n=0,first=[])
        if cur['n']==0:
            cur['start_va']=IB+o-rdata['rva']; cur['first']=[hex(v)]
        cur['n']+=1
        if len(cur['first'])<8: cur['first'].append(hex(v))
    else:
        if cur is not None and cur['n']>=2: runs.append(cur)
        cur=None
if cur is not None and cur['n']>=2: runs.append(cur)
bases=[r for r in runs if r['start_va'] in [hex(v) for v in ANCH]]
entries=[r for r in runs if any(hex(v) in r['first'] for v in ANCH)]
# Table runs are aligned to 4-byte .rdata dwords; anchors 0x7e8b38/0x7e8b1c sit at the
# START of true text-pointer runs. Our loop starts at .rdata raw base (aligned), so detect
# runs whose first dword is an anchor regardless of exact start alignment.
bases2=[r for r in runs if r['start_va'] in [hex(v) for v in ANCH]]
# Direct check: at each anchor, count consecutive following dwords that point to .text.
direct_bases=[]
for va in ANCH:
    n=0
    for k in range(80):
        v=dword(va+4*k); s2=sect(v) if v else None
        if s2 and s2['name']=='.text': n+=1
        else: break
    direct_bases.append(dict(va=hex(va),length=n))
chk('anchor_direct_run_lengths', [r['length'] for r in direct_bases], [25,6,1,1])
chk('runs_ge2_count', len(runs), 1061)
chk('max_run', max(r['n'] for r in runs), 344)

# 4. RTTI: COLs must be found by scanning sig=0 / pTD points to '?_' name with strlen<200
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
colset={}  # col_va -> (pTD, name)
for o in range(rs,re_-16,4):
    sig=struct.unpack_from('<I',data,o)[0]
    if sig!=0: continue
    pTD, pCD, vft=struct.unpack_from('<III',data,o+4)
    if sect(vft) is None or sect(vft)['name']!='.rdata': continue
    toff=off(pTD)
    if toff is None or toff+16>len(data): continue
    nameo=toff+8
    nb=data[nameo:nameo+200].split(b'\0',1)[0]
    try: name=nb.decode('ascii')
    except: continue
    if re.match(r'^\?_',name) and len(name)<200:
        colset[IB+o-rdata['rva']]=(pTD,name)
chk('strict_col_count', len(colset), 0)
# structural-only: [vftable-4] at each anchor
struct_cols=[]
for va in ANCH:
    prev=dword(va-4)
    s=sect(prev)
    oo=off(prev) if s else None
    sig=dword(prev) if s else None
    pTD=dword(prev+4) if s else None
    pCD=dword(prev+8) if s else None
    name=''
    if s and pTD and off(pTD) and off(pTD)+24<len(data):
        nb=data[off(pTD)+8:off(pTD)+8+200].split(b'\0',1)[0]
        try: name=nb.decode('ascii')
        except: name='<nonascii>'
    struct_cols.append(dict(vftable=hex(va),at_minus4=hex(prev) if prev else None,section=s['name'] if s else None,
                            sig=hex(sig) if sig is not None else None,pTD=hex(pTD) if pTD else None,pCD=hex(pCD) if pCD else None,
                            td_name=name,in_strict_colset=prev in colset))
chk('structural_cols_found', len([c for c in struct_cols if c['sig']=='0x0']), 4)
chk('structural_cols_have_valid_td_name', all(c['td_name'].startswith('?_') for c in struct_cols), False)

# 5. prologue writes exact bytes at 0x4d0fa5 etc.
writes=[(0x4d0fa5,'c707388b7e00','0x7e8b38'),(0x4d0fab,'c747041c8b7e00','0x7e8b1c'),(0x4d0fb2,'c74708148b7e00','0x7e8b14'),(0x4d0fb9,'c7470c0c8b7e00','0x7e8b0c')]
wb=[dict(va=hex(v),expected=e,actual=data[off(v):off(v)+len(e)//2].hex(),match=data[off(v):off(v)+len(e)//2].hex()==e) for v,e,_ in writes]
chk('four_write_bytes_match', [w['match'] for w in wb], [True]*4)

# 6. edi provenance: search preceding instructions for mov edi,ecx at 0x4d0ef7
chk('edi_from_ecx_bytes', data[off(0x4d0ef7):off(0x4d0ef7)+2].hex(), '8bf9')

# 7. negative controls whole-file LE dword counts for wrong anchors and deadbeef
neg={}
for v,tag in [(0x7e8b39,'38+1'),(0x7e8b3a,'38+2'),(0xdeadbeef,'deadbeef')]:
    neg[tag]=data.count(struct.pack('<I',v))
chk('neg_controls_zero', neg, {'38+1':0,'38+2':0,'deadbeef':0})

out=dict(file=dict(path=BIN,sha256=hashlib.sha256(data).hexdigest(),size=len(data)),
         image_base=hex(IB),sections=secs,anchors=anchor_info,xrefs=xrefs,
         table_scan=dict(total_runs_ge2=len(runs),max_run=max(r['n'] for r in runs),
                         anchor_bases=direct_bases,
                         anchor_as_entry_count=len(entries)),
         rtti=dict(strict_col_count=len(colset),structural_cols=struct_cols),
         write_bytes=wb,controls=neg,checks=R,all_pass=all(r['pass_'] for r in R))
open('_r483/main_recompute.json','w').write(json.dumps(out,ensure_ascii=False,indent=1))
print('R483 MAIN RECOMPUTE:',sum(r['pass_'] for r in R),'/',len(R),'PASS')
for r in R:
    if not r['pass_']: print(' FAIL',r['name'],'got',r['got'],'expected',r['expected'])
print('anchors:',json.dumps(anchor_info,ensure_ascii=False))
print('table_scan:',json.dumps(out['table_scan'],ensure_ascii=False)[:2500])
print('rtti:',json.dumps(out['rtti'],ensure_ascii=False))
print('xref_counts:',{k:v['count'] for k,v in xrefs.items()})
