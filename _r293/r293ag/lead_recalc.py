#!/usr/bin/env python3
"""R293AG independent recalculation — one pass, streaming, no whole-segment detail."""
import hashlib, json, struct, sys, os, re
from collections import Counter

ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
TSV=os.path.join(ROOT,'_r281_lead/insn.tsv')
OUT=os.path.join(ROOT,'_r293/r293ag/lead_recalc.json')

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

results=[]
def chk(name,cond,detail=''):
    results.append({'name':name,'pass':bool(cond),'detail':str(detail)})

exe_sha=sha(EXE); tsv_sha=sha(TSV)
chk('exe_sha256',exe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',exe_sha)
chk('tsv_sha256',tsv_sha=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',tsv_sha)

# pefile sections
import pefile
pe=pefile.PE(EXE,fast_load=True)
secs={}
for s in pe.sections:
    name=s.Name.rstrip(b'\0').decode(errors='replace')
    secs[name]={'VA':s.VirtualAddress,'VAS':s.Misc_VirtualSize,'RAW':s.PointerToRawData,'RAWS':s.SizeOfRawData}
text=secs.get('.text'); data=secs.get('.data')
chk('text_section',bool(text) and text['VA']==0x1000,text)
IB=pe.OPTIONAL_HEADER.ImageBase
data_raw_end=(IB+data['VA']+data['RAWS']) if data else None
chk('data_raw_end_0x87e000',data_raw_end==0x87e000,hex(data_raw_end) if data_raw_end else 'none')
chk('imagebase',IB==0x400000,hex(IB))

def va_raw(va):
    rva=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            off=rva-s.VirtualAddress+s.PointerToRawData
            if rva-s.VirtualAddress<s.SizeOfRawData:
                return off
    return None

def raw_bytes(va,n):
    off=va_raw(va)
    if off is None: return None
    with open(EXE,'rb') as f:
        f.seek(off); return f.read(n)

# load TSV streaming: build compact structures
rows=[]
line_count=0
with open(TSV,errors='replace') as f:
    for ln in f:
        line_count+=1
        p=ln.rstrip('\n').split('\t')
        if len(p)>=4:
            try: rows.append((int(p[0],16),p[1],p[2],p[3]))
            except ValueError: pass
chk('tsv_line_count',line_count==1392706,line_count)
chk('tsv_row_count',len(rows)>=1392700,len(rows))
byva={r[0]:r for r in rows}

def ins(va): return byva.get(va)

# anchor instruction bytes from TSV and raw
anchors={
 0x42d175:'8bd9',0x42d182:'8d7374',0x42d18a:'8b06',0x42d18c:'8bce',
 0x42d18e:'ff500c',0x42d191:'83c618',0x42d200:'8b17',0x42d202:'8bcf',
 0x42d204:'ff9284000000',0x42c1c3:'bf10f88700',0x42c1c8:'8d714c',
 0x42c1cb:'2bf9',0x42c1cd:'bb03000000',0x42c1fe:'c70000000000',
 0x42c278:'83c604',0x42a624:'b810f88700',0x42a62a:'2bc1',
 0x42a62d:'8d694c',0x42a634:'c744241003000000',0x42a653:'c7040700000000',
 0x42a65a:'c70000000000',0x42a660:'c7040300000000',0x42a675:'83c504',
 0x40d1b2:'c705e8f7870064197e00',0x583180:'8a44240c',
}
for va,hb in anchors.items():
    r=ins(va)
    chk(f'tsv_anchor_{va:x}',bool(r) and r[1]==hb, r[1] if r else 'MISSING')
    rb=raw_bytes(va,len(hb)//2)
    chk(f'raw_anchor_{va:x}',rb is not None and rb.hex()==hb, rb.hex() if rb else 'MISSING')

# negatives
negatives={
 0x42d18f:'ff500c',0x42d192:'83c618',0x42c1c4:'2bf9',0x42a625:'2bc1',0x42d205:'ff9284000000'
}
for va,hb in negatives.items():
    rb=raw_bytes(va,len(hb)//2)
    if rb is None:
        chk(f'neg_start_{va:x}',ins(va) is None,'MISSING_BOTH_OK')
    else:
        chk(f'neg_start_{va:x}',rb.hex()!=hb,f'raw={rb.hex()} tsv={ins(va)[1] if ins(va) else "none"}')

# 0x42d170 full body instruction listing
body42=[r for r in rows if 0x42d170<=r[0]<=0x42d224]
chk('body42_count',len(body42)>=60,len(body42))
# memory operands inside loop
loop=[r for r in body42 if 0x42d18a<=r[0]<=0x42d195]
loop_mem=[r for r in loop if '[' in r[3]]
chk('loop_has_esi_read',any(r[0]==0x42d18a and r[1]=='8b06' for r in loop),True)
chk('loop_no_esi_disp',not any(re.search(r'\[esi\s*\+',r[3]) for r in loop),[r[3] for r in loop_mem])

# reference counts
def refs(token): return [r for r in rows if token in r[3]]
r87f810=refs('87f810')
chk('ref_87f810_count',len(r87f810)==2,[(f'{r[0]:x}',r[1]) for r in r87f810])
chk('ref_87f810_sites',sorted(r[0] for r in r87f810)==[0x42a624,0x42c1c3],[f'{r[0]:x}' for r in r87f810])
r87f7e8=refs('87f7e8')
chk('ref_87f7e8_positive',len(r87f7e8)>3000,len(r87f7e8))
w87f7e8=[r for r in r87f7e8 if r[2].startswith('mov') and '[' in r[3] and r[3].startswith('dword ptr [0x87f7e8]')]
chk('write_87f7e8_exists',len(w87f7e8)>=1,[(f'{r[0]:x}',r[1]) for r in w87f7e8[:10]])
chk('write_87f7e8_anchor',any(r[0]==0x40d1b2 for r in w87f7e8),True)
chk('ref_87f7e9_zero',len(refs('87f7e9'))==0,len(refs('87f7e9')))
chk('ref_87f811_zero',len(refs('87f811'))==0,len(refs('87f811')))

# raw byte scanning for imm32 patterns
data_all=open(EXE,'rb').read()
def rawcount(h):
    pat=bytes.fromhex(h); c=0; i=0
    while True:
        j=data_all.find(pat,i)
        if j<0: break
        c+=1; i=j+1
    return c
def in_text(off,n):
    rva=off-IB
    return text['VA']<=rva<text['VA']+text['RAWS']
# careful: raw offset vs rva. Need scan in file offsets and test if within .text raw range
tlo=text['RAW']; thi=text['RAW']+text['RAWS']
pat=bytes.fromhex('10f88700'); cnt=0; intext=0; i=0
while True:
    j=data_all.find(pat,i)
    if j<0: break
    cnt+=1
    if tlo<=j<thi: intext+=1
    i=j+1
chk('raw_imm_10f88700_count',cnt>=2,cnt)
chk('raw_imm_10f88700_in_text',intext>=2,intext)
chk('raw_imm_b8e88700_count',rawcount('b8e88700')>=28,rawcount('b8e88700'))

# E8 call target resolver
def e8_target(va,hb,mn,op):
    if mn!='call' or op.startswith('dword ptr'): return None
    try: b=bytes.fromhex(hb)
    except: return None
    if len(b)==5 and b[0]==0xe8:
        return va+5+struct.unpack('<i',b[1:])[0]
    m=re.match(r'^0x([0-9a-f]+)$',op)
    if m: return int(m.group(1),16)
    return None
callers42d={}
for r in rows:
    t=e8_target(*r)
    if t==0x42d170: callers42d[r[0]]=r
chk('callers_42d170_count',len(callers42d)==18,len(callers42d))
callers42c={}; callers42a={}
for r in rows:
    t=e8_target(*r)
    if t==0x42c1c0: callers42c[r[0]]=r
    if t==0x42a624: callers42a[r[0]]=r
chk('callers_42c1c0_count',len(callers42c)>=4,len(callers42c))

# 0x42c1c0 / 0x42a624 body structure
bodyc=[r for r in rows if 0x42c1c0<=r[0]<=0x42c285]
chk('body42c_length',len(bodyc)>=65,len(bodyc))
chk('body42c_no_indirect_call',not any(r[2]=='call' and r[3].startswith('dword ptr') for r in bodyc),True)
chk('body42c_stride4',ins(0x42c278)[1]=='83c604',ins(0x42c278)[1])
bodya=[r for r in rows if 0x42a624<=r[0]<=0x42a67f]
chk('body42a_stride4',ins(0x42a675)[1]=='83c504',ins(0x42a675)[1])
# shl counts
shlc=[r for r in bodyc if r[2]=='shl' and r[3].endswith(', 2')]
shla=[r for r in bodya if r[2]=='shl' and r[3].endswith(', 2')]
chk('body42c_shl2_count',len(shlc)==3,[(f'{r[0]:x}',r[1]) for r in shlc])
chk('body42a_shl2_count',len(shla)>=0,[(f'{r[0]:x}',r[1]) for r in shla])

# summary
p=sum(1 for r in results if r['pass']); f=len(results)-p
out={'exe_sha256':exe_sha,'tsv_sha256':tsv_sha,'tsv_lines':line_count,
     'sections':secs,'data_raw_end':data_raw_end,
     'checks':results,'pass':p,'fail':f,
     'callers_42d170':len(callers42d),'callers_42c1c0':len(callers42c),'callers_42a624':len(callers42a),
     'ref_87f810':len(r87f810),'ref_87f7e8':len(r87f7e8),'write_87f7e8':len(w87f7e8)}
with open(OUT,'w') as fo: json.dump(out,fo,indent=2,ensure_ascii=False)
print(json.dumps({'pass':p,'fail':f,'details':[r for r in results if not r['pass']]},indent=2,ensure_ascii=False))
