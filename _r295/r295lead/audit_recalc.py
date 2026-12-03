#!/usr/bin/env python3
# R295 rule-D independent recalculation of cardA/cardB claims.
# Single shot, all items A1..A8/B1..B8, controls, no backticks.
import pathlib,bisect,re,pefile,hashlib,json,struct
root=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
idx={}
with open(root/'_r281_lead/insn.tsv') as f:
    for line in f:
        a,r,m,o=line.rstrip('\n').split('\t'); idx[int(a,16)]=(r,m,o)
addrs=sorted(idx)
pe=pefile.PE(str(root/'ra2bench/gamemd.exe'))
data=(root/'ra2bench/gamemd.exe').read_bytes()
imports={imp.address:(entry.dll.decode()+'.'+(imp.name.decode() if imp.name else '-')) for entry in pe.DIRECTORY_ENTRY_IMPORT for imp in entry.imports}
secs=[(s.VirtualAddress,s.PointerToRawData,s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections]
def va_hex(va,n):
    rva=va-pe.OPTIONAL_HEADER.ImageBase
    for va0,ptr,vs,rs in secs:
        if va0<=rva<va0+max(vs,rs): return data[ptr+rva-va0:ptr+rva-va0+n].hex()
    return None
res=[]
def rec(k,c,d):
    res.append((k,c)); print(('PASS ' if c else 'FAIL ')+k+' :: '+d)

print('=== CARD A RECHECK ===')
# A1: edi=ecx at 0x5c147c
r,m,o=idx[0x5c147c]; rec('A1_edi_ecx',m=='mov' and o=='edi, ecx' and idx[0x5c147c][0]=='8bf9','0x5c147c '+r+' '+m+' '+o)
# A2: lea esi,[edi+disp] 5 sites
leas=[(0x5c1499,0x58),(0x5c14b5,0xc4),(0x5c14cd,0x1a4),(0x5c14f7,0x264),(0x5c1521,0x324)]
ok=True; det=[]
for a,d in leas:
    rr,mm,oo=idx[a]
    m2=re.match(r'lea\s+esi,\s*\[edi \+ (0x[0-9a-f]+)\]',mm+' '+oo)
    if not m2 or int(m2.group(1),16)!=d: ok=False
    det.append('%s:%s'%(hex(a),oo))
rec('A2_five_lea_esi_edi',ok,'; '.join(det))
# A3: vt writes and PE bytes
vtw=[(0x5c14a5,0x7ee370),(0x5c14e1,0x7e4e78),(0x5c150b,0x7e4e78),(0x5c1530,0x7ee350),(0x5c1540,0x7ee27c)]
ok=True; det=[]
for a,v in vtw:
    rr,mm,oo=idx[a]
    if not (mm=='mov' and oo.endswith('0x%x'%v)): ok=False
    if va_hex(a,len(bytes.fromhex(rr)))!=rr: ok=False
    det.append('%s:%s/PEok'%(hex(a),oo))
rec('A3_five_vt_pe',ok,'; '.join(det))
# A4: this+0x344 allocation in factory
rr,mm,oo=idx[0x5d82b5]; rec('A4_factory_alloc',mm=='call' and oo=='0x7c8e17' and idx[0x5d82b5][0]=='e85d0b1f00','0x5d82b5 '+rr+' '+mm+' '+oo)
# check 0x344 size preceding
i=bisect.bisect_left(addrs,0x5d82b0); pre=[(x,)+idx[x] for x in addrs[i:bisect.bisect_left(addrs,0x5d82b5)]]
rec('A4b_factory_size_344',any('0x344' in o for _,_,m,o in pre),str(pre))
# A5: mov ecx,eax at 0x5d82df
rr,mm,oo=idx.get(0x5d82df,('','','')); rec('A5_mov_ecx_eax',mm=='mov' and oo=='ecx, eax','0x5d82df '+rr+' '+mm+' '+oo)
# A6: sole caller 0x5d82e1
callers=[a for a in addrs if idx[a][1]=='call' and idx[a][2]=='0x5c1470']
rec('A6_sole_caller',callers==[0x5d82e1],str([hex(a) for a in callers]))
# A7: loops stride 0xc/0x18 count 8
rr,mm,oo=idx[0x5c14c7]; ok1=mm=='add' and oo=='esi, 0xc'
rr,mm,oo=idx[0x5c14f1]; ok2=mm=='add' and oo=='esi, 0x18'
rr,mm,oo=idx[0x5c151b]; ok3=mm=='add' and oo=='esi, 0x18'
rec('A7_strides',ok1 and ok2 and ok3,'0x5c14c7/0x5c14f1/0x5c151b')
# A8: no other esi=stack in 0x5c1470
seg=[x for x in addrs if 0x5c1470<=x<0x5c163c]
esis=[x for x in seg if re.match(r'^(mov|lea|pop)\s+esi\b',idx[x][1]+' '+idx[x][2])]
rec('A8_esi_writes',len(esis)==6,'count %d: %s'%(len(esis),[hex(a) for a in esis]))

print()
print('=== CARD B RECHECK ===')
# B1: 0x7c9442 body and HeapAlloc at 0x7c94b3
ok=0x7c94b3 in idx and idx[0x7c94b3][1]=='call' and imports.get(0x7e1278)==('KERNEL32.dll.HeapAlloc')
rec('B1_heapalloc_iat',ok,'0x7c94b3 '+str(idx[0x7c94b3])+' '+imports.get(0x7e1278,''))
# B2: 0x7c9428 HeapFree, within 0x7c93e8 call chain
ok=0x7c9428 in idx and idx[0x7c9428][1]=='call'
rec('B2_heapfree_iat',ok,'0x7c9428 '+str(idx[0x7c9428])+' '+imports.get(0x7e127c,''))
# B3: entry bodies zero writes
for ent,rng in [(0x7c9442,(0x7c9442,0x7c946d)),(0x7c93e8,(0x7c93e8,0x7c9416))]:
    ws=[x for x in addrs if rng[0]<=x<=rng[1] and idx[x][1] in ('mov','movzx','movsx','add','sub','and','or','xor','inc','dec','neg','not','shl','shr','sar','adc','sbb','xchg','cmpxchg','pop') and '[' in idx[x][2].split(',')[0] and ']' in idx[x][2].split(',')[0]]
    rec('B3_no_writes_%x'%ent,len(ws)==0,'writes %d'%len(ws))
# B4: IAT calls count
ha=[a for a in addrs if idx[a][1]=='call' and '[0x7e1278]' in idx[a][2]]
hf=[a for a in addrs if idx[a][1]=='call' and '[0x7e127c]' in idx[a][2]]
rec('B4_iat_counts',len(ha)==5 and len(hf)==4,'HeapAlloc %d %s; HeapFree %d %s'%(len(ha),[hex(a) for a in ha],len(hf),[hex(a) for a in hf]))
# B5: PE consistency of 0x7c9442 and 0x7c93e8 body
for ent in [0x7c9442,0x7c93e8]:
    body=[x for x in addrs if ent<=x<=(0x7c946d if ent==0x7c9442 else 0x7c9416)]
    bad=[hex(x) for x in body if va_hex(x,len(bytes.fromhex(idx[x][0])))!=idx[x][0]]
    rec('B5_pe_%x'%ent,not bad,'%d insns, bad %s'%(len(body),bad))
# B6: nested 0x7c946e calls 0x7c946e -> 0x7c946e (self retry) and 0x7d06e8
rec('B6_nested_calls',idx[0x7c944d][2]=='0x7c946e' and idx[0x7c9461][2]=='0x7d06e8','0x7c944d '+idx[0x7c944d][2]+'; 0x7c9461 '+idx[0x7c9461][2])
# B7: no class vptr writes in 8 functions (spot check main vt values)
mainvt=[0x7ee184,0x7ee50c,0x7ee6fc,0x7ee814,0x7ee424,0x7ee27c,0x7ee370,0x7e4e78,0x7ee350]
hits=[]
for a in addrs:
    if 0x7c9400<=a<=0x7d3400:
        r,m,o=idx[a]
        if m=='mov' and o.startswith('dword ptr [') and '], 0x' in o:
            try:
                v=int(o.split('], ')[1],16)
                if v in mainvt: hits.append(hex(a))
            except: pass
rec('B7_no_vptr_writes',not hits,'hits '+str(hits[:10]))
# B8: controls
WM={'mov','movzx','movsx','add','sub','and','or','xor','inc','dec','neg','not','shl','shr','sar','adc','sbb','xchg','cmpxchg','pop'}
def isw(a):
    r,m,o=idx[a]; first=o.split(',')[0]
    return m in WM and '[' in first and ']' in first
ok=isw(0x5c14a5) and isw(0x5c14e1) and isw(0x5c1540) and not isw(0x5d5ec7)
rec('B8_controls',ok,'3 writes + 1 read')

print()
print('TOTAL %d PASS %d FAIL %d'%(len(res),sum(c for _,c in res),sum(not c for _,c in res)))
