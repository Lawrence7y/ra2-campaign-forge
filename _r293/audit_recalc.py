import hashlib, json, re, struct
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; BIN=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
rows=[]
with TSV.open(encoding='utf-8',errors='replace') as f:
 for line in f:
  a,b,m,o=line.rstrip('\n').split('\t',3)
  rows.append((int(a,16),a,b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
binb=BIN.read_bytes(); sym=json.loads(SYM.read_text())['classes']
res=[]
def ck(name,cond,detail=''): res.append((name,bool(cond),detail))
def at(a):
 i=idx.get(a); return rows[i] if i is not None else None
def dword(a): return struct.unpack_from('<I',binb,a-0x400000)[0]
def e8(target):
 out=[]
 for r in rows:
  a,aa,b,m,o=r
  if m=='call' and len(b)==10 and b.startswith('e8'):
   if a+5+struct.unpack('<i',bytes.fromhex(b[2:]))[0]==target: out.append(a)
 return out
def window(lo,hi): return [r for r in rows if lo<=r[0]<hi]
# P1
c89=e8(0x5d89f0); c8a=e8(0x5d8a25); c86=e8(0x5d86d0)
ck('P1_calls_89f0',c89==[0x5d5f62,0x5d6048,0x5d609b,0x5d617c,0x5d61cf,0x5d79f0],','.join(hex(x) for x in c89))
ck('P1_calls_8a25_zero',len(c8a)==0,str(len(c8a)))
ck('P1_calls_86d0_one',c86==[0x5d7d08],','.join(hex(x) for x in c86))
# P2 host A
anchA={0x5d5f3d:'bf20ed7e00',0x5d5f5d:'b9a0fdab00',0x5d5f62:'e8892a0000',0x5d5f67:'893da0fdab00',0x5d5fc0:'893da0fdab00',0x5d604d:'c705a0fdab0020ed7e00'}
for a,b in anchA.items(): ck(f'P2_anchor_{a:x}',at(a) is not None and at(a)[2]==b,at(a)[2] if at(a) else 'missing')
hostA=window(0x5d5f30,0x5d5ff9)
va=[r for r in hostA if r[4].startswith('dword ptr [0xabfda0],')]
ck('P2_hostA_vptr_writes',len(va)==2 and all(r[4].endswith('edi') for r in va),','.join(hex(r[0]) for r in va))
ck('P2_hostA_no_immediate_vptr_store',not any(r[3]=='mov' and r[4].startswith('dword ptr [0xabfda0], 0x') for r in hostA))
ck('P2_control_5b28',at(0x5d5b28)[2]=='c705a0fdab0040ed7e00')
# P3 host B
anchB={0x5d79e6:'b9a0fdab00',0x5d79f0:'e8fb0f0000',0x5d79f5:'bf20ed7e00',0x5d79fa:'892db4fdab00',0x5d7a05:'893da0fdab00'}
for a,b in anchB.items(): ck(f'P3_anchor_{a:x}',at(a) is not None and at(a)[2]==b,at(a)[2] if at(a) else 'missing')
hostB=window(0x5d7590,0x5d7cc8)
vb=[r for r in hostB if r[4].startswith('dword ptr [0xabfda0],')]
ck('P3_hostB_vptr_writes',len(vb)==4 and all(r[4].endswith('edi') for r in vb),','.join(hex(r[0]) for r in vb))
ck('P3_hostB_no_immediate_vptr_store',not any(r[3]=='mov' and r[4].startswith('dword ptr [0xabfda0], 0x') for r in hostB))
# P4 init
body=window(0x5d86d0,0x5d872b)
ck('P4_body27',len(body)==27,str(len(body)))
anchI={0x5d86d9:'c7460400000000',0x5d86eb:'c70640ed7e00',0x5d8704:'e80e071f00',0x5d870c:'894604',0x5d870f:'c6460d01',0x5d8713:'c70620ed7e00',0x5d8719:'c746140a000000',0x5d8720:'c7461000000000',0x5d872a:'c20800'}
for a,b in anchI.items(): ck(f'P4_anchor_{a:x}',at(a) is not None and at(a)[2]==b,at(a)[2] if at(a) else 'missing')
ck('P4_writeback',at(0x5d870c)[4]=='dword ptr [esi + 4], eax')
ck('P4_no_10_before_alloc',not any(re.search(r'\[esi \+ 0x10\]',r[4]) for r in body if r[0]<0x5d8704))
# P5 symbols and vtable PE
sd=sym['?$DynamicVectorClass@PAVMultiplayerGameMode@@']; sb=sym['?$VectorClass@PAVMultiplayerGameMode@@']
ck('P5_sym_derived',sd['vtable_va']=='007EED20' and sd['vfuncs'][2]=='005D8730',str(sd['vfuncs'][2]))
ck('P5_sym_base',sb['vtable_va']=='007EED40' and sb['vfuncs'][2]=='005D8590',str(sb['vfuncs'][2]))
ck('P5_pe_slot_derived',dword(0x7eed28)==0x5d8730,hex(dword(0x7eed28)))
ck('P5_pe_slot_base',dword(0x7eed48)==0x5d8590,hex(dword(0x7eed48)))
# P6 setter offsets
setd=window(0x5d8730,0x5d87d5); setb=window(0x5d8590,0x5d863c)
ck('P6_derived_read10',any(r[0]==0x5d87c4 and r[4]=='ecx, dword ptr [esi + 0x10]' for r in rows))
ck('P6_derived_write10',any(r[0]==0x5d87cb and r[4]=='dword ptr [esi + 0x10], eax' for r in setd))
ck('P6_base_no_10_14',not any(re.search(r'\[esi \+ 0x(10|14)\]',r[4]) for r in setb))
ck('P6_init_writes',at(0x5d8719)[2]=='c746140a000000' and at(0x5d8720)[2]=='c7461000000000')
# P7 exact offset write count
w10=[]; w14=[]
for r in rows:
 if 0x5d5000<=r[0]<0x5d9000 and r[3]=='mov':
  if r[4].startswith('dword ptr [esi + 0x10],'): w10.append(r[0])
  if r[4].startswith('dword ptr [esi + 0x14],'): w14.append(r[0])
ck('P7_w10_count12',len(w10)==12,','.join(hex(x) for x in w10))
ck('P7_w14_count1',len(w14)==1 and w14[0]==0x5d8719,','.join(hex(x) for x in w14))
# P8 recalc review
lead=(ROOT/'_r293/lead_recalc.txt').read_text(errors='replace')
ck('P8_lead_recalc_38_38','CHECKS 38 / 38' in lead and 'FAIL ' not in lead)
ck('P8_no_runtime_claim','runtime' not in lead.lower())
print('P1 direct E8 calls',*[hex(x) for x in c89],'8a25',len(c8a),'86d0',[hex(x) for x in c86])
print('P2 hostA vptr writes',[hex(r[0]) for r in va],'no immediate store',not any(r[3]=='mov' and r[4].startswith('dword ptr [0xabfda0], 0x') for r in hostA))
print('P3 hostB vptr writes',[hex(r[0]) for r in vb],'no immediate store',not any(r[3]=='mov' and r[4].startswith('dword ptr [0xabfda0], 0x') for r in hostB))
print('P4 body',len(body),'writeback',hex(0x5d870c),at(0x5d870c)[2],at(0x5d870c)[4])
print('P5 slots',hex(dword(0x7eed28)),hex(dword(0x7eed48)))
print('P6 derived 10',[hex(0x5d87c4),hex(0x5d87cb)],'base none',not any(re.search(r'\[esi \+ 0x(10|14)\]',r[4]) for r in setb))
print('P7 writes +10',len(w10),[hex(x) for x in w10],'+14',len(w14),[hex(x) for x in w14])
print('AUDIT_RECALC_CHECKS',sum(1 for _,c,_ in res if c),'/',len(res))
for n,c,d in res: print(('PASS' if c else 'FAIL'),n,d)
