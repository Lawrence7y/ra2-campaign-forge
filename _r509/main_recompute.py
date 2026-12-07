import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data=Path(EXE).read_bytes(); pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
res={'meta':{'sha256':hashlib.sha256(data).hexdigest(),'size':len(data),'image_base':hex(IB)},'checks':[]}
def ck(name,got,exp,note=''):
 ok=(got==exp); res['checks'].append({'name':name,'got':got,'expected':exp,'ok':ok,'note':note})
def secname(va):
 for s in pe.sections:
  if IB+s.VirtualAddress<=va<IB+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
   return s.Name.decode().rstrip('\0'),s
 return None,None
def off(va):
 _,s=secname(va)
 if s is None:return None
 o=s.PointerToRawData+(va-(IB+s.VirtualAddress))
 return o if o<len(data) else None
def insns(va,n):
 o=off(va); return list(md.disasm(data[o:o+n],va)) if o is not None else []
def e8_inbound_full(target):
 # independent method: scan every raw byte position, map via section overlaps
 maps=[(s.PointerToRawData,s.SizeOfRawData,IB+s.VirtualAddress) for s in pe.sections]
 out=[]
 for i in range(len(data)-4):
  if data[i]!=0xE8: continue
  rel=struct.unpack_from('<i',data,i+1)[0]
  for raw,sz,b in maps:
   if raw<=i<raw+sz-4 and b+(i-raw)+5+rel==target: out.append(b+(i-raw))
 return sorted(set(out))
def disp32_anchors(pat):
 out=[]; i=0
 while True:
  i=data.find(pat,i)
  if i<0:break
  _,s=secname(IB+i) if False else (None,None)
  # map raw->va via sections
  for ss in pe.sections:
   if ss.PointerToRawData<=i<ss.PointerToRawData+ss.SizeOfRawData:
    out.append(IB+ss.VirtualAddress+(i-ss.PointerToRawData))
  i+=1
 return out
# ---- A card ----
nm,_=secname(0x87c584); o=off(0x87c584)
ck('A_87c584_section',nm,'.data')
ck('A_87c584_u32',struct.unpack_from('<I',data,o)[0],0x3f8,f'file_offset={o}')
iat={}
for dll in pe.DIRECTORY_ENTRY_IMPORT:
 for imp in dll.imports:
  if imp.address: iat[imp.address]=f'{dll.dll.decode()}!{imp.name.decode() if imp.name else "#"+str(imp.ordinal)}'
ck('A_IAT_7e1278',iat.get(0x7e1278),'KERNEL32.dll!HeapAlloc')
# detail anchored at exact instruction boundary 0x7c94a4 (derived from disasm scan)
seq=insns(0x7c94a4,0x10)
ck('A_align16_and_pushes',[(i.mnemonic+' '+i.op_str) for i in seq[:5]],
   ['add esi, 0xf','and esi, 0xfffffff0','push esi','push 0','push dword ptr [0xb78b9c]'],
   str([(hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in seq]))
ck('A_push18_in_cd9f5',any(i.mnemonic=='push' and i.op_str=='0x18' for i in insns(0x7cd9f5,0x50)),True)
ck('A_e8_inbound_7c9430',len(e8_inbound_full(0x7c9430)),54)
anchors=disp32_anchors(bytes.fromhex('84c58700'))
ck('A_87c584_anchor_count',len(anchors),5,str([hex(a) for a in anchors]))
# verify 5 anchoring instructions via detail at anchor-2 (disp32 within cmp/mov)
refdetails=[]
for a in anchors:
 for start in (a-2,):  # disp32 begins at instruction start+2 for cmp / +1 for mov
  found=[i for i in insns(start,8) if '0x87c584' in i.op_str and i.address in (a-2,a-1)]
  if found: refdetails.append((hex(found[0].address),found[0].mnemonic+' '+found[0].op_str))
ck('A_87c584_decoded_refs',len(refdetails),5,str(refdetails))
# ---- B card ----
o=off(0x69e7a0); rel=struct.unpack_from('<i',data,o+1)[0]
ck('B_call_69e7a0_target',0x69e7a5+rel,0x69e580,f'bytes={data[o:o+5].hex()}')
seg=insns(0x4aef42,0x74); ops=[(hex(i.address),i.mnemonic+' '+i.op_str) for i in seg]
ck('B_4aef42_push20',any(i.mnemonic=='push' and i.op_str=='0x20' for i in seg),True)
ck('B_4aef59_call_7c8e17',any(i.mnemonic=='call' and i.op_str=='0x7c8e17' and i.address==0x4aef59 for i in seg),True)
ck('B_4aef5e_mov_esi_eax',any(i.mnemonic=='mov' and i.op_str=='esi, eax' and i.address==0x4aef5e for i in seg),True)
ck('B_4aef71_call_69e740',any(i.mnemonic=='call' and i.op_str=='0x69e740' and i.address==0x4aef71 for i in seg),True,str(ops[10:16]))
i92=insns(0x4aef92,6); i_b6=insns(0x4aefb6,6)
ck('B_4aef92_vtable',i92[0].op_str,'dword ptr [esi], 0x7e2104')
ck('B_4aefb6_vtable',i_b6[0].op_str,'dword ptr [esi], 0x7e2070')
s24=insns(0x69e7f5,8)
ck('B_step24_lea',[(i.mnemonic+' '+i.op_str) for i in s24[:2]],
   ['lea ecx, [ecx + ecx*2]','lea eax, [eax + ecx*8 + 8]'],str([(hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in s24]))
for t,e in ((0x69e580,5),(0x69e740,13),(0x69e7e0,54)):
 ck(f'B_e8_inbound_{t:x}',len(e8_inbound_full(t)),e)
nm2,_=secname(0xb077bc)
ck('B_b077bc_section',nm2,'.data')
ck('B_b077bc_no_raw_file_byte',off(0xb077bc),None)
# b077bc instruction refs via disp32 anchor bc77b700
# verify instruction-level refs via A-style detail window at b077bc disp32 locations inside .text
# b077bc appears as disp32 in instructions; search raw VA encoding within file
bc_enc=[]; i=0
while True:
 i=data.find(bytes.fromhex('bc77b000'),i)
 if i<0:break
 bc_enc.append(i); i+=1
ck('B_b077bc_disp32_occurrences',len(bc_enc),5,str([hex(x) for x in bc_enc]))
# negative controls: wrong-anchor decoded at +1/+2 must NOT decode to same-semantic instruction
neg=[]
for va,exp_sem in ((0x7c94b4,'add esi, 0xf'),(0x69e581,'call 0x69e580')):
 for shift in (1,2):
  es=insns(va+shift-1,6)
  neg.append((hex(va+shift-1),' '.join(i.mnemonic+' '+i.op_str for i in es[:2])))
ck('neg_shifted_anchors_not_same_semantics',all('add esi, 0xf' not in x[1] and 'call 0x69e580' not in x[1] for x in neg),True,str(neg))
ck('neg_deadbeef_literals',sum(data.count(bytes.fromhex(x)) for x in ('deadbeef','efbeadde')),0)
res['summary']={'total':len(res['checks']),'pass':sum(1 for c in res['checks'] if c['ok'])}
Path('main_recompute.json').write_text(json.dumps(res,ensure_ascii=False,indent=2))
print(json.dumps(res['summary']))
for c in res['checks']:
 if not c['ok']: print('FAIL',c['name'],'got=',repr(c['got']),'exp=',repr(c['expected']),c.get('note','')[:300])
