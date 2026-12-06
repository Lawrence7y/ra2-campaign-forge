#!/usr/bin/env python3
"""R424 lead independent recomputation (read-only) of cards 2395/2396/2397."""
from pathlib import Path
import hashlib, struct, re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
raw=EXE.read_bytes()
sha=lambda b: hashlib.sha256(b).hexdigest()
OK=FAIL=0
def ck(name,cond,got=None):
 global OK,FAIL
 if cond: OK+=1; print('PASS',name,'' if got is None else repr(got))
 else: FAIL+=1; print('FAIL',name,'' if got is None else repr(got))
ck('EXE_SHA',sha(raw)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(raw)[:16])
pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs={s.Name.rstrip(b'\0').decode():(ib+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections}
ck('IMAGE_BASE',ib==0x400000,hex(ib))
for n,v in {'.text':(0x401000,0x3df38d,0x1000,0x3e0000),'.rdata':(0x7e1000,0x30074,0x3e1000,0x31000),'.data':(0x812000,0x367be4,0x412000,0x6c000)}.items():
 ck('SECTION_'+n,secs.get(n)==v,secs.get(n))
def off(va):
 for b,vs,p,rs in secs.values():
  if b<=va<b+vs and va-b<rs: return p+va-b
 raise KeyError(hex(va))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def e8sites(target):
 b,vs,p,rs=secs['.text']; chunk=raw[p:p+rs]; base=b; out=[]
 for i in range(len(chunk)-4):
  if chunk[i]==0xe8 and base+i+5+struct.unpack_from('<i',chunk,i+1)[0]==target: out.append(base+i)
 return out
# A1: 0x431b20 field writes, sites, old/new table bytes
ins=list(md.disasm(raw[off(0x431b20):off(0x431b20)+0x100],0x431b20))
ret=next(i for i in ins if i.mnemonic=='ret')
writes=[i for i in ins if i.address<ret.address and i.mnemonic=='mov' and i.op_str.startswith('dword ptr [eax') or i.address<ret.address and i.mnemonic=='mov' and re.match(r'(byte|word) ptr \[eax',i.op_str)]
ck('A_431B20_RET',ret.address==0x431b7e,hex(ret.address))
ck('A_431B20_WRITES_26',len(writes)==26,len(writes))
disps=set()
for i in writes:
 m=re.search(r'\[eax(?: \+ (0x[0-9a-f]+|\d+))?\]',i.op_str)
 disps.add(m.group(1) if m else '0x0')
ck('A_431B20_DISP_BUCKETS',len(disps)==26,len(disps))
ck('A_431B20_OLD_VPTR',raw[off(0x431b78):off(0x431b78)+6]==bytes.fromhex('c7002c3a7e00'),raw[off(0x431b78):off(0x431b78)+6].hex())
sites=e8sites(0x431b20)
ck('A_431B20_CALL_SITES',sites==[0x47a9d3,0x47aa03,0x47aa33],[hex(x) for x in sites])
for va in [0x47a9e3,0x47aa10,0x47aa3c]:
 ck('A_WRITE_'+hex(va),raw[off(va):off(va)+6]==bytes.fromhex('c70668167e00'),raw[off(va):off(va)+6].hex())
# A2: independent constructor body and call sites
ins=list(md.disasm(raw[off(0x47a9d0):off(0x47a9d0)+0x40],0x47a9d0))
seq=[(i.address,i.bytes.hex(),i.mnemonic,i.op_str) for i in ins[:12]]
ck('A_47A9D0_12_INS',len(seq)==12 and seq[0][1]=='56' and seq[-1][0]==0x47a9f1 and seq[-1][1]=='c20400',[seq[0][1],hex(seq[-1][0]),seq[-1][1]])
ck('A_47A9D0_WRITES_VPTR',sum(1 for insn in ins if insn.address<0x47a9f1 and insn.bytes.hex()=='c70668167e00')==1,sum(1 for insn in ins if insn.address<0x47a9f1 and insn.bytes.hex()=='c70668167e00'))
ck('A_47A9D0_CALLS',[(hex(i[0]),i[3]) for i in seq if i[2]=='call']==[(hex(0x47a9d3),'0x431b20'),(hex(0x47a9e9),'0x47ae10')],[(hex(i[0]),i[3]) for i in seq if i[2]=='call'])
ck('A_47A9D0_NO_47AA30_AF10',not any(i[2]=='call' and ('0x47aa30' in i[3] or '0x47af10' in i[3]) for i in seq),None)
ck('A_47AF10_CALLSITES',len(e8sites(0x47af10))==21,len(e8sites(0x47af10)))
ck('A_47A9D0_CALLSITES',len(e8sites(0x47a9d0))==13,len(e8sites(0x47a9d0)))
ck('A_47AE10_CALLSITES',len(e8sites(0x47ae10))==7,len(e8sites(0x47ae10)))
A=(ROOT/'_r424/S424-R424-A/EVIDENCE.md').read_text(errors='replace')
pairs=[]
for line in A.splitlines():
 if not (line.startswith('| 0x') and 'NO |' in line and '->0x47a9d0' in line and ' = ' in line): continue
 cells=[c.strip() for c in line.strip('|').split('|')]
 nums=re.findall(r'= ([+-]?\d+)',' '.join(cells))
 if len(nums)==2: pairs.append((cells[0],cells[1],nums[0],nums[1]))
ck('A_SLOT_TABLE_7',len(pairs)==7,[(hex(int(a,16)),c,d) for a,_,c,d in pairs])
ck('A_SLOT_ALL_DIFFERENT',all(int(c)!=int(d) for _,_,c,d in pairs),[int(c) for _,_,c,d in pairs])
for va,exp in [(0x7e1668,['0x401950','0x401940','0x47ae10','0x65d150']),(0x7e16b0,['0x4019a0','0x401940','0x473fc0','0x65d150']),(0x7e3a2c,['0x432610','0x401940','0x431e80','0x65d150'])]:
 dw=[hex(x) for x in struct.unpack_from('<4I',raw,off(va))]
 ck('A_VTABLE_'+hex(va),dw==exp,dw)
# B: global direct writes and negative anchors
b=raw[off(0x401000):off(0x401000)+0x3e0000]
for pat,total in [('c70668167e00',7),('c706b0167e00',6)]:
 ck('B_GLOBAL_WRITE_'+pat,b.count(bytes.fromhex(pat))==total,b.count(bytes.fromhex(pat)))
for va in [0x7e1669,0x7e16b1,0x7e3a2d]:
 ck('B_NEG_'+hex(va),raw[off(va):off(va)+2]!=b'\xc7\x06',raw[off(va):off(va)+2].hex())
ck('B_431B21_NOT_INSN',0x431b21 not in {i.address for i in md.disasm(raw[off(0x431b20):off(0x431b20)+0x10],0x431b20)},None)
# C: baseline floors and section bytes
R14=ROOT/'lead/next_re_20261117_r14'
src=next((R14/'R17_LEAD_BASELINE').glob('*R424_pre_check_disc.py.bak')).read_text(errors='replace')
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',src,re.S)
floors={int(a):int(b) for a,b in re.findall(r'^\s*(\d+):\s*(\d+),',m.group(1),re.M)}
norm='\n'.join(f'{k}:{floors[k]}' for k in sorted(floors))
ck('C_FLOORS_695',len(floors)==695,len(floors))
ck('C_FLOORS_SHA',sha(norm.encode())=='e1915a588b85528931cc38d6b0b28b5abdea8359dcbb5a46d1014e9ee03f8741',sha(norm.encode())[:16])
ck('C_FLOORS_348_350_474',(floors[348],floors[350],floors[474])==(13706,12664,1301),(floors[348],floors[350],floors[474]))
rc=next((R14/'R17_LEAD_BASELINE').glob('*R424_pre_R14_COMMON.md.bak')).read_text(errors='replace').split('\n')
starts=[]
for i,l in enumerate(rc):
 mm=re.match(r'^##\s+2\.(\d+)\b',l)
 if mm: starts.append((int(mm.group(1)),i))
secbytes={}
for j,(n,i) in enumerate(starts):
 end=starts[j+1][1] if j+1<len(starts) else len(rc)
 secbytes[n]=len('\n'.join(rc[i:end]).encode('utf-8'))
ck('C_SECTIONS_697',len(secbytes)==697,len(secbytes))
ck('C_SECTION_708_709_710',(secbytes.get(708),secbytes.get(709),secbytes.get(710))==(1402,2019,2178),(secbytes.get(708),secbytes.get(709),secbytes.get(710)))
ck('C_UNPINNED_708_709',sorted(set(secbytes)-set(floors))==[708,709],sorted(set(secbytes)-set(floors)))
prop=dict(floors); prop.update({708:1402,709:2019,710:2061,711:1771})
pnorm='\n'.join(f'{k}:{prop[k]}' for k in sorted(prop))
ck('C_PROPOSED_698_SHA',len(prop)==698 and sha(pnorm.encode())=='2c24181eb6c297cd05e1c59badea45bdc9409a8706d1ee93fe8a12d4158fa1da',(len(prop),sha(pnorm.encode())[:16]))
# evidence files and protected-file immutability
for tag,frag in [('A','静态配平'),('B','H3'),('C','71ab77b0c3311b06')]:
 e=ROOT/f'_r424/S424-R424-{tag}/EVIDENCE.md'
 ck('EVIDENCE_'+tag,e.exists() and frag in e.read_text(errors='replace'),None)
# protected four-piece files intentionally changed by Lead; immutability checked before writes
# R424 post-write four-piece CR/LF and section-body sanity (will be valid only after durable write)
BASE=ROOT/'lead/next_re_20261117_r14'
expected={'R14_COMMON.md':(1081,3685409),'LEAD_LOCK':(137,2706123),'GOAL_THREE_TARGETS_20261018.md':(337,6491839),'STATUS_BOARD.md':(0,None),'BOARD_ARCHIVE.md':(2952,None)}
for rel,(cr,want_size) in expected.items():
 p=ROOT/('lead/' if rel in ('LEAD_LOCK','GOAL_THREE_TARGETS_20261018.md') else 'lead/next_re_20261117_r14/')/rel
 b=p.read_bytes()
 ck('FINAL_CR_'+rel,b.count(b'\r')==cr,b.count(b'\r'))
 if want_size is not None: ck('FINAL_BYTES_GREW_'+rel, len(b)>want_size,len(b))
print('TOTAL %d checks: %d PASS %d FAIL'%(OK+FAIL,OK,FAIL))
sys.exit(1 if FAIL else 0)
