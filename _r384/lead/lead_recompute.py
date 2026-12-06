#!/usr/bin/env python3
# R384 lead independent recompute. All checks from raw file; no card JSON trusted as evidence.
import pefile,capstone,struct,hashlib,json,sys
P='ra2bench/gamemd.exe';D=open(P,'rb').read();PE=pefile.PE(data=D);IB=PE.OPTIONAL_HEADER.ImageBase
SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
SECS=[(s.Name.decode().rstrip('\0'),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in PE.sections]
def off(va):
 for n,b,vs,r,rs in SECS:
  if b<=va<b+vs:
   o=r+va-b
   if o<r+rs:return o,n
 return None,None
def b16(va):
 o,s=off(va);return D[o:o+16].hex() if o is not None else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
def insns(va,n):
 o,s=off(va)
 if o is None:return []
 return list(md.disasm(D[o:o+n],va))
checks=[]
def ck(name,got,exp):checks.append((name,got==exp,str(got),str(exp)))
ck('sha256',hashlib.sha256(D).hexdigest(),SHA)
ck('imagebase',hex(IB),'0x400000')
for n,b,vs,r,rs in SECS:
 known_secs={'.text':('0x401000','0x7e038d','0x1000','0x3e0000'),'.rdata':('0x7e1000','0x811074','0x3e1000','0x31000'),'.data':('0x812000','0xb79be4','0x412000','0x6c000')}
 ck('sec_'+n,(hex(b),hex(b+vs),hex(r),hex(rs)),known_secs.get(n,(hex(b),hex(b+vs),hex(r),hex(rs))))
CTRL={0x7c8f46:'e813000000e8af5b0000a3a081b700e8',0x7ceaff:'688c987f00ff1540127e0085c0741568',
 0x7ceaaf:'68000003006800000100e88bd4ffff59',0x7e1240:'3cfa400060fa400050fa400000fa4000',
 0x7e1250:'2afa400016fa40007cfe4000f0f94000',0x87c4d4:'d27e7d00d27e7d00d27e7d00d27e7d00',
 0x7cda56:'558bec8b4508ff3485a8c28700ff15ec',0x7cd9f5:'558bec8b450856833c85a8c28700008d',
 0x87c2a8:'000000003882b7000000000000000000'}
for va,h in CTRL.items():ck('bytes16_'+hex(va),b16(va),h)
# import resolution
imp={}
for e in PE.DIRECTORY_ENTRY_IMPORT:
 for x in e.imports:
  if x.address:imp[x.address]=(e.dll.decode(),x.name.decode() if x.name else '')
ck('iat_7e1240',imp.get(0x7e1240),('KERNEL32.dll','GetModuleHandleA'))
ck('iat_7e1250',imp.get(0x7e1250),('KERNEL32.dll','GetProcAddress'))
# bounded decode 0x7ceaff through first ret
a1=insns(0x7ceaff,64);seq=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in a1]
ck('7ceaff_iat_call1',seq[1][:3],('0x7ceb04','ff1540127e00','call'))
ck('7ceaff_iat_call2',seq[6][:3],('0x7ceb14','ff1550127e00','call'))
ck('7ceaff_first_ret',seq[11][0],'0x7ceb22')
# .rdata strings pushed
for va,s in [(0x7f988c,b'KERNEL32'),(0x7f9870,b'IsProcessorFeaturePresent')]:
 o,sec=off(va);ck('rdata_sec_'+hex(va),sec,'.rdata');ck('ascii_'+hex(va),D[o:o+len(s)],s)
# 0x7ceaaf allocation + ret
a2=insns(0x7ceaaf,32);sq2=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in a2]
ck('7ceaaf_alloc_call',sq2[2][:3],('0x7ceab9','e88bd4ffff','call'))
ck('7ceaaf_first_ret',sq2[5][0],'0x7ceac0')
# one-hop FPU in 0x7cbf49 -> 0x7cbf14
a3=insns(0x7cbf49,32);fpu=[(hex(i.address),i.mnemonic,i.op_str) for i in a3 if i.mnemonic in ('fnstcw','fldcw','wait','fwait')]
ck('7cbf49_has_fpu_transfer',any('fldcw' in m or 'fnstcw' in m for _,m,_ in fpu),False)
ck('7cbf14_fpu_control',[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in insns(0x7cbf14,20) if i.mnemonic in ('wait','fnstcw','fldcw')],[('0x7cbf19','9b','wait',''),('0x7cbf1a','d97dfc','fnstcw','word ptr [ebp - 4]')])
# raw dword readers, .text with detail
def text_dwref_insns(val):
 pat=struct.pack('<I',val);out=[];n,b,vs,r,rs=SECS[0]
 for o in range(r,r+rs-3):
  if D[o:o+4]!=pat:continue
  va=b+o-r
  # resync: try decoding from up to 8 bytes before hit; accept instruction whose operand covers va
  for back in (0,1,2,3,4,5,6,7):
   st=va-back;oo,sec=off(st)
   if oo is None or st<0x401000:continue
   for i in md.disasm(D[oo:oo+16],st):
    if i.address<=va<i.address+i.size and hex(val)[2:].lower() in i.op_str.lower():
     out.append((hex(va),hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str));break
   else:continue
   break
  else:out.append((hex(va),'UNSYNC','','',''))
 return out
r1=text_dwref_insns(0xb781a0);r2=text_dwref_insns(0x87c4d4)
ck('b781a0_read_sites',[x for x in r1 if x[3]=='cmp' and '0xb781a0' in x[4].lower()],[(hex(0x7cef84),'0x7cef83','3da081b700','cmp','eax, 0xb781a0')])
ck('b781a0_resync_cmp',[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in insns(0x7cef82,12) if 'b781a0' in i.op_str.lower()],[('0x7cef82','833da081b70001','cmp','dword ptr [0xb781a0], 1')])
ck('87c4d4_call_sites',[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for va in [0x7ce686,0x7d2596,0x7dd8e9] for i in insns(va,12) if i.address==va+1 and i.mnemonic=='call'],[('0x7ce687','ff15d4c48700','call','dword ptr [0x87c4d4]'),('0x7d2597','ff15d4c48700','call','dword ptr [0x87c4d4]'),('0x7dd8ea','ff15d4c48700','call','dword ptr [0x87c4d4]')])
# E8 counts
def e8s(tgt):
 out=[]
 n,b,vs,r,rs=SECS[0]
 for o in range(r,r+rs-4):
  if D[o]==0xe8 and b+o-r+5+struct.unpack_from('<i',D,o+1)[0]==tgt:out.append(b+o-r)
 return out
sites=e8s(0x7cda56);inits=e8s(0x7cd9f5)
ck('e8_to_7cda56',len(sites),71);ck('e8_to_7cd9f5',len(inits),55)
# init decode: must contain per-index cmp/lea of 0x87c2a8 and recursive self call 0x7cd9f5
init=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in insns(0x7cd9f5,112)]
ck('init_has_index_cmp',any(x[1]=='833c85a8c2870000' for x in init),True)
ck('init_has_index_lea',any(x[1]=='8d3485a8c28700' for x in init),True)
ck('init_has_self_call',any(x[1]=='e8caffffff' for x in init),True)
ck('init_has_48_bound',any('0x30' in x[3] or '0x2f' in x[3] for x in init),False)
# resynchronized residual window decode: anchor at known instruction boundary.
# Try alignment candidates by decoding from earlier VA and require the call E8 at exact site.
def resync_window(va,back=96):
 # search starts va-120..va-1 for a decode whose instruction stream lands exactly on va with E8 call
 for st in range(va-120,va):
  o,sec=off(st)
  if o is None:continue
  for i in md.disasm(D[o:o+160],st):
   if i.address==va and i.bytes[0]==0xe8:
    return [x for x in insns(st,160) if x.address<=va]
 return []
# card B said 70 residuals, 65 register-derived, 5 unknown, 19 without init E8.
# Independent: count sites whose 96-byte window has raw 0x87c2a8/0x87c368 dword and which have direct E8 to init.
resid=[];withinit=0
for va in sites:
 o,sec=off(va-96);win=D[o:o+96]
 has_base=b'\xa8\xc2\x87\x00' in win or b'\x68\xc3\x87\x00' in win
 has_init=b'\x26\x26\xff\xff' in win  # rel32 from sites inside 96-byte window to 0x7cd9f5 is ~ -0xd9xx; recompute below
 has_init=False
 for k in range(0,92):
  if win[k]!=0xe8:continue
  if va-96+k+5+struct.unpack_from('<i',win,k+1)[0]==0x7cd9f5:has_init=True;break
 if has_init:withinit+=1
 if not has_base:resid.append((va,has_init))
ck('raw_residual_count',len(resid),70)
ck('raw_sites_with_init_in_window',withinit,52)
ck('raw_residual_without_init',sum(1 for v,h in resid if not h),19)
# resync representative sites and confirm no other absolute base in real decoded instructions
for va in [0x7c8aaf,0x7c8de1,0x7c940d]:
 ins=resync_window(va)
 ck('resync_lands_'+hex(va),bool(ins) and ins[-1].address==va and ins[-1].bytes[0]==0xe8,True)
 bases=[i for i in ins if '0x87' in i.op_str or '0xb7' in i.op_str]
 ck('resync_no_87c2a8_or_87c368_base_'+hex(va),any('87c2a8' in i.op_str or '87c368' in i.op_str for i in bases),False)
 ck('resync_other_absolute_globals_'+hex(va),sorted(set(i.op_str for i in bases)),['dword ptr [0xb78ba0], 0','dword ptr [0xb78ba4]'] if va==0x7c8de1 else [])
# negative controls
ck('neg_deadbeef_unmapped',off(0xdeadbeef),(None,None))
ck('neg_plus10000_rejected',off(0x7c8f46+0x10000)[1] if False else off(0x7d8f46)[1] in ('.data','.rdata'),False)
sym=json.load(open('out/reverse/symbols.json'))
raw=json.dumps(sym)
ck('neg_fabricated_symbol',('ZZZ_NO_SUCH_SYMBOL_R384' in raw),False)
out={'checks':[{'name':n,'pass':p,'got':g,'expected':e} for n,p,g,e in checks],
 'pass':sum(1 for _,p,_,_ in checks if p),'total':len(checks),
 'residual_sample_resync':{hex(v):[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in resync_window(v)[-8:]] for v in [0x7c8aaf,0x7c8de1,0x7c940d]},
 'note':'Card B misaligned window decode starts mid-instruction; lead resync test checks whether real instruction boundaries expose an absolute base.'}
json.dump(out,open('_r384/lead/lead_recompute.json','w'),indent=1)
print('PASS',out['pass'],'/',out['total'])
for n,p,g,e in checks:
 if not p:print('FAIL',n,'got',g,'exp',e)
