#!/usr/bin/env python3
"""R412 lead independent recomputation (§2.12 rule D). Read-only."""
import hashlib,json,os,struct
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=ROOT+'/ra2bench/gamemd.exe'
checks=[]
def chk(name,got,exp,ok=None):
 p=(got==exp) if ok is None else bool(ok)
 checks.append({'name':name,'got':got,'expected':exp,'ok':p});return p
def sha(b):return hashlib.sha256(b).hexdigest()
def fsha(p):return sha(open(p,'rb').read())
d=open(EXE,'rb').read();pe=pefile.PE(EXE,fast_load=True);ib=pe.OPTIONAL_HEADER.ImageBase
sec=[{'n':s.Name.rstrip(b'\0').decode(),'va':ib+s.VirtualAddress,'rva':s.VirtualAddress,'raw':s.PointerToRawData,'rsz':s.SizeOfRawData} for s in pe.sections]
def vb(va,n):
 rva=va-ib
 for s in sec:
  if s['rva']<=rva<s['rva']+s['rsz']:
   o=s['raw']+rva-s['rva'];return d[o:o+n]
 raise ValueError(hex(va))
text=[s for s in sec if s['n']=='.text'][0];tb=d[text['raw']:text['raw']+text['rsz']]
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
chk('exe_sha256',sha(d),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('text_sha256',sha(tb),'c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738')
chk('image_base',hex(ib),'0x400000')
# Card A: static initializer reachable from ecx=0xa83d10
chk('4e7e30_bytes',vb(0x4e7e30,10).hex(),'b9103da800e8268b2300')
def call_target(va):
 rel=struct.unpack('<i',vb(va+1,4))[0]
 return (va+5+rel)&0xffffffff
chk('4e7e35_target',hex(call_target(0x4e7e35)),'0x720960')
ini=list(md.disasm(vb(0x720960,0x40),0x720960));im={i.address:i for i in ini}
chk('720960_mov_eax_ecx',im[0x720960].bytes.hex(),'8bc1')
chk('72096d_xor_ecx_ecx',im[0x72096d].bytes.hex(),'33c9')
chk('72097f_w_18',im[0x72097f].bytes.hex(),'894818')
chk('72099a_w_24',im[0x72099a].bytes.hex(),'894824')
chk('4e7e77_bytes',vb(0x4e7e77,6).hex(),'891d283da800')
cl=list(md.disasm(vb(0x4e7e50,0x3a),0x4e7e50));cm={i.address:i for i in cl}
chk('4e7e77_disasm',f'{cm[0x4e7e77].mnemonic} {cm[0x4e7e77].op_str}','mov dword ptr [0xa83d28], ebx')
chk('4e7e50_read_18',cm[0x4e7e50].bytes.hex(),'a1283da800')
chk('4e7e58_write_vptr_24',cm[0x4e7e58].bytes.hex(),'c705243da80084a57e00')
chk('jump_conditions',[f'{cm[a].mnemonic} {cm[a].op_str}' for a in (0x4e7e64,0x4e7e6c)],['je 0x4e7e7d','je 0x4e7e7d'])
# absolute write scan for 0xa83d28
disp=struct.pack('<I',0xa83d28);writes=[];pos=0
while True:
 k=tb.find(disp,pos)
 if k<0:break
 pos=k+1
 for st,n in ((k-1,6),(k-2,6),(k-6,10),(k-2,7)):
  if st<0:continue
  b=tb[st:st+n]
  if (b[0]==0xA3 and b[1:5]==disp) or (b[0] in (0x89,0x88) and b[1] in (0x1D,0x2D,0x05) and b[2:6]==disp) or (b[0]==0xC7 and b[1]==0x05 and b[2:6]==disp) or (b[0]==0xC6 and b[1]==0x05 and b[2:6]==disp):
   writes.append((hex(text['va']+st),b.hex()));break
chk('p18_abs_write_count',len(writes),1)
chk('p18_abs_writes',writes,[('0x4e7e77','891d283da800')])
chk('p18_abs_w_negative',tb.count(struct.pack('<I',0xa83d29)),0)
# Card B: ms -> seconds float, getter
chk('7208ce_bytes',vb(0x7208ce,5).hex(),'e88d7cceff')
chk('7208ce_target',hex(call_target(0x7208ce)),'0x408560')
chk('7208d5_push1000',vb(0x7208d5,5).hex(),'68e8030000')
chk('7208dc_bytes',vb(0x7208dc,5).hex(),'e89f8a0a00')
chk('7208dc_target',hex(call_target(0x7208dc)),'0x7c9380')
chk('7208e8_fild',vb(0x7208e8,4).hex(),'db442414')
chk('7208ec_fstp',vb(0x7208ec,6).hex(),'d99a84020000')
chk('720e61_fld',vb(0x720e61,6).hex(),'d98284020000')
getter=list(md.disasm(vb(0x720e50,0x20),0x720e50));gm={i.address:i for i in getter}
chk('getter_array_base',gm[0x720e5b].bytes.hex(),'8b4918')
chk('getter_index',gm[0x720e5e].bytes.hex(),'8b1481')
chk('getter_call_7c5f00',hex(call_target(0x720e67)),'0x7c5f00')
div=list(md.disasm(vb(0x7c9380,0x20),0x7c9380));dm={i.address:i for i in div}
chk('div_by_ecx_9394',dm[0x7c9394].mnemonic,'div')
chk('div_by_ecx_939c',dm[0x7c939c].mnemonic,'div')
chk('divisor_from_1000',dm[0x7c938a].op_str,'ecx, dword ptr [esp + 0x14]')
# global counts and controls
chk('mov_ecx_a83d10_count',tb.count(bytes.fromhex('b9103da800')),114)
chk('neg_control',tb.count(bytes.fromhex('113da800')),0)
e8=[]
for i in range(len(tb)-4):
 if tb[i]==0xE8 and (text['va']+i+5+struct.unpack_from('<i',tb,i+1)[0])&0xffffffff==0x408560:
  e8.append(hex(text['va']+i))
chk('call_408560_sites',e8,['0x7208ce'])
chk('misalign_7208cf',vb(0x7208cf,5).hex()[:6]!='e88d7c',True)
# artifacts
for rel in ['carda/evidence.json','carda/facts.md','carda/commands.log','carda/conditional_clear_probe.py',
            'cardb/evidence.json','cardb/facts.md','cardb/commands.log','cardb/progress_field_probe_v2.py',
            ]:
 chk('artifact_'+rel.replace('/','_'),os.path.exists(ROOT+'/_r412/'+rel),True)
summary={'exe_sha256':sha(d),'text_sha256':sha(tb),'initializer':{'call_site':'0x4e7e35','target':'0x720960','w18':'0x72097f','w24':'0x72099a'},
 'conditional_clear':{'entry':'0x4e7e50','write':'0x4e7e77 891d283da800','reg':'ebx','abs_write_count':1},
 'ms_to_seconds':{'call':'0x7208ce -> 0x408560','div_helper':'0x7208dc -> 0x7c9380','divisor':0x3e8,'fild':'0x7208e8','fstp':'0x7208ec'},
 'getter':{'site':'0x720e61','target':'[edx+0x284]','consumer':'0x7c5f00'},
 'counts':{'mov_ecx_a83d10':114,'neg_control':0,'direct_call_408560':1}}
out={'summary':summary,'checks':checks,'pass_count':sum(c['ok'] for c in checks),'total':len(checks)}
os.makedirs(ROOT+'/_r412/lead',exist_ok=True)
json.dump(out,open(ROOT+'/_r412/lead/recompute.json','w',encoding='utf-8'),ensure_ascii=False,indent=2)
print(json.dumps({'pass_count':out['pass_count'],'total':out['total'],'failed':[c for c in checks if not c['ok']],'key_summary':summary},ensure_ascii=False,indent=2))
