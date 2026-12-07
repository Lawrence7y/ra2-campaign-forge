#!/usr/bin/env python3
"""R513 main-session recompute of card A/B specific claims (rule D).
All disassembly starts from a known function entry to keep instruction boundaries aligned.
"""
import json, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
raw=open('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe','rb').read()
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
IB=pe.OPTIONAL_HEADER.ImageBase; s=pe.sections[0]; tva=IB+s.VirtualAddress
def rd(va,n):
 o=s.PointerToRawData+(va-tva); return raw[o:o+n]
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(a,b): return list(md.disasm(rd(a,b-a),a))
res=[]
def ck(name,got,exp,note=''):
 res.append({'name':name,'got':got,'expect':exp,'ok':got==exp,'note':note})

fn580=dis(0x69e580,0x69e740)
by580={i.address:i for i in fn580}
def op580(a):
 i=by580.get(a); return (i.mnemonic,i.op_str,i.bytes.hex()) if i else None

# A: ret strict vs boundary
r_strict=[hex(i.address) for i in fn580 if i.mnemonic=='ret' and i.address<0x69e735]
r_bound=[hex(i.address) for i in fn580 if i.mnemonic=='ret']
ck('A_ret_strict',len(r_strict),4,str(r_strict))
ck('A_ret_boundary',len(r_bound),5,str(r_bound))
ck('A_b0_write_in_fn',sum(1 for i in fn580 if '0xb077b0' in i.op_str and i.op_str.strip().startswith('dword ptr [0xb077b0]')),1)
ck('A_b0_write_69e67a',op580(0x69e67a),('mov','dword ptr [0xb077b0], edx','8915b077b000') if op580(0x69e67a) else None)
b0=op580(0x69e67a)
ck('A_b0_write_reg_edx',b0 is not None and b0[1]=='dword ptr [0xb077b0], edx',True,str(b0))
ck('A_bc_write_ebp_706',op580(0x69e706),('mov','dword ptr [0xb077bc], ebp','892dbc77b000') if op580(0x69e706) else None)
bc=op580(0x69e706)
ck('A_bc_write_ebp_ok',bc is not None and bc[1]=='dword ptr [0xb077bc], ebp',True,str(bc))
ck('A_b8_cmp_jge',op580(0x69e61e)==('cmp','dword ptr [0xb077b8], ebx','391db877b000') and op580(0x69e624)==('jge','0x69e6b3','0f8d89000000'),True,str(op580(0x69e61e))+str(op580(0x69e624)))
ck('A_b8_count_in_fn',sum(1 for i in fn580 if '0xb077b8' in i.op_str),3)
ck('A_b4_count_in_fn',sum(1 for i in fn580 if '0xb077b4' in i.op_str),5)
ck('A_bc_count_in_fn',sum(1 for i in fn580 if '0xb077bc' in i.op_str),3)

# B: default path (start at 0x6d407e, first ret 0x6d4b48)
dp=dis(0x6d407e,0x6d4b4c)
G=[0x887314,0x8872fc,0x88731c,0x887324]
g_rw=sum(1 for i in dp if any(('0x%x'%g) in i.op_str for g in G))
stack_rw=sum(1 for i in dp if any(x in i.op_str for x in ['[esp + 0x108]','[esp + 0x10c]','[esp + 0x110]']))
rets=[hex(i.address) for i in dp if i.mnemonic=='ret']
ck('B_default_insn_count',len(dp),770,'range 0x6d407e..0x6d4b4c')
ck('B_default_globals_rw',g_rw,12)
ck('B_default_stack_rw',stack_rw,7,'main-session measured 7 reads at 0x6d407e/411a/445d/4565/457b/4758/490b; overrides card B claim of 0')
ck('B_first_ret',rets[0] if rets else None,'0x6d4b48')
# vcall chain from correct entry
fn3d=dis(0x6d3d10,0x6d4575)
by3d={i.address:i for i in fn3d}
vc=[(hex(by3d[a].address),by3d[a].mnemonic,by3d[a].op_str,by3d[a].bytes.hex()) for a in [0x6d4556,0x6d455c,0x6d455e] if a in by3d]
ck('B_vcall_4556',vc[0] if vc else None,('0x6d4556','mov','ecx, dword ptr [0x887314]','8b0d14738800'))
ck('B_vcall_455c',vc[1] if len(vc)>1 else None,('0x6d455c','mov','edx, dword ptr [ecx]','8b11'))
ck('B_vcall_455e',vc[2] if len(vc)>2 else None,('0x6d455e','call','dword ptr [edx + 0x60]','ff5260'))
# gate from correct entry
gate=[(hex(by3d[a].address),by3d[a].mnemonic,by3d[a].op_str,by3d[a].bytes.hex()) for a in [0x6d3f6c,0x6d3f73,0x6d3f7c] if a in by3d]
ck('B_gate_6c',gate[0] if gate else None,('0x6d3f6c','mov','al, byte ptr [esp + 0x10c]','8a84240c010000'))
ck('B_gate_73',gate[1] if len(gate)>1 else None,('0x6d3f73','test','al, al','84c0'))
ck('B_gate_7c',gate[2] if len(gate)>2 else None,('0x6d3f7c','je','0x6d407e','0f84fc000000'))
# negative controls
ck('B_neg_407f_bytes',rd(0x6d407f,1).hex()!=rd(0x6d407e,1).hex(),True)
ck('A_neg_deadbeef_fn',sum(1 for i in fn580 if 'deadbeef' in i.op_str.lower()),0)

out={'checks':res,'summary':{'pass':sum(1 for r in res if r['ok']),'total':len(res)}}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r513/card_claim_recompute.json','w'),indent=2)
print('PASS',out['summary']['pass'],'/',out['summary']['total'])
for r in res:
 if not r['ok']: print('FAIL',r['name'],r['got'],r['expect'])
