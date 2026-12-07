#!/usr/bin/env python3
# R504 main independent recompute: anchors, slot writes, vtables, E8 inbound, negative controls.
import os, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_ESP
from capstone import CS_AC_WRITE

BASE='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(BASE,'ra2bench/gamemd.exe')
raw=open(EXE,'rb').read(); pe=pefile.PE(EXE); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append({'name':s.Name.decode(errors='replace').rstrip('\0'), 'va':ib+s.VirtualAddress, 'vs':s.Misc_VirtualSize, 'raw_off':s.PointerToRawData, 'raw_sz':s.SizeOfRawData})
def off(va):
    for s in secs:
        if s['va']<=va<s['va']+s['raw_sz']: return s['raw_off']+(va-s['va'])
    raise ValueError(hex(va))
def u32(va): return struct.unpack_from('<I',raw,off(va))[0]
def section(va):
    for s in secs:
        if s['va']<=va<s['va']+s['vs']: return s['name']
    return None

res={'sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw),'imagebase':hex(ib)}
anchors={}
for va,exp in [(0x4af26e,'8b4c2414'),(0x4af277,'8b01'),(0x4af27b,'ff10'),(0x4af292,'c23800')]:
    o=off(va); b=raw[o:o+len(exp)//2].hex(); anchors[hex(va)]={'bytes':b,'expect':exp,'match':b==exp}
res['anchors']=anchors; res['anchor_all']=all(v['match'] for v in anchors.values())
neg={}
for va,exp in [(0x4af26e,'8b4c2414'),(0x4af277,'8b01'),(0x4af27b,'ff10'),(0x4af292,'c23800')]:
    for d in (1,2):
        o=off(va+d); b=raw[o:o+len(exp)//2].hex(); neg[f'{hex(va)}+{d}']={'bytes':b,'match':b==exp}
neg['deadbeef_count']=raw.count(bytes.fromhex('efbeadde'))
res['negative_controls']=neg
res['negative_all_zero']=(not any(v['match'] for k,v in neg.items() if k!='deadbeef_count')) and neg['deadbeef_count']==0

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
start,end=0x4aed70,0x4af8c0
ins=[(i.address,i.bytes.hex(),i.mnemonic,i.op_str,i) for i in md.disasm(raw[off(start):off(end)],start)]
res['local_insn_count']=len(ins)
slot_writes=[]
for a,b,m,o,i in ins:
    if len(i.operands)==2 and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_ESP and i.operands[0].mem.disp==0x14 and i.operands[0].access==2:
        src=i.operands[1]
        if src.type==X86_OP_REG: srcval=i.reg_name(src.reg)
        elif src.type==X86_OP_IMM: srcval=hex(src.imm)
        elif src.type==X86_OP_MEM: srcval=f'mem[{i.reg_name(src.mem.base)}+{src.mem.disp}]'
        else: srcval='other'
        slot_writes.append({'addr':hex(a),'bytes':b,'insn':m+' '+o,'src':srcval})
res['esp14_writes']=slot_writes; res['esp14_write_count']=len(slot_writes)
vtbl_writes=[]
for a,b,m,o,i in ins:
    if len(i.operands)==2 and i.operands[0].type==X86_OP_MEM and i.operands[1].type==X86_OP_IMM and m.startswith('mov'):
        imm=i.operands[1].imm & 0xffffffff
        if section(imm)=='.rdata':
            dst=i.operands[0]
            dstr=('reg '+i.reg_name(dst.reg)) if dst.type==X86_OP_REG else ('mem '+i.reg_name(dst.mem.base)+f' {dst.mem.disp:x}' if dst.type==X86_OP_MEM and dst.mem.base else 'other')
            first=u32(imm)
            vtbl_writes.append({'addr':hex(a),'bytes':b,'insn':m+' '+o,'target':hex(imm),'target_first':hex(first),'first_in_text':section(first)=='.text','dst':dstr})
vts={}
for w in vtbl_writes: vts.setdefault(w['target'],[]).append(w['addr'])
res['vtbl_writes']=vtbl_writes; res['vtbl_write_count']=len(vtbl_writes)
res['vtbls']={k:{'first':hex(u32(int(k,16))),'first_in_text':section(u32(int(k,16)))=='.text','sites':v} for k,v in sorted(vts.items())}
res['vtbl_count']=len(vts)

patterns={h:raw.count(bytes.fromhex(h)) for h in ['14738800','fc728800','00738800','0c738800','10738800','1c738800','2c738800']}
res['byte_patterns']=patterns
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
ts=next(s for s in secs if s['name']=='.text'); text_start=ts['va']; text_size=ts['raw_sz']; off_t=ts['raw_off']
e8=[]; insn_total=0; CH=0x10000
for p in range(0,text_size,CH):
    chunk=raw[off_t+p:off_t+min(p+CH,text_size)]
    for addr,sz,mnemonic,opstr in mdl.disasm_lite(chunk,text_start+p):
        insn_total+=1
        if mnemonic=='call' and opstr.startswith('0x'):
            try:
                if int(opstr,16)==0x4aed70: e8.append(hex(addr))
            except ValueError: pass
res['lite_insn_total']=insn_total; res['e8_inbound_count']=len(e8); res['e8_inbound_first10']=e8[:10]
cnt=0; byt=[]; i=raw.find(b'\xe8',off_t,off_t+text_size)
while i!=-1:
    rel=struct.unpack_from('<i',raw,i+1)[0]; src=text_start+(i-off_t)
    if src+5+rel==0x4aed70: cnt+=1; byt.append(hex(src))
    i=raw.find(b'\xe8',i+1,off_t+text_size)
res['e8_byte_count']=cnt; res['e8_byte_first10']=byt[:10]; res['e8_cross_match']=(set(e8).issubset(set(byt)))
res['positive_controls']={'anchor_count':sum(v['match'] for v in anchors.values()),'esp14_writes':len(slot_writes),'vtbl_writes':len(vtbl_writes),'vtbl_count':len(vts),'e8_inbound':len(e8),'byte_pattern_fc728800':patterns['fc728800']}
res['all_pass']=(res['anchor_all'] and res['negative_all_zero'] and len(slot_writes)==8 and len(vtbl_writes)==13 and len(vts)==5 and len(e8)==104 and cnt>=104 and res['e8_cross_match'] and all(v['first_in_text'] for v in res['vtbls'].values()))
json.dump(res,open(os.path.join(BASE,'_r504/main_recompute.json'),'w'),indent=2)
print('sha',res['sha256'],'size',res['size'])
print('anchors',res['anchor_all'],'negative',res['negative_all_zero'])
print('esp14_writes',len(slot_writes),[w['addr'] for w in slot_writes])
print('vtbl_writes',len(vtbl_writes),'vtbls',len(vts),list(vts))
print('patterns',patterns)
print('lite_insn',insn_total,'e8_lite',len(e8),'e8_byte',cnt,'cross',res['e8_cross_match'])
print('ALL_PASS',res['all_pass'])
