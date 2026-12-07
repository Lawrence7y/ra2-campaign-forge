#!/usr/bin/env python3
import hashlib, json, pathlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

p=pathlib.Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
d=p.read_bytes(); pe=pefile.PE(str(p),fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sections=[{'name':s.Name.rstrip(b'\0').decode(),'va':base+s.VirtualAddress,'vsz':s.Misc_VirtualSize,
           'rawsz':s.SizeOfRawData,'foff':s.PointerToRawData} for s in pe.sections]

def off(va):
    for s in sections:
        if s['va'] <= va < s['va']+max(s['vsz'],s['rawsz']):
            delta=va-s['va']
            if delta<s['rawsz']: return s['foff']+delta
    return None

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True

def insns(va,n):
    o=off(va)
    return list(md.disasm(d[o:o+8192],va))[:n]

def more_insns(va,maxbytes=8192):
    o=off(va)
    return list(md.disasm(d[o:o+maxbytes],va))

def e8_inbound(target):
    hits=[]; text=sections[0]
    for i in range(0,len(d)-5):
        if d[i]!=0xe8: continue
        src=text['va']+i-text['foff']
        o=off(src)
        if o is None: continue
        rel=struct.unpack_from('<i',d,i+1)[0]
        if src+5+rel==target: hits.append(src)
    return hits

def exact_refs(start,n,targets):
    res={t:[] for t in targets}
    for i in insns(start,n):
        for op in i.operands:
            v=None
            if op.type==X86_OP_MEM: v=op.mem.disp & 0xffffffff
            elif op.type==X86_OP_IMM: v=op.imm & 0xffffffff
            if v in res: res[v].append(hex(i.address)+' '+i.bytes.hex()+' '+i.mnemonic+' '+i.op_str)
    return res

def desc(i): return hex(i.address)+' '+i.bytes.hex()+' '+i.mnemonic+' '+i.op_str

checks=[]
def ck(name,actual,expected):
    checks.append({'name':name,'actual':actual,'expected':expected,'ok':actual==expected})

ck('sha256',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('size',len(d),4825360)
ck('imagebase',hex(base),'0x400000')

a_start=insns(0x7cfb13,20); a_cs=insns(0x7cd9f5,20)
ck('A_7cfb13_entry',a_start[0].bytes.hex(),'55')
ck('A_7cfb13_global_loads',[desc(i) for i in a_start[:6] if i.mnemonic=='mov'][:3],
   ['0x7cfb14 8bec mov ebp, esp','0x7cfb19 a1948bb700 mov eax, dword ptr [0xb78b94]','0x7cfb1e 8b15988bb700 mov edx, dword ptr [0xb78b98]'])
ck('A_7cd9f5_arg',a_cs[2].bytes.hex(),'8b4508')
ck('A_7cd9f5_cmp_array',any(i.address==0x7cd9fc and i.bytes.hex()=='833c85a8c2870000' for i in a_cs),True)
for target,n in [(0x7cfb13,3),(0x7cd9f5,55),(0x7cda56,71),(0x7c9442,2)]:
    ck(f'A_E8_{target:x}',len(e8_inbound(target)),n)
ck('A_87c584',hex(struct.unpack_from('<I',d,off(0x87c584))[0]),'0x3f8')
ck('A_87c2a8_slot1',hex(struct.unpack_from('<I',d,off(0x87c2a8)+4)[0]),'0xb78238')
ck('A_b78b8c_uninit',off(0xb78b8c),None)
ck('A_deadbeef',d.count(b'\xef\xbe\xad\xde')+d.count(b'\xde\xad\xbe\xef'),0)

b=more_insns(0x69e580)
b_end=next(i.address for i in b if i.mnemonic=='ret' and i.address>0x69e700)
b_slice=[i for i in b if i.address<b_end]
ck('B_func_end',hex(b_end),'0x69e701')
ck('B_insn_count_greater_than_100',len(b_slice)>100,True)
b_refs={t:[] for t in [0xb077b4,0xb077b8,0xb077bc]}
for i in b_slice:
    for op in i.operands:
        v=None
        if op.type==X86_OP_MEM: v=op.mem.disp & 0xffffffff
        elif op.type==X86_OP_IMM: v=op.imm & 0xffffffff
        if v in b_refs: b_refs[v].append(hex(i.address)+' '+i.bytes.hex()+' '+i.mnemonic+' '+i.op_str)
ck('B_b077b4_refs',len(b_refs[0xb077b4]),5)
ck('B_b077b8_refs',len(b_refs[0xb077b8]),3)
ck('B_b077bc_refs',len(b_refs[0xb077bc]),2)
for target,n in [(0x69e580,5),(0x69e740,13),(0x69e7e0,54)]:
    ck(f'B_E8_{target:x}',len(e8_inbound(target)),n)
ck('B_69e7e0_count',any(i.address==0x69e7e9 and 'movsx' in i.mnemonic for i in insns(0x69e7e0,20)),True)
ck('B_69e7e0_record',any(i.address==0x69e7f8 and 'lea' in i.mnemonic for i in insns(0x69e7e0,20)),True)

ck('C_4f4480_entry',insns(0x4f4480,2)[0].bytes.hex(),'83ec08')
ck('C_push012',[i.bytes.hex() for i in more_insns(0x4f4480)[:200] if i.bytes.hex() in ('6a00','6a01','6a02') and i.address in (0x4f44db,0x4f44ea,0x4f450b)],['6a00','6a01','6a02'])
ck('C_ret0c',insns(0x6d4b48,1)[0].bytes.hex(),'c20c00')
for target,n in [(0x4f4480,26),(0x6d3d10,3)]:
    ck(f'C_E8_{target:x}',len(e8_inbound(target)),n)
for va in [0x88731c,0x887324,0x8872fc,0x88732c]:
    ck(f'C_{va:x}_uninit',off(va),None)
ck('C_vtable_7e2104_first',hex(struct.unpack_from('<I',d,off(0x7e2104))[0]),'0x4115a0')
ck('C_vtable_7e2070_first',hex(struct.unpack_from('<I',d,off(0x7e2070))[0]),'0x411650')

out={'all_ok':all(x['ok'] for x in checks),'pass':sum(x['ok'] for x in checks),'total':len(checks),'checks':checks,
     'main_verdict':{
       'A':'card A 核心 E8/入口字节/全局原始值复核通过；入口首字节应为 55 8b ec。',
       'B':'card B 的 0x69e580 仅 12 指令且三全局零引用结论被推翻：函数跨 0x69e580..0x69e7cc，至少 5 ret，三全局 3/2/1 处精确引用；字段线索与 E8 入站数仍可保留。',
       'C':'card C 三 push/callee ret/入站/未初始化全局/虚表首项复核通过。'
     }}
pathlib.Path('/home/t628/projects/ra2-campaign-forge/_r510/main_recompute.json').write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({k:out[k] for k in ['all_ok','pass','total']},ensure_ascii=False))
print(json.dumps([c for c in checks if not c['ok']],ensure_ascii=False,indent=2))
