#!/usr/bin/env python3
"""Independent authoritative recompute for R511 cards A and B (no estimates)."""
import hashlib, json, pathlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

P=pathlib.Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
d=P.read_bytes(); pe=pefile.PE(str(P),fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[{'name':s.Name.rstrip(b'\0').decode(),'va':base+s.VirtualAddress,'vsz':s.Misc_VirtualSize,
       'rawsz':s.SizeOfRawData,'foff':s.PointerToRawData} for s in pe.sections]
text=secs[0]
def off(va):
    for s in secs:
        if s['va']<=va<s['va']+max(s['vsz'],s['rawsz']):
            delta=va-s['va']
            if delta<s['rawsz']: return s['foff']+delta
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
def insns(va,n=8192): return list(md.disasm(d[off(va):off(va)+n],va))
def e8_inbound(target):
    hits=[]
    for i in range(0,len(d)-5):
        if d[i]!=0xe8: continue
        src=text['va']+i-text['foff']
        if off(src) is None: continue
        rel=struct.unpack_from('<i',d,i+1)[0]
        if src+5+rel==target: hits.append(src)
    return hits
def desc(i): return hex(i.address)+' '+i.bytes.hex()+' '+i.mnemonic+' '+i.op_str
def refs(seq,targets):
    out={t:[] for t in targets}
    for i in seq:
        for op in i.operands:
            v=None
            if op.type==X86_OP_MEM: v=op.mem.disp & 0xffffffff
            elif op.type==X86_OP_IMM: v=op.imm & 0xffffffff
            if v in out: out[v].append(desc(i))
    return out
C=[]; V={}
def ck(name,actual,expected):
    C.append({'name':name,'actual':actual,'expected':expected,'ok':actual==expected}); V[name]=actual

ck('sha256',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('size',len(d),4825360); ck('imagebase',hex(base),'0x400000')
ck('text_va',hex(text['va']),'0x401000')

# ---- A: 0x69e580 true body ----
a=insns(0x69e580,2048)
# first ret beyond 0x69e700 (R510 anchor)
first_ret_after=next((i.address for i in a if i.mnemonic=='ret' and i.address>0x69e700),None)
ck('A_69e580_body_start',a[0].bytes.hex(),'83ec70')
ck('A_69e701_is_ret',hex(first_ret_after),'0x69e701')
body=[i for i in a if i.address<=0x69e701]
ck('A_69e580_insn_gt100',len(body)>100,True)
ck('A_69e580_ret_count',sum(1 for i in a if i.mnemonic.startswith('ret') and 0x69e580<=i.address<=0x69e780),5)
ag=refs(body,[0xb077b4,0xb077b8,0xb077bc])
ck('A_b077b4_refs',len(ag[0xb077b4]),5)
ck('A_b077b8_refs',len(ag[0xb077b8]),3)
ck('A_b077bc_refs',len(ag[0xb077bc]),2)
for t,n in [(0x69e580,5),(0x69e7e0,54)]: ck(f'A_E8_{t:x}',len(e8_inbound(t)),n)
e7=insns(0x69e7e0,48)
ck('A_69e7e9_movsx',any(i.address==0x69e7e9 and 'movsx' in i.mnemonic for i in e7),True)
ck('A_69e7f8_lea',any(i.address==0x69e7f8 and i.mnemonic=='lea' for i in e7),True)
ck('A_uninit_b077b4',off(0xb077b4),None)
ck('A_deadbeef',d.count(b'\xef\xbe\xad\xde')+d.count(b'\xde\xad\xbe\xef'),0)

# ---- B: 0x4f4480 / 0x6d3d10 / globals ----
b=insns(0x4f4480,1024)
ck('B_4f4480_entry',b[0].bytes.hex(),'83ec08')
pushaddrs=[0x4f44db,0x4f44ea,0x4f450b]
ck('B_push012',[next(i.bytes.hex() for i in b if i.address==x) for x in pushaddrs],['6a00','6a01','6a02'])
calladdrs=[i.address for i in b if i.mnemonic=='call' and i.op_str.endswith('0x6d3d10')]
ck('B_calls_6d3d10',calladdrs,[0x4f44df,0x4f44f4,0x4f4515])
ck('B_ret0c',d[text['foff']+(0x6d4b48-text['va']):text['foff']+(0x6d4b48-text['va'])+3].hex(),'c20c00')
for t,n in [(0x4f4480,26),(0x6d3d10,3)]: ck(f'B_E8_{t:x}',len(e8_inbound(t)),n)
for va in [0x88731c,0x887324,0x8872fc,0x88732c]: ck(f'B_{va:x}_uninit',off(va),None)
# [esp+0x110] refs and cmp/jcc in callee
cal=insns(0x6d3d10,12288)
esp110=[i for i in cal if ('esp + 0x110' in i.op_str)]
ck('B_esp110_refs_ge5',len(esp110)>=5,True)
cmps=[desc(i) for i in cal if i.mnemonic in ('cmp','test') and ('0x110' in i.op_str or 'edi' in i.op_str) and i.address<0x6d4600]
ck('B_cmp_esp110_nonzero',len(cmps)>0,True)
swap=[desc(i) for i in cal if 0x6d4050<=i.address<=0x6d4080 and any((op.type==X86_OP_MEM and (op.mem.disp & 0xffffffff) in (0x88731c,0x8872fc)) or (op.type==X86_OP_IMM and (op.imm & 0xffffffff) in (0x88731c,0x8872fc)) for op in i.operands)]
ck('B_swap_window_refs',len(swap)>0,True)
V['B_swap_window']=swap

out={'all_ok':all(x['ok'] for x in C),'pass':sum(x['ok'] for x in C),'total':len(C),'checks':C,'values':V}
pathlib.Path('/home/t628/projects/ra2-campaign-forge/_r511/main_recompute.json').write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({k:out[k] for k in ('all_ok','pass','total')},ensure_ascii=False))
print(json.dumps([c for c in C if not c['ok']],ensure_ascii=False,indent=2))
print('SWAP_WINDOW',json.dumps(swap,ensure_ascii=False))
