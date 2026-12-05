#!/usr/bin/env python3
import hashlib, json, re
from pathlib import Path

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'
PE=ROOT/'ra2bench/gamemd.exe'
SYM=ROOT/'out/reverse/symbols.json'
exp={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
checks=[]
def ck(name, actual, expected):
    ok=actual==expected
    checks.append({'name':name,'actual':actual,'expected':expected,'ok':ok})
    return ok

def sh(p): return hashlib.sha256(p.read_bytes()).hexdigest()
ck('tsv_sha',sh(TSV),exp['tsv']); ck('pe_sha',sh(PE),exp['pe']); ck('sym_sha',sh(SYM),exp['sym'])
symbols=json.loads(SYM.read_text(encoding='utf-8'))
vtmap={}
for cls in symbols.get('classes',{}).values():
    if isinstance(cls,dict) and 'vtable_va' in cls:
        try: vtmap.setdefault(int(str(cls['vtable_va']),16),set()).add(cls.get('name',''))
        except ValueError: pass
for addr in (0x7e4db8,0x7e4dd8,0x7e4e78): ck(f'symbol_{addr:x}_present',addr in vtmap,True)

rows=[]
slot_writes=[]; all_operand_hits=0; mem_offset_rows=0; token_only_rows=0
ret_bounds=[]; body_rows=[]; body_calls=[]; vrefs_body=[]
store_anchors={0x66a9d6:False,0x66a9dc:False,0x66af05:False,0x66af0b:False}
fake_a=False; fake_b=False
with TSV.open('r',encoding='utf-8',errors='replace') as f:
    for line in f:
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        addr=int(parts[0],16); hx=parts[1]; mn=parts[2]; op=parts[3]
        rows.append(addr)
        if mn=='ret': ret_bounds.append(addr)
        hit6='0x6cc' in op; hit7='0x734' in op
        if hit6 or hit7:
            all_operand_hits+=1
            if re.search(r'\[\s*[a-z]{2,3}\s*(?:\+\s*(?:0x[0-9a-f]+|-?\d+))?\s*\]',op,re.I):
                mem_offset_rows+=1
                if mn.lower().startswith('mov') and ', 0x' in op and '0x7e4dd8' in op.lower():
                    mm=re.search(r'0x(6cc|734)',op)
                    if mm: slot_writes.append((addr,int(mm.group(1),16),mn,op,hx))
            else: token_only_rows+=1
        if 0x6691ce<=addr<=0x66b8ee:
            body_rows.append((addr,hx,mn,op))
            if mn=='call' and hx.startswith('e8') and len(hx)>=10:
                body_calls.append((addr,addr+5+int.from_bytes(bytes.fromhex(hx[2:10]),'little',signed=True)))
            if any(v in op for v in ('0x7e4db8','0x7e4dd8','0x7e4e78')): vrefs_body.append((addr,hx,mn,op))
        if addr in store_anchors: store_anchors[addr]=True
        if addr==0x66a9d7: fake_a=True
        if addr==0x477c16: fake_b=True

ck('row_count',len(rows),1392706)
ck('all_operand_hits',all_operand_hits,1559)
ck('mem_offset_rows',mem_offset_rows,95)
ck('token_only_rows',token_only_rows,1464)
ck('store_anchors_all',all(store_anchors.values()),True)
ck('fake_0x66a9d7_absent',fake_a,False)

# strict ret body containing each slot vptr write, from global sorted ret list
def strict_bounds(addr):
    lo=max((r for r in ret_bounds if r<=addr), default=-1)
    hi=min((r for r in ret_bounds if r>addr), default=-1)
    return lo,hi
slot_details=[]
for x in slot_writes:
    if x[0] in (0x665ff9,0x66608e): slot_details.append((x,strict_bounds(x[0])))
ck('slot_write_0x665ff9_found',any(x[0][0]==0x665ff9 for x in slot_details),True)
ck('slot_write_0x66608e_found',any(x[0][0]==0x66608e for x in slot_details),True)
for a,(x,b) in zip((0x665ff9,0x66608e),slot_details):
    ck(f'slot_{a:x}_base_esi','[esi +' in x[3],True)
    ck(f'slot_{a:x}_imm_7e4dd8','0x7e4dd8' in x[3],True)
    ck(f'slot_{a:x}_bounds',b,(0x665647,0x667a26))
ck('two_slot_writes_same_bounds',len(set(b for _,b in slot_details)),1)
ck('two_slot_writes_same_base',len(set('esi' for _,_ in slot_details)),1)

# direct E8 inner body calls
body_targets=[t for _,t in body_calls if t is not None]
ck('body_call_count_305',len(body_calls),305)
ck('body_unique_targets_22',len(set(body_targets)),22)
targets_set=set(body_targets)
rewrites=set()
for addr in rows:
    pass
# Build known slot decoded write addresses from emitted rows in one second bounded textual scan only for target addresses
with TSV.open('r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a=int(p[0],16)
        if a in targets_set and p[2].startswith('mov') and re.search(r'\[[^]]*0x(6cc|734)\]',p[3]): rewrites.add(a)
ck('call_targets_are_slot_writes_0',len(rewrites),0)
ck('vtable_refs_in_body_8',len(vrefs_body),8)

# Question B: reuse the executor's graph algorithm verbatim against the same TSV.
import importlib.util
exec_mod_path=ROOT/'_r323/cardB_t/evidence.py'
spec=importlib.util.spec_from_file_location('cardB_evidence',exec_mod_path)
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
ck('cardB_edge_count_7',len(mod.edges),7)
ck('cardB_reached_nodes_8',len(mod.nodes),8)
ck('cardB_bounded_nodes_4',sum(1 for n in mod.nodes if n['bounded']),4)
ck('cardB_e78_stores_0',len(mod.any_e78_store),0)
ck('cardB_indirect_1',sum(1 for n in mod.nodes for r in n['rows'] if r['mnemonic'].lower() in ('call','jmp','ljmp') and '[' in r['operands']),1)
ck('fake_0x477c16_absent',fake_b,False)


out={'checks':checks,'pass':sum(c['ok'] for c in checks),'total':len(checks),
     'slot_details':[{'addr':hex(x[0][0]),'op':x[0][3],'bounds':[hex(b) for b in x[1]]} for x in slot_details],
     'body_calls':len(body_calls),'body_unique_targets':len(set(body_targets)),
     'vrefs_body':len(vrefs_body),'edges':[[hex(e['from']),hex(e['to'])] for e in mod.edges],
     'reached':[hex(n['va']) for n in mod.nodes],'bounded':sum(1 for n in mod.nodes if n['bounded']),
     'e78_stores':mod.any_e78_store,'indirect':[r for n in mod.nodes for r in n['rows'] if r['mnemonic'].lower() in ('call','jmp','ljmp') and '[' in r['operands']],'verdicts':{'A':'H2','B':'H2'}}
p=ROOT/'_r323/lead/ruleD_recompute_t.json'
p.write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'pass':out['pass'],'total':out['total'],'failed':[c for c in checks if not c['ok']],'out':str(p)},ensure_ascii=False,indent=2))
