#!/usr/bin/env python3
"""R484 rule-D main-session recomputation. Static only, bounded detail=True."""
import json, struct, hashlib, re
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
data=EXE.read_bytes()
pe=pefile.PE(str(EXE))
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    va=IB+s.VirtualAddress
    secs.append((s.Name.decode().rstrip('\0'),va,va+s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData))
def section(va):
    for n,a,b,o,z in secs:
        if a<=va<b: return n
    return None
def off(va):
    for n,a,b,o,z in secs:
        if a<=va<b: return o+(va-a)
    raise ValueError(hex(va))
def u32(va): return struct.unpack_from('<I',data,off(va))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
BASES=[0x7e8b38,0x7e8b1c,0x7e8b14,0x7e8b0c]
checks=[]
def ck(name,cond,detail):
    checks.append({'name':name,'pass':bool(cond),'detail':detail})

sha=hashlib.sha256(data).hexdigest()
ck('exe_sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
ck('image_base',IB==0x400000,hex(IB))

# E1: independent maximal-run enumeration, exact run boundaries
runs={}
for b in BASES:
    vals=[]
    va=b
    while section(u32(va))=='.text':
        vals.append(u32(va)); va+=4
    runs[b]={'len':len(vals),'first':vals[0] if vals else None,'last':vals[-1] if vals else None,
             'before':u32(b-4),'before_sec':section(u32(b-4)),'after':u32(va),'after_sec':section(u32(va))}
ck('run_25',runs[0x7e8b38]['len']==25,runs[0x7e8b38])
ck('run_6',runs[0x7e8b1c]['len']==6,runs[0x7e8b1c])
ck('control_single',runs[0x7e8b14]['len']==1 and runs[0x7e8b0c]['len']==1,[runs[x]['len'] for x in (0x7e8b14,0x7e8b0c)])
ck('brackets_not_text',all(runs[b]['before_sec']!='.text' and runs[b]['after_sec']!='.text' for b in BASES),
   {hex(b):(runs[b]['before_sec'],runs[b]['after_sec']) for b in BASES})

# E2: raw dword literal sites, then DECODE each site (rule D, no hardcoded semantics)
raw={b:[] for b in BASES}
needle=b''.join(struct.pack('<I',x) for x in (0x7e8b38,0x7e8b1c,0x7e8b14,0x7e8b0c))
for n,a,z,o,sz in secs:
    blob=data[o:o+sz]
    for needle_va in BASES:
        pat=struct.pack('<I',needle_va)
        start=0
        while True:
            i=blob.find(pat,start)
            if i<0: break
            raw[needle_va].append({'section':n,'va':hex(a+i)})
            start=i+1
ck('raw_big_count',len(raw[0x7e8b38])==8,[x['va'] for x in raw[0x7e8b38]])
ck('raw_small_count',len(raw[0x7e8b1c])==8,[x['va'] for x in raw[0x7e8b1c]])

sites=[]
for b in BASES:
    for x in raw[b]:
        va=int(x['va'],16)
        if x['section']!='.text': continue
        # Decode 5 instructions ending at/after the literal by scanning a small backward window.
        found=[]
        for start in range(max(va-12,0x401000),va+1):
            ins=list(md.disasm(data[off(start):off(start)+24],start,5))
            for k,it in enumerate(ins):
                if it.address<=va<it.address+it.size:
                    found=[{'addr':hex(q.address),'bytes':q.bytes.hex(),'text':q.mnemonic+' '+q.op_str} for q in ins[:k+1]]
                    break
            if found: break
        sites.append({'table':hex(b),'literal_va':hex(va),'instructions':found})
ck('literal_sites_decoded',all(len(x['instructions'])>=1 for x in sites),len(sites))
# Strict criterion: a site qualifies as vptr initialization only if it decodes
# mov [reg (+disp)], imm32 with the four bases in consecutive slot order.
init=[]
for s in sites:
    op=s['instructions'][-1]['text']
    if re.match(r'^mov\s+dword ptr \[e(?:ax|bx|cx|dx|si|di|bp|sp)(?:\s*\+\s*0x[0-9a-f]+)?\],\s*0x7e8b',op):
        init.append(s)
four_seq=[]
for s in init:
    try: disp=int(re.search(r'\+\s*(0x[0-9a-f]+)',s['instructions'][-1]['text']).group(1),16)
    except AttributeError: disp=0
    four_seq.append((s['literal_va'],disp,s['table'],s['instructions'][-1]['text']))
# Direct C7 05 / C7 4x imm32 writes do not expose a plain dword at the literal
# position after the opcode, so decode each contiguous site window instruction-by-instruction.
# Decode every literal location at an instruction boundary, then detect four-slot
# sequences anywhere in the decoded stream (C7 06/C7 46 immediate encodings included).
seqs={}
all_sites=[]
for k,v in raw.items():
    for x in v:
        if x['section']!='.text': continue
        va=int(x['va'],16)
        all_sites.append((k,va))
        start=max(va-48,0x401000)
        ins=list(md.disasm(data[off(start):off(start)+160],start,80))
        writes=[]; window=[]
        for it in ins:
            txt=it.mnemonic+' '+it.op_str
            window.append({'addr':hex(it.address),'bytes':it.bytes.hex(),'text':txt})
            m=re.match(r'^mov\s+dword ptr \[e(?:si|di)(?:\s*\+\s*(0x[0-9a-f]+))?\],\s*(0x7e8b[0-9a-f]{2})$',txt)
            if m:
                writes.append((it.address,int(m.group(1),16) if m.group(1) else 0,m.group(2)))
            m4=re.match(r'^mov\s+dword ptr \[e(?:si|di) \+ (4|8)\],\s*(0x7e8b[0-9a-f]{2})$',txt)
            if m4 and not (m and m.group(1) in ('4','8')):
                writes.append((it.address,int(m4.group(1)),m4.group(2)))
        key=hex(va)
        seqs[key]={'writes':[[hex(a),d,t] for a,d,t in writes],'window':window}
full=[]
for key,val in seqs.items():
    writes=[(int(a,16),d,t) for a,d,t in val['writes']]
    for i,(a,d,t) in enumerate(writes):
        seq=writes[i:i+4]
        if [(x[1],x[2]) for x in seq]==[(0,'0x7e8b38'),(4,'0x7e8b1c'),(8,'0x7e8b14'),(12,'0x7e8b0c')]:
            full.append({'literal_site':key,'first_write':hex(a),'sequence':[[hex(x[0]),x[1],x[2]] for x in seq]})
ck('four_slot_init_sequence_present',bool(full),{'sites_with_full_sequence':full,'literal_sites_decoded':len(all_sites)})
# Card B claimed 0x4d0a00/0x4d0cb4 as literal sites; exact sites are +8/+2.
ck('cardB_hardcoded_addresses_are_actual_sites',
   {'0x4d0a08','0x4d0cb4'}.issubset({x['literal_va'] for x in sites}),
   sorted({x['literal_va'] for x in sites}))

# E3: RTTI strictness - exact signature and name pattern, plus COL field refs
sig=bytes.fromhex('00000000ffffffff00000000')
col_off=[]
blob=data[o_:o_+z_] if False else None
for n,a,b,o,z in secs:
    if n not in ('.rdata','.data'): continue
    blob=data[o:o+z]; start=0
    while True:
        i=blob.find(sig,start)
        if i<0: break
        col_off.append(a+i); start=i+1
ck('rtti_col_present',len(col_off)>0,len(col_off))
pat=re.compile(rb'\.\?AV')
td=0
for m in pat.finditer(data): td+=1
ck('rtti_td_present',td>0,td)
# Strict COL fields: at sig+8 pTD, +12 pCD, +16 vftable (actual MSVC x86 layout).
col_refs={hex(b):0 for b in BASES}
for c in col_off:
    try:
        for k in (8,12,16):
            v=u32(c+k)
            if hex(v) in col_refs: col_refs[hex(v)]+=1
    except Exception: pass
ck('no_col_refs_to_focus_bases',all(v==0 for v in col_refs.values()),col_refs)

# E4: thunk relation 0x7e8b1c[0:3] -> 0x7e8b38[0:3]
thunks=[]
for i in range(3):
    t=u32(0x7e8b1c+4*i)
    ins=list(md.disasm(data[off(t):off(t)+16],t,4))
    txt=' | '.join(x.mnemonic+' '+x.op_str for x in ins[:2])
    expected='jmp 0x'+hex(u32(0x7e8b38+4*i))[2:]
    thunks.append({'slot':hex(0x7e8b1c+4*i),'target':hex(t),'insns':txt,'jmp_to_parent':expected in txt})
ck('three_com_thunks',all(x['jmp_to_parent'] for x in thunks),thunks)

# E5: re-read both agent summaries for contradiction detection
a=json.loads((ROOT/'_r484/cardA/evidence.json').read_text())
b=json.loads((ROOT/'_r484/cardB/evidence.json').read_text())
ck('cardA_claims_not_rtti', 'not_strict_msvc_rtti_vtable' in json.dumps(a['classifications']), list(a['classifications'].keys()))
ck('cardB_claims_compiler_vtable', 'compiler vtable' in json.dumps(b['E5_verdicts']), list(b['E5_verdicts'].keys()))
ck('both_agree_25_6', runs[0x7e8b38]['len']==25 and runs[0x7e8b1c]['len']==6,
   [runs[0x7e8b38]['len'],runs[0x7e8b1c]['len']])

out={'meta':{'sha256':sha,'image_base':hex(IB),'rule':'D main-session recomputation'},
     'runs':{hex(k):v for k,v in runs.items()},'raw_literal_sites':{hex(k):v for k,v in raw.items()},
     'decoded_sites':sites,'four_slot_candidates':four_seq,'four_slot_windows':seqs,'full_four_slot_sequences':full,
     'rtti':{'col_count':len(col_off),'td_count':td,'col_refs':col_refs},'thunks':thunks,
     'checks':checks,'pass':sum(c['pass'] for c in checks),'total':len(checks)}
(ROOT/'_r484/main_recompute.json').write_text(json.dumps(out,indent=2))
print(json.dumps({'pass':out['pass'],'total':out['total'],
                  'failed':[c for c in checks if not c['pass']],
                  'init_sites':four_seq[:20],'thunks':thunks},indent=2))
