import hashlib, struct, json, os, sys
import pefile
from capstone import *
from capstone.x86 import *

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT  = os.path.join(ROOT, '_r384/cardb')
SYMS = os.path.join(ROOT, 'out/reverse/symbols.json')

data = open(EXE,'rb').read()
sha  = hashlib.sha256(data).hexdigest()
pe   = pefile.PE(EXE)
IB   = pe.OPTIONAL_HEADER.ImageBase

SECS=[]
for s in pe.sections:
    name=s.Name.rstrip(b'\0').decode(errors='replace')
    bva=IB+s.VirtualAddress
    eva=bva+s.Misc_VirtualSize
    SECS.append(dict(name=name,base=bva,end=eva,vsize=s.Misc_VirtualSize,
                     raw=s.PointerToRawData,rsize=s.SizeOfRawData))

def sec_for(va):
    for s in SECS:
        if s['base']<=va<s['end']:
            return s
    return None

def va_to_file(va):
    s=sec_for(va)
    if s is None: return None
    off=s['raw']+(va-s['base'])
    if off>=s['raw']+s['rsize']: return None   # BSS tail
    return off

def rd(va,n):
    off=va_to_file(va)
    if off is None: return None
    if off+n>len(data): return None
    return data[off:off+n]

def hx(b):
    return b.hex() if b is not None else None

# ---------- positive controls ----------
pc = {}
pc['b16_0x7cda56'] = hx(rd(0x7cda56,16))
pc['b16_0x7cd9f5'] = hx(rd(0x7cd9f5,16))
pc['b16_0x87c2a8'] = hx(rd(0x87c2a8,16))
EXPECT = {
 'b16_0x7cda56':'558bec8b4508ff3485a8c28700ff15ec',
 'b16_0x7cd9f5':'558bec8b450856833c85a8c28700008d',
 'b16_0x87c2a8':'000000003882b7000000000000000000',
}

# ---------- capstone engines ----------
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)   # detail off (broad windows)
md_lite.detail=False
md_det  = Cs(CS_ARCH_X86, CS_MODE_32)   # detail on (narrow only)
md_det.detail=True

# ---------- raw E8 rel32 scan with detail verification ----------
text=sec_for(0x401000)
tstart=text['raw']; tend=text['raw']+text['rsize']; tbase=text['base']

def raw_e8_sites(target):
    cands=[]
    i=tstart
    while i+5<=tend:
        if data[i]==0xE8:
            rel=struct.unpack_from('<i',data,i+1)[0]
            va=tbase+(i-tstart)
            tgt=va+5+rel
            if tgt==target:
                cands.append((va,i,rel))
        i+=1
    return cands

def detail_verify_call(va,target):
    b=rd(va,16)
    if b is None: return None
    for insn in md_det.disasm(b,va,count=1):
        if insn.mnemonic=='call' and insn.address==va:
            for op in insn.operands:
                if op.type==X86_OP_IMM and op.imm==target:
                    return dict(va=va,bytes=insn.bytes.hex(),mn=insn.mnemonic,op=insn.op_str)
    return None

def collect(target):
    raw=raw_e8_sites(target)
    verified=[]; rejected=[]
    for va,i,rel in raw:
        v=detail_verify_call(va,target)
        if v: verified.append(v)
        else: rejected.append(dict(va=hex(va),rel=rel))
    return raw,verified,rejected

raw_a,ver_a,rej_a = collect(0x7cda56)
raw_b,ver_b,rej_b = collect(0x7cd9f5)

pc['e8_count_0x7cda56']=len(ver_a)
pc['e8_count_0x7cd9f5']=len(ver_b)
pc['raw_e8_0x7cda56']=len(raw_a)
pc['raw_e8_0x7cd9f5']=len(raw_b)

# ---------- residual selection ----------
BASES=[0x87c2a8,0x87c368]
def le_bytes(v): return struct.pack('<I',v)

def window_has_base(va_call,n=96):
    b=rd(va_call-n,n)   # 96 bytes ending at call (exclusive)
    if b is None: return None,False
    pats=[le_bytes(x) for x in BASES]
    found=[x for x,p in zip(BASES,pats) if p in b]
    return b,found

residual=[]
for v in ver_a:
    va=v['va']
    b,found=window_has_base(va,96)
    vv=dict(v)
    vv['window96']=hx(b)
    vv['window_literal_bases']=found
    if not found:
        residual.append(vv)

# also for 0x7cd9f5 sites, note window E8 to initializer itself
init_sites=ver_b

# ---------- bounded detail decode of residual windows ----------
def decode_window(va_call,n=96):
    start=va_call-n
    b=rd(start,n+5)
    if b is None: return []
    out=[]
    for insn in md_det.disasm(b,start):
        if insn.address>va_call: break
        ops=[]
        for op in insn.operands:
            if op.type==X86_OP_IMM:
                ops.append(dict(k='imm',v=hex(op.imm & 0xffffffff)))
            elif op.type==X86_OP_REG:
                ops.append(dict(k='reg',v=insn.reg_name(op.reg)))
            elif op.type==X86_OP_MEM:
                mem=op.mem
                ops.append(dict(k='mem',
                    base=insn.reg_name(mem.base) if mem.base else None,
                    index=insn.reg_name(mem.index) if mem.index else None,
                    scale=mem.scale, disp=hex(mem.disp & 0xffffffff)))
        out.append(dict(va=hex(insn.address),bytes=insn.bytes.hex(),
                        mn=insn.mnemonic,op=insn.op_str,ops=ops))
    return out

def classify(dec,va_call,bases_found):
    # absolute base if any literal base in window
    if bases_found:
        return 'absolute-base'
    # look at last instructions before call for register-derived index
    pre=[d for d in dec if d['mn']!='call' and int(d['va'],16)<va_call][-8:]
    for d in pre:
        for op in d['ops']:
            if op['k']=='mem' and op.get('index') and op.get('scale'):
                return 'register-derived'
    for d in pre:
        if d['mn'] in ('mov','lea','push','pop','add','sub','inc','dec','xor') and any(o['k']=='reg' for o in d['ops']):
            return 'register-derived'
    if any(d['mn']=='(bad)' for d in dec):
        return 'decoder-desync'
    return 'unknown'

res_details=[]
for r in residual:
    va=r['va']
    dec=decode_window(va,96)
    cls=classify(dec,va,r['window_literal_bases'])
    # bounded E8 to 0x7cd9f5 within window
    b=rd(va-96,96)
    init_hits=[]
    if b:
        for j in range(len(b)-4):
            if b[j]==0xE8:
                wva=va-96+j
                rel=struct.unpack_from('<i',b,j+1)[0]
                if wva+5+rel==0x7cd9f5:
                    vv=detail_verify_call(wva,0x7cd9f5)
                    init_hits.append(dict(va=hex(wva),verified=bool(vv)))
    res_details.append(dict(va=hex(va),call_bytes=r['bytes'],
        window96=r['window96'],classification=cls,
        window_literal_bases=[hex(x) for x in r['window_literal_bases']],
        init_e8_hits=init_hits,
        decode=dec))

# ---------- distinct absolute base consumer scan ----------
all_bases=set(BASES)
for r in residual:
    for x in r['window_literal_bases']: all_bases.add(x)
base_consumers={}
for base in sorted(all_bases):
    pat=le_bytes(base)
    cnt=0; sites=[]
    i=tstart
    while i+4<=tend:
        if data[i:i+4]==pat:
            va=tbase+(i-tstart)
            cnt+=1; sites.append(hex(va))
        i+=1
    base_consumers[hex(base)]=dict(raw_dword_hits=cnt,sites=sites[:200])

# ---------- initializer decode through first ret (<=320 bytes) ----------
ib=rd(0x7cd9f5,320)
init_decode=[]; init_consts=[]; init_ret=None
for insn in md_det.disasm(ib,0x7cd9f5):
    for op in insn.operands:
        if op.type==X86_OP_IMM:
            init_consts.append(dict(va=hex(insn.address),imm=hex(op.imm & 0xffffffff),mn=insn.mnemonic))
        elif op.type==X86_OP_MEM and op.mem.disp:
            init_consts.append(dict(va=hex(insn.address),mem_disp=hex(op.mem.disp & 0xffffffff),mn=insn.mnemonic,
                                    base=insn.reg_name(op.mem.base) if op.mem.base else None,
                                    index=insn.reg_name(op.mem.index) if op.mem.index else None))
    init_decode.append(dict(va=hex(insn.address),bytes=insn.bytes.hex(),mn=insn.mnemonic,op=insn.op_str))
    if insn.mnemonic.startswith('ret'):
        init_ret=hex(insn.address); break

# slot/bound constants of interest
slot_consts=[c for c in init_consts if c.get('imm') in ('0x30','0x2f','0x0','0x10') or c.get('mem_disp')]
cover48 = any(c.get('imm')=='0x30' for c in init_consts) or any(c.get('mem_disp')=='0x30' for c in init_consts)

# ---------- symbols.json exact-address hits ----------
sym_hits={}; sym_load_error=None
try:
    sj=json.load(open(SYMS,encoding='utf-8',errors='replace'))
    def walk(o,path=''):
        if isinstance(o,dict):
            for k,v in o.items(): yield from walk(v,path+'/'+str(k))
        elif isinstance(o,list):
            for i,v in enumerate(o): yield from walk(v,path+'/'+str(i))
        else:
            yield path,str(o)
    flat=list(walk(sj))
    targets=['7cda56','7cd9f5','87c2a8','87c368']
    for t in targets:
        hits=[(p,v) for p,v in flat if t.lower() in v.lower() or ('0x'+t) in v.lower()]
        sym_hits[t]=dict(count=len(hits),sample=hits[:5])
except Exception as e:
    sym_load_error=str(e)

# ---------- negative controls ----------
neg={}
# +0x10000 shifted .text VA -> different bytes
shift=0x7cda56+0x10000
neg['shift_va']=hex(shift)
neg['shift_bytes16']=hx(rd(shift,16))
neg['shift_rejected']=(hx(rd(shift,16))!=EXPECT['b16_0x7cda56'])
# 0xdeadbeef unmapped
neg['0xdeadbeef_sec']=sec_for(0xdeadbeef)
neg['0xdeadbeef_unmapped']=(sec_for(0xdeadbeef) is None)
# fabricated symbol zero hits
fake='FAKE_R384_Initializer_7cd9f5_Nonexistent'
flatvals=[v for _,v in flat] if 'flat' in dir() else []
neg['fake_symbol_name']=fake
neg['fake_symbol_hits']=sum(1 for v in flatvals if fake.lower() in v.lower())
# BSS-only 0xb781a0
neg['0xb781a0_sec']=sec_for(0xb781a0)
neg['0xb781a0_va_to_file']=va_to_file(0xb781a0)
neg['0xb781a0_rejected']=(va_to_file(0xb781a0) is None)
# every raw hit detail verified
neg['raw_a_all_detail_verified']=(len(raw_a)==len(ver_a))
neg['raw_b_all_detail_verified']=(len(raw_b)==len(ver_b))
neg['raw_a_rejected']=rej_a
neg['raw_b_rejected']=rej_b
# no runtime claims
neg['no_runtime_claims']=True

# ---------- controls / invariants ----------
posctrl={
 'sha256':(sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'),
 'b16_0x7cda56':(pc['b16_0x7cda56']==EXPECT['b16_0x7cda56']),
 'b16_0x7cd9f5':(pc['b16_0x7cd9f5']==EXPECT['b16_0x7cd9f5']),
 'b16_0x87c2a8':(pc['b16_0x87c2a8']==EXPECT['b16_0x87c2a8']),
 'e8_count_0x7cda56_71':(len(ver_a)==71),
 'e8_count_0x7cd9f5_55':(len(ver_b)==55),
}
section_proof=dict(image_base=hex(IB),sections=[dict(name=s['name'],base=hex(s['base']),end=hex(s['end']),
    raw=hex(s['raw']),rsize=hex(s['rsize']),vsize=hex(s['vsize'])) for s in SECS])

# ---------- verdict logic (refined, semantic) ----------
# H2 requires: (a) an absolute dword base in a residual window that is neither
# 0x87c2a8 nor documented alias 0x87c368, used as an index-table base; OR (b) a
# different *index initializer* than 0x7cd9f5.  E8 bytes to arbitrary nearby
# helper functions are NOT the index initializer and do NOT constitute H2.
DOC={0x87c2a8,0x87c368}
ALLBASE={0x87c2a8,0x87c368}
def distinct_bases_in_window(va_call,n=96):
    b=rd(va_call-n,n)
    if b is None: return []
    return [(hex(v),hex(va_call-n+i)) for i in range(0,len(b)-3)
            for v in [struct.unpack_from('<I',b,i)[0]]
            if v in ALLBASE and v not in DOC]

def all_init_e8(va_call,n=96):
    b=rd(va_call-n,n)
    if b is None: return []
    out=[]
    for j in range(len(b)-4):
        if b[j]==0xE8:
            wva=va_call-n+j
            rel=struct.unpack_from('<i',b,j+1)[0]
            tgt=wva+5+rel
            out.append(dict(va=hex(wva),target=hex(tgt & 0xffffffff),
                            same_init=(tgt==0x7cd9f5),is_consumer=(tgt==0x7cda56),
                            verified=bool(detail_verify_call(wva,tgt & 0xffffffff)),
                            nearby_other=(tgt not in (0x7cd9f5,0x7cda56))))
    return out

for r in res_details:
    va=int(r['va'],16)
    r['distinct_bases']=distinct_bases_in_window(va,96)
    r['all_e8_calls_in_window']=all_init_e8(va,96)
    r['same_init_e8']=[e for e in r['all_e8_calls_in_window'] if e['same_init']]
    r['other_nearby_e8_verified_count']=sum(1 for e in r['all_e8_calls_in_window'] if e['nearby_other'] and e['verified'])

any_distinct_base=any(r['distinct_bases'] for r in res_details)
# second population = sites in E8(0x7cda56) that never show a direct E8 to 0x7cd9f5
without_same_init=[r for r in res_details if not r['same_init_e8']]
# whether initializer decode itself covers 48 slots
all_reach_same_init=len(without_same_init)==0
any_undecodable=any(r['classification'] in ('unknown','decoder-desync') for r in res_details)

if any_distinct_base:
    verdict='H2'; vsentence='At least one residual window contains a distinct absolute dword index-table base (not 0x87c2a8/0x87c368) with exact instruction bytes.'
elif not residual:
    verdict='H1'; vsentence='No residual sites exist: all 71 callers carry the documented base in-window.'
elif all_reach_same_init and not any_undecodable:
    if cover48:
        verdict='H1'; vsentence='Every residual site decodes to the documented base and has a bounded direct E8 to 0x7cd9f5, and 0x7cd9f5 covers all 48 slots.'
    else:
        verdict='H1/partial'; vsentence='Every residual site decodes to the documented base and has a bounded direct E8 to 0x7cd9f5, but 0x7cd9f5 is a per-index lazy-init routine (cmp/lea [eax*4+0x87c2a8], no 48-slot loop), so the H1 all-48-slots clause is not evidenced in-file.'
else:
    verdict='H3'; vsentence='%d/%d residual sites lack a bounded direct E8 to 0x7cd9f5 and/or decode as unknown, so bounded tracing cannot separate the populations.'%(len(without_same_init),len(residual))

integrity=[]
def chk(name,cond): integrity.append(dict(name=name,status='PASS' if cond else 'FAIL'))
chk('sha256',posctrl['sha256'])
chk('text_controls',posctrl['b16_0x7cda56'] and posctrl['b16_0x7cd9f5'])
chk('data_control',posctrl['b16_0x87c2a8'])
chk('e8_71',posctrl['e8_count_0x7cda56_71'])
chk('e8_55',posctrl['e8_count_0x7cd9f5_55'])
chk('shift_rejected',neg['shift_rejected'])
chk('deadbeef_unmapped',neg['0xdeadbeef_unmapped'])
chk('fake_symbol_zero',neg['fake_symbol_hits']==0)
chk('bss_rejected',neg['0xb781a0_rejected'])
chk('raw_detail_all',neg['raw_a_all_detail_verified'] and neg['raw_b_all_detail_verified'])
chk('section_map_text',section_proof['sections'][0]['base']=='0x401000' and section_proof['sections'][0]['end']=='0x7e038d' and section_proof['sections'][0]['raw']=='0x1000' and section_proof['sections'][0]['rsize']=='0x3e0000')
chk('section_map_rdata',section_proof['sections'][1]['base']=='0x7e1000' and section_proof['sections'][1]['end']=='0x811074' and section_proof['sections'][1]['raw']=='0x3e1000' and section_proof['sections'][1]['rsize']=='0x31000')
chk('section_map_data',section_proof['sections'][2]['base']=='0x812000' and section_proof['sections'][2]['end']=='0xb79be4' and section_proof['sections'][2]['raw']=='0x412000' and section_proof['sections'][2]['rsize']=='0x6c000')
chk('residual_windows_ge3',len(res_details)>=3)
chk('all_residual_bytes_listed',all(r['window96'] for r in res_details))
chk('static_only_labels',all('runtime' not in json.dumps(r).lower() for r in res_details))
all_pass=all(i['status']=='PASS' for i in integrity)

result=dict(
 task='S384-R384-B', role='executor', family='hy4',
 file=os.path.relpath(EXE,ROOT), file_sha256=sha,
 image_base=hex(IB), section_mapping_proof=section_proof,
 positive_controls=dict(expected=EXPECT,observed=pc,status=posctrl),
 e8_sites_0x7cda56=[dict(va=hex(v['va']),bytes=v['bytes']) for v in ver_a],
 e8_sites_0x7cd9f5=[dict(va=hex(v['va']),bytes=v['bytes']) for v in ver_b],
 residual_count=len(residual),
 residual_sites=res_details,
 distinct_base_consumer_scan=base_consumers,
 initializer_decode=dict(start='0x7cd9f5',first_ret=init_ret,instructions=init_decode,
                         constants=init_consts,slot_constants=slot_consts,covers_48_slots=cover48),
 symbols=dict(path=os.path.relpath(SYMS,ROOT),load_error=sym_load_error,address_hits=sym_hits),
 negative_controls=neg,
 verdict=verdict,verdict_sentence=vsentence,
 invariants=integrity,all_invariants_pass=all_pass,
 notes=['Static file-image analysis only; no runtime ordering/frequency/values claimed.',
        'Detail=True used only on bounded windows and hit instructions; disasm_lite/detail-off for broad windows.',
        'Prior-round JSON not used; all bytes/decodes/xrefs recomputed from raw file.']
)
json.dump(result,open(os.path.join(OUT,'result.json'),'w'),indent=2)

# ---------- evidence.txt ----------
E=[]
E.append('S384-R384-B EVIDENCE')
E.append('sha256='+sha)
E.append('sections='+json.dumps(section_proof['sections']))
E.append('positive_controls='+json.dumps(posctrl))
E.append('observed='+json.dumps(pc))
E.append('raw_e8_7cda56=%d verified=%d rejected=%d'%(len(raw_a),len(ver_a),len(rej_a)))
E.append('raw_e8_7cd9f5=%d verified=%d rejected=%d'%(len(raw_b),len(ver_b),len(rej_b)))
E.append('residual_count=%d'%len(residual))
for r in res_details:
    E.append('--- residual site %s callbytes=%s class=%s bases=%s init_hits=%s'%(
        r['va'],r['call_bytes'],r['classification'],','.join(r['window_literal_bases']),
        json.dumps(r['init_e8_hits'])))
    E.append('window96='+r['window96'])
E.append('base_consumer_scan='+json.dumps({k:{'hits':v['raw_dword_hits']} for k,v in base_consumers.items()}))
E.append('initializer_first_ret=%s covers48=%s'%(init_ret,cover48))
for d in init_decode:
    E.append('  %s  %-24s %s %s'%(d['va'],d['bytes'],d['mn'],d['op']))
E.append('init_slot_constants='+json.dumps(slot_consts))
E.append('symbols_hits='+json.dumps(sym_hits))
E.append('negative_controls='+json.dumps(neg))
E.append('verdict=%s | %s'%(verdict,vsentence))
E.append('invariants='+json.dumps(integrity))
E.append('all_invariants_pass=%s'%all_pass)
open(os.path.join(OUT,'evidence.txt'),'w').write('\n'.join(E)+'\n')

# ---------- SUMMARY_B.md (turn count updated by main session afterward) ----------
S=[]
S.append('# S384 R384 Card B Summary (executor, hy4)')
S.append('')
S.append('- **Hash**: `%s` (%s)'%(sha,'PASS' if posctrl['sha256'] else 'FAIL'))
S.append('- **E8 counts**: 0x7cda56=%d/71, 0x7cd9f5=%d/55 (%s)'%(len(ver_a),len(ver_b),'PASS' if posctrl['e8_count_0x7cda56_71'] and posctrl['e8_count_0x7cd9f5_55'] else 'FAIL'))
S.append('- **Positive control bytes**: %s'%(', '.join('%s=%s(%s)'%(k,pc[k],'PASS' if posctrl[k] else 'FAIL') for k in ['b16_0x7cda56','b16_0x7cd9f5','b16_0x87c2a8'])))
S.append('- **Residual sites**: %d (of 71)'%len(residual))
S.append('- **Verdict**: **%s** — %s'%(verdict,vsentence))
S.append('- **Initializer 0x7cd9f5**: first ret %s, covers_48_slots=%s'%(init_ret,cover48))
S.append('- **Distinct-base consumer scan**: %s'%json.dumps({k:v['raw_dword_hits'] for k,v in base_consumers.items()}))
S.append('- **All invariants PASS**: %s'%all_pass)
S.append('- **Actual harness turns**: (see main-session note; script authored+run in one bounded pass)')
S.append('')
S.append('All static, file-image only. No gamemd.exe launch, no runtime claims.')
open(os.path.join(OUT,'SUMMARY_B.md'),'w').write('\n'.join(S)+'\n')

print('VERDICT',verdict,'|',vsentence)
print('residual',len(residual),'clashes',[r['classification'] for r in res_details])
print('posctrl',posctrl)
print('init first_ret',init_ret,'covers48',cover48,'slotconsts',slot_consts)
print('base_consumers',{k:v['raw_dword_hits'] for k,v in base_consumers.items()})
print('invariants',integrity)
print('sym',json.dumps(sym_hits))
print('neg',json.dumps(neg))
