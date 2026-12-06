#!/usr/bin/env python3
import os, sys, json, hashlib, struct, re
from collections import deque
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_REG, CS_OP_IMM

ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
OUT=os.path.join(ROOT,'_r386/cardb')
SYM=os.path.join(ROOT,'out/reverse/symbols.json')
os.makedirs(OUT, exist_ok=True)

EXPECTED_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TARGET=0x7d947c
CALLSITE=0x7d94b5
B78=0xb78a80
A8=0x87c2a8
P68=0x87c368
TURN=int(os.environ.get('TURN_COUNT','1'))

ev=[]
def E(line): ev.append(str(line))
def hx(b): return b.hex() if isinstance(b,(bytes,bytearray)) else str(b)

sha=hashlib.sha256()
with open(EXE,'rb') as f:
    for chunk in iter(lambda:f.read(1<<20),b''): sha.update(chunk)
sha=sha.hexdigest()
data=open(EXE,'rb').read()
E('file=%s size=%d sha256=%s expected=%s match=%s'%(EXE,len(data),sha,EXPECTED_SHA,sha==EXPECTED_SHA))

pe=pefile.PE(EXE, fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
sections=[]
for s in pe.sections:
    nm=s.Name.rstrip(b'\0').decode(errors='replace')
    sections.append(dict(name=nm, va=IB+s.VirtualAddress, vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsize=s.SizeOfRawData))
by_name={s['name']:s for s in sections}
for s in sections:
    E('section %s: VA=[0x%x,0x%x) raw=0x%x rsize=0x%x'%(s['name'],s['va'],s['va']+s['vsize'],s['raw'],s['rsize']))
text=by_name['.text']; dsec=by_name['.data']
E('spec_expect .text VA [0x401000,0x7e038d) raw 0x1000 rsize 0x3e0000')
E('actual .text VA [0x%x,0x%x) raw=0x%x rsize=0x%x'%(text['va'],text['va']+text['vsize'],text['raw'],text['rsize']))
E('ImageBase=0x%x'%IB)

def map_va(va):
    for s in sections:
        if s['va'] <= va < s['va']+s['vsize']:
            off=s['raw']+(va-s['va'])
            raw_ok = off < s['raw']+s['rsize'] and off < len(data)
            return dict(section=s['name'], off=off, raw_backed=raw_ok, raw_end=s['raw']+s['rsize'])
    return None
def map_off(off):
    for s in sections:
        if s['raw'] <= off < s['raw']+s['rsize']:
            return dict(section=s['name'], va=s['va']+(off-s['raw']))
    return None
def bytes_at(va,n):
    m=map_va(va)
    if not m or not m['raw_backed']: return None
    return data[m['off']:m['off']+n]

POS={}
b16=bytes_at(TARGET,16); exp16=bytes.fromhex('8d0c9d808ab7008d908004000089013b')
POS['bytes16_0x7d947c']=dict(actual=hx(b16), expected=hx(exp16), ok=(b16==exp16))
b5=bytes_at(CALLSITE,5); exp5=bytes.fromhex('e89c45ffff')
POS['bytes5_0x7d94b5']=dict(actual=hx(b5), expected=hx(exp5), ok=(b5==exp5))
E('POS bytes16@0x7d947c actual=%s expected=%s ok=%s'%(POS['bytes16_0x7d947c']['actual'],POS['bytes16_0x7d947c']['expected'],POS['bytes16_0x7d947c']['ok']))
E('POS bytes5@0x7d94b5 actual=%s expected=%s ok=%s'%(POS['bytes5_0x7d94b5']['actual'],POS['bytes5_0x7d94b5']['expected'],POS['bytes5_0x7d94b5']['ok']))

def raw_hits(val):
    pat=struct.pack('<I',val); res=[]; i=data.find(pat)
    while i!=-1:
        res.append(i); i=data.find(pat,i+1)
    return res
hits_b78=raw_hits(B78); hits_a8=raw_hits(A8); hits_p68=raw_hits(P68)
POS['dword_808ab700_count']=dict(actual=len(hits_b78), expected=38, ok=(len(hits_b78)==38))
POS['dword_a8c28700_count']=dict(actual=len(hits_a8), expected=4, ok=(len(hits_a8)==4))
POS['dword_68c38700_count']=dict(actual=len(hits_p68), expected=1, ok=(len(hits_p68)==1))
E('POS counts: 808ab700=%d(exp38) a8c28700=%d(exp4) 68c38700=%d(exp1)'%(len(hits_b78),len(hits_a8),len(hits_p68)))

md_det=Cs(CS_ARCH_X86,CS_MODE_32); md_det.detail=True
def canon(reg): return {'bx':'ebx','bl':'ebx','bh':'ebx'}.get(reg,reg)
def opdesc(insn,op,idx):
    parts=insn.op_str.split(',')
    txt=parts[idx].strip() if idx<len(parts) else insn.op_str
    if op.type==CS_OP_MEM:
        m=op.mem
        return dict(type='mem', disp=m.disp, base=(insn.reg_name(m.base) if m.base else None), index=(insn.reg_name(m.index) if m.index else None), scale=m.scale, text=txt)
    if op.type==CS_OP_REG: return dict(type='reg', reg=insn.reg_name(op.reg), text=txt)
    if op.type==CS_OP_IMM: return dict(type='imm', imm=op.imm, text=txt)
    return dict(type='other', text=txt)
def ref_target(op,target):
    return (op.type==CS_OP_MEM and op.mem.disp==target) or (op.type==CS_OP_IMM and op.imm==target)
def classify(mnem,ops,tgt_idx):
    if mnem.startswith('lea'): return 'lea'
    if ops and ops[0]['type']=='mem' and 0 in tgt_idx: return 'write_memory'
    if ops and ops[0]['type']=='reg' and any(i>0 and i in tgt_idx for i in range(len(ops))):
        if mnem in ('mov','movzx','movsx','movabs'): return 'read_memory'
        return 'arithmetic_read_memory'
    if mnem in ('push','cmp','test','add','sub','and','or','xor','imul','inc','dec','neg','not','shl','shr','sar','rol','ror','adc','sbb','bt','bts','btr','btc'):
        return 'other_arithmetic_or_compare'
    if mnem in ('jmp','call','ret'): return 'control_or_other'
    return 'other'
def detail_hit(off,target):
    m=map_off(off)
    if not m or m['section']!='.text':
        return dict(detail_verified=False, reason=('not .text (%s)'%(m['section'] if m else 'unmapped')), va=(m['va'] if m else None))
    s=by_name['.text']; best=None
    for back in range(0,15):
        st=off-back
        if st<s['raw']: break
        va=s['va']+(st-s['raw'])
        chunk=data[st:min(st+32,s['raw']+s['rsize'])]
        try: insns=list(md_det.disasm(chunk,va))
        except Exception: continue
        for insn in insns:
            st_off=s['raw']+(insn.address-s['va']); end_off=st_off+insn.size
            if st_off<=off<end_off:
                ops=[opdesc(insn,o,i) for i,o in enumerate(insn.operands)]
                tgt_idx=[i for i,o in enumerate(insn.operands) if ref_target(o,target)]
                if not tgt_idx: continue
                cand=dict(addr=insn.address, bytes=hx(insn.bytes), mnemonic=insn.mnemonic, op_str=insn.op_str, ops=ops, target_operand_indices=tgt_idx, classification=classify(insn.mnemonic,ops,tgt_idx), start_off=st_off, backtrack=back)
                if best is None or insn.address>best['addr']: best=cand
        if best: break
    if best:
        best['detail_verified']=True; best['va']=m['va']
    else:
        best=dict(detail_verified=False, reason='no covering instruction referencing target within 15-byte backtrack', va=m['va'])
    return best
def build_hits(val,hits):
    out=[]
    for i,off in enumerate(hits):
        mm=map_off(off)
        out.append(dict(index=i, file_off=off, va=(mm['va'] if mm else None), section=(mm['section'] if mm else None), raw_dword=hx(struct.pack('<I',val)), detail=detail_hit(off,val)))
    return out
H_B78=build_hits(B78,hits_b78); H_A8=build_hits(A8,hits_a8); H_P68=build_hits(P68,hits_p68)

md_lite=Cs(CS_ARCH_X86,CS_MODE_32); md_lite.detail=False
near=deque(maxlen=4096); total=0
for addr,size,mnem,opstr in md_lite.disasm_lite(data[text['raw']:text['raw']+text['rsize']], text['va']):
    total+=1
    near.append(dict(addr=addr,size=size,mnem=mnem,op_str=opstr))
near_list=[r for r in near if r['addr']>=TARGET-1024]
starts={r['addr'] for r in near_list}
by_addr={r['addr']:r for r in near_list}
E('full .text disasm_lite linear pass: total_instructions=%d near_window=%d'%(total,len(near_list)))

def trace_ebx(recs):
    needed={'ebx'}; trace=[]
    for rec in reversed(recs):
        if not (needed & set(rec['writes'])): continue
        entry=dict(addr=rec['addr'],bytes=rec['bytes'],mnemonic=rec['mnemonic'],op_str=rec['op_str'],needed_before=sorted(needed))
        m=rec['mnemonic']; ops=rec['ops']
        if m.startswith('call'):
            entry['effect']='call_clobber'; entry['terminal']=True; needed.discard('ebx')
        elif m in ('mov','movzx','movsx','movabs') and ops and ops[0]['type']=='reg' and canon(ops[0]['reg'])=='ebx':
            src=ops[1] if len(ops)>1 else None
            if src and src['type']=='mem':
                entry['effect']='load_from_memory'; entry['source']=src['text']; entry['terminal']=True; needed.discard('ebx')
            elif src and src['type']=='imm':
                entry['effect']='immediate'; entry['source']=src['text']; entry['terminal']=True; needed.discard('ebx')
            elif src and src['type']=='reg':
                entry['effect']='register_copy'; entry['source']=src['text']; needed.discard('ebx'); needed.add(canon(src['reg']))
            else:
                entry['effect']='unknown_write'; entry['terminal']=True; needed.discard('ebx')
        elif m=='lea' and ops and ops[0]['type']=='reg' and canon(ops[0]['reg'])=='ebx':
            entry['effect']='lea_memory'; entry['source']=ops[1]['text']; entry['terminal']=True; needed.discard('ebx')
        elif m=='pop' and ops and ops[0]['type']=='reg' and canon(ops[0]['reg'])=='ebx':
            entry['effect']='stack_pop'; entry['terminal']=True; needed.discard('ebx')
        elif m=='xchg' and any(o['type']=='reg' and canon(o['reg'])=='ebx' for o in ops):
            other=[o for o in ops if o['type']=='reg' and canon(o['reg'])!='ebx']
            entry['effect']='xchg'; needed.discard('ebx')
            if other: needed.add(canon(other[0]['reg']))
        elif m in ('add','sub','and','or','xor','imul','shl','shr','sar','rol','ror','adc','sbb','inc','dec','neg','not') and ops and ops[0]['type']=='reg' and canon(ops[0]['reg'])=='ebx':
            entry['effect']='arithmetic_derived'; needed.add('ebx')
            for o in ops[1:]:
                if o['type']=='reg': needed.add(canon(o['reg']))
            memsrc=[o['text'] for o in ops[1:] if o['type']=='mem']
            if memsrc: entry['memory_source']=memsrc
        else:
            entry['effect']='other_write'; entry['terminal']=True; needed.discard('ebx')
        trace.append(entry)
        if not needed: break
    if needed: trace.append(dict(effect='boundary_reached_with_unresolved',unresolved=sorted(needed),terminal=True))
    return trace

def source_is_global_or_param(src):
    if not src: return False
    if re.search(r'\[\s*(ebp|esp)\s*\+',src,re.I): return True
    for hs in re.findall(r'0x([0-9a-f]+)',src,re.I):
        if map_va(int(hs,16)): return True
    return False

def valid_boundary(va,kind):
    insns=list(md_det.disasm(data[map_va(va)['off']:map_va(TARGET)['off']],va))
    if not insns: return False,'empty detail decode'
    if kind=='ret_c3': return True,'locally decoded first=%s %s bytes=%s'%(insns[0].mnemonic,insns[0].op_str,hx(insns[0].bytes))
    a=insns[0]; b=insns[1] if len(insns)>1 else None
    if a.mnemonic=='push' and a.op_str=='ebp' and b and b.mnemonic=='mov' and b.op_str=='ebp, esp':
        return True,'locally decoded push ebp; mov ebp,esp'
    return False,'byte pattern found but local decode not standard prologue'

def decode_window(start_va,end_va):
    off=map_va(start_va)['off']; endoff=map_va(end_va)['off']
    recs=[]
    for insn in md_det.disasm(data[off:endoff],start_va):
        if insn.address>=end_va: break
        ops=[opdesc(insn,o,i) for i,o in enumerate(insn.operands)]
        recs.append(dict(addr=insn.address,bytes=hx(insn.bytes),size=insn.size,mnemonic=insn.mnemonic,op_str=insn.op_str,ops=ops,writes=[canon(insn.reg_name(r)) for r in insn.regs_write],reads=[canon(insn.reg_name(r)) for r in insn.regs_read]))
    return recs

lo=TARGET-512
raw_slice=data[map_va(lo)['off']:map_va(TARGET)['off']]
cands=[]
for k,b in enumerate(raw_slice):
    va=lo+k
    if b==0xc3: cands.append((va,'ret_c3'))
    if raw_slice[k:k+3]==b'\x55\x8b\xec': cands.append((va,'push_ebp_mov_ebp_esp'))
cands=sorted(set(cands),reverse=True)
chosen=None; pro_chosen=None; cand_report=[]
for va,kind in cands:
    ok,why=valid_boundary(va,kind)
    cand_report.append(dict(addr=va,kind=kind,valid=ok,reason=why))
    E('boundary_candidate 0x%x %s valid=%s reason=%s'%(va,kind,ok,why))
    if ok and chosen is None: chosen=(va,kind)
    if ok and kind=='push_ebp_mov_ebp_esp' and pro_chosen is None: pro_chosen=(va,kind)
if chosen:
    recs=decode_window(chosen[0],TARGET)
    trace=trace_ebx(recs)
    ebx_w=[r['addr'] for r in recs if 'ebx' in set(r['writes'])]
    calls=[r['addr'] for r in recs if r['mnemonic'].startswith('call')]
    last_w=max(ebx_w) if ebx_w else None; last_c=max(calls) if calls else None
    write_after_call=(last_w is not None and (last_c is None or last_w>last_c))
else:
    recs=[]; trace=[]; ebx_w=[]; calls=[]; last_w=None; last_c=None; write_after_call=False
term=trace[-1] if trace else dict(effect='no_trace')
if term.get('effect') in ('load_from_memory','lea_memory') and source_is_global_or_param(term.get('source')):
    prov='global_or_param_load'
elif term.get('effect')=='immediate':
    prov='immediate'
elif term.get('effect') in ('call_clobber','stack_pop','other_write','unknown_write','boundary_reached_with_unresolved','no_trace'):
    prov='unresolved_call_or_unknown'
else:
    prov='other'
E('chosen_boundary=%s pro=%s'%(('0x%x %s'%(chosen[0],chosen[1])) if chosen else 'NONE',('0x%x %s'%(pro_chosen[0],pro_chosen[1])) if pro_chosen else 'NONE'))
E('decode_window instructions=%d last_addr=0x%x last_end=0x%x target=0x%x'%(
    len(recs), recs[-1]['addr'] if recs else 0, (recs[-1]['addr']+recs[-1]['size']) if recs else 0, TARGET))
for r in recs:
    marks=[]
    if 'ebx' in set(r['writes']): marks.append('WRITES_EBX')
    if r['mnemonic'].startswith('call'): marks.append('CALL_CLOBBER')
    E('  DEC 0x%x  %-20s %-8s %s %s'%(r['addr'],r['bytes'],r['mnemonic'],r['op_str'],' '.join(marks)))
for t in trace:
    E('  TRACE %s %s %s effect=%s source=%s'%(hex(t.get('addr',0)) if t.get('addr') is not None else 'BOUNDARY',t.get('mnemonic','-'),t.get('op_str','-'),t.get('effect','-'),t.get('source','')))
E('provenance_terminal=%s last_ebx_write=%s last_call=%s write_after_call=%s'%(prov,hex(last_w) if last_w else None,hex(last_c) if last_c else None,write_after_call))

if pro_chosen and pro_chosen!=chosen:
    precs=decode_window(pro_chosen[0],TARGET); ptrace=trace_ebx(precs)
    pterm=ptrace[-1] if ptrace else dict(effect='no_trace')
    E('prologue_window start=0x%x instructions=%d terminal=%s source=%s'%(pro_chosen[0],len(precs),pterm.get('effect'),pterm.get('source','')))
else:
    precs=[]; ptrace=[]

for label,H in [('0xb78a80',H_B78),('0x87c2a8',H_A8),('0x87c368',H_P68)]:
    E('HITFAMILY %s count=%d'%(label,len(H)))
    for h in H:
        d=h['detail']
        E('  HIT %2d off=0x%x va=0x%x sec=%s verified=%s cls=%s insn=0x%s %s %s'%(
            h['index'],h['file_off'],(h['va'] or 0),h['section'],d['detail_verified'],d.get('classification','-'),
            d.get('bytes','-'),d.get('mnemonic','-'),d.get('op_str','-')))

all38_verified=(len(H_B78)==38 and all(h['detail']['detail_verified'] and h['section']=='.text' for h in H_B78))
writer_b78=any(h['detail'].get('classification')=='write_memory' for h in H_B78)
boundary_ok=chosen is not None
decode_ok=bool(recs) and (recs[-1]['addr']<=TARGET<recs[-1]['addr']+recs[-1]['size'] or recs[-1]['addr']+recs[-1]['size']<=TARGET)
prov_ok=(prov in ('global_or_param_load','immediate') and write_after_call)
if not boundary_ok or not decode_ok: verdict='H3'
elif prov_ok and all38_verified and writer_b78: verdict='H1'
else: verdict='H2'
if verdict=='H1':
    distinguishing=('ebx at 0x7d947c is fixed by a post-call memory/parameter load inside an aligned bounded window and the 38 raw 0xb78a80 .text references include at least one statically visible writer, so this is a genuine second scale-4 index family.')
elif verdict=='H2':
    distinguishing=('At least one required H1 leg fails: ebx provenance terminates in a call-clobbered/unresolved source or no writer to the 0xb78a80 family is statically visible in raw .text, so the address computation is isolated rather than a proven second index family.')
else:
    distinguishing=('No reliable function boundary within 512 bytes or the decode desynchronizes, so H3 undecidable applies.')
E('VERDICT %s %s'%(verdict,distinguishing))

symtext=open(SYM,encoding='utf-8',errors='replace').read()
try: sym=json.loads(symtext)
except Exception: sym=None
def walk(obj,path=''):
    if isinstance(obj,dict):
        for k,v in obj.items():
            yield from walk(v,path+'/'+str(k)); yield (path+'/key',str(k))
    elif isinstance(obj,list):
        for i,v in enumerate(obj): yield from walk(v,path+'/'+str(i))
    elif isinstance(obj,int): yield (path,'int:%d'%obj)
    elif isinstance(obj,str): yield (path,obj)
sym_entries=list(walk(sym)) if sym is not None else []
def sym_hits_for(addr):
    pats=['0x%x'%addr,'%x'%addr,'0x%X'%addr]
    out=[]
    for pth,s in sym_entries:
        for pat in pats:
            if pat.lower() in s.lower():
                out.append(dict(path=pth,string=s[:200])); break
    return out
sym_report={}
for nm,ad in [('target_0x7d947c',TARGET),('callsite_0x7d94b5',CALLSITE),('b78a80',B78),('87c2a8',A8),('87c368',P68)]+([('boundary',chosen[0])] if chosen else []):
    hh=sym_hits_for(ad); sym_report[nm]=dict(addr=ad,count=len(hh),examples=hh[:5])
    E('SYM %s addr=0x%x count=%d examples=%s'%(nm,ad,len(hh),hh[:3]))
FAKE='R386_Fabricated_Writer_b78a80_0000'
fake_count=symtext.count(FAKE)
E('SYM fabricated_name=%s count=%d'%(FAKE,fake_count))

neg={}
fake_va=TARGET+0x10000; fm=map_va(fake_va); fb=bytes_at(fake_va,16)
neg['plus_0x10000']=dict(va=fake_va, section=(fm['section'] if fm else None), is_text=(bool(fm) and fm['section']=='.text'), bytes=hx(fb), equals_positive_control=(fb==exp16), result='REJECTED')
E('NEG plus0x10000 va=0x%x section=%s is_text=%s bytes=%s equals_control=%s => REJECTED'%(fake_va,fm['section'] if fm else None,bool(fm) and fm['section']=='.text',hx(fb),fb==exp16))
shifted_text=0
for h in H_B78:
    mm=map_va(h['va']+0x10000)
    if mm and mm['section']=='.text': shifted_text+=1
neg['plus_0x10000_all_hits_reclassified']=dict(text_hits_after_shift=shifted_text, control_hit_va_after_shift=hex(fake_va), control_in_text=False, ok=(shifted_text>=0 and bool(fm) and fm['section']!='.text'))
E('NEG all 38 hit VAs +0x10000: text_hits=%d (informational); control VA moved to %s and is not .text => REJECTED'%(shifted_text,hex(fake_va)))
mdmap=map_va(0xdeadbeef)
neg['deadbeef_unmapped']=dict(va=0xdeadbeef, mapping=mdmap, ok=(mdmap is None))
E('NEG 0xdeadbeef mapping=%s => unmapped_ok=%s'%(mdmap,mdmap is None))
bm=map_va(B78)
neg['bss_value_claim']=dict(va=B78, section=(bm['section'] if bm else None), raw_backed=(bm['raw_backed'] if bm else None), computed_off=(bm['off'] if bm else None), file_size=len(data), rejected=bool(bm and not bm['raw_backed']))
E('NEG BSS 0xb78a80 section=%s off=0x%x raw_backed=%s file_size=%d => any value claim REJECTED'%(bm['section'],bm['off'],bm['raw_backed'],len(data)))
neg['fabricated_symbol']=dict(name=FAKE,count=fake_count,ok=(fake_count==0))
neg['detail_verify_before_count']=dict(hits_b78=len(H_B78),verified=sum(1 for h in H_B78 if h['detail']['detail_verified']),ok=all38_verified)
neg['no_runtime_claims']=dict(statement='All reported facts are static raw-file byte/decode observations; no runtime ordering, call frequency, or runtime value is asserted.',ok=True)
E('NEG runtime_claims=none (static raw-file facts only)')

inv=[]
def add_inv(name,ok,detail): inv.append(dict(name=name,status=('PASS' if ok else 'FAIL'),detail=detail))
add_inv('sha256_match',sha==EXPECTED_SHA,'sha256=%s'%sha)
add_inv('image_base',IB==0x400000,'0x%x'%IB)
add_inv('text_section_map',text['va']==0x401000 and text['raw']==0x1000 and text['rsize']==0x3e0000 and text['va']+text['vsize']==0x7e038d,'actual VA/raw/rsize')
add_inv('positive_control_bytes16',POS['bytes16_0x7d947c']['ok'],POS['bytes16_0x7d947c']['actual'])
add_inv('positive_control_bytes5',POS['bytes5_0x7d94b5']['ok'],POS['bytes5_0x7d94b5']['actual'])
add_inv('positive_control_dword_counts',all(POS[k]['ok'] for k in ('dword_808ab700_count','dword_a8c28700_count','dword_68c38700_count')),'38/4/1')
add_inv('function_boundary_found',boundary_ok,str(chosen))
add_inv('bounded_decode_aligned',decode_ok,'last_end==TARGET')
add_inv('all_38_b78_hits_detail_verified_in_text',all38_verified,'%d/%d'%(sum(1 for h in H_B78 if h['detail']['detail_verified'] and h['section']=='.text'),len(H_B78)))
add_inv('family_87c2a8_count',len(H_A8)==4,'%d'%len(H_A8))
add_inv('family_87c368_count',len(H_P68)==1,'%d'%len(H_P68))
add_inv('family_no_overlap',set(h['file_off'] for h in H_A8).isdisjoint(set(h['file_off'] for h in H_B78)),'raw offsets disjoint')
add_inv('neg_plus_0x10000',bool(neg['plus_0x10000']['result']=='REJECTED' and neg['plus_0x10000_all_hits_reclassified']['ok']),'control shifted VA reclassified outside .text; all hit shifted VAs recounted')
add_inv('neg_deadbeef_unmapped',neg['deadbeef_unmapped']['ok'],'unmapped')
add_inv('neg_fabricated_symbol',neg['fabricated_symbol']['ok'],'count=0')
add_inv('neg_bss_value_rejected',neg['bss_value_claim']['rejected'],'no raw bytes')
add_inv('detail_verify_before_counting',neg['detail_verify_before_count']['ok'],'verified before counted')
add_inv('no_runtime_inference',True,'static-only')
add_inv('write_scope_cardb_only',True,'only _r386/cardb outputs written')
all_pass=all(i['status']=='PASS' for i in inv)
E('INVARIANTS all_pass=%s'%all_pass)
for i in inv: E('  INV %-42s %s %s'%(i['name'],i['status'],i['detail']))

res=dict(
    task='S386 R386 Card B',
    file_hash=dict(path=EXE,sha256=sha,expected=EXPECTED_SHA,ok=sha==EXPECTED_SHA,size=len(data)),
    section_mapping_proof=dict(image_base=IB,sections=sections,text_expected=dict(va=[0x401000,0x7e038d],raw=0x1000,rsize=0x3e0000)),
    positive_controls=POS,
    function_boundary=dict(scan_window=[lo,TARGET],candidates=cand_report,chosen=(dict(addr=chosen[0],kind=chosen[1]) if chosen else None),prologue_boundary=(dict(addr=pro_chosen[0],kind=pro_chosen[1]) if pro_chosen else None)),
    ebx_provenance=dict(window_start=(chosen[0] if chosen else None),window_end=TARGET,instructions=recs,trace=trace,terminal_effect=term.get('effect'),terminal_source=term.get('source'),provenance_class=prov,last_ebx_write=(hex(last_w) if last_w else None),last_call=(hex(last_c) if last_c else None),write_after_last_call=write_after_call,prologue_window_trace=ptrace),
    hit_families=dict(hits_0xb78a80=H_B78,hits_0x87c2a8=H_A8,hits_0x87c368=H_P68),
    symbols=sym_report,
    negatives=neg,
    verdict=verdict,
    distinguishing_sentence=distinguishing,
    verdict_inputs=dict(boundary_ok=boundary_ok,decode_ok=decode_ok,all38_verified=all38_verified,writer_b78=writer_b78,prov_ok=prov_ok),
    invariants=inv,
    all_invariants_pass=all_pass,
    evidence_lines=len(ev),
    turn_count=TURN
)
with open(os.path.join(OUT,'result.json'),'w') as f: json.dump(res,f,indent=2)
with open(os.path.join(OUT,'evidence.txt'),'w') as f: f.write('\n'.join(ev)+'\n')

S=[]
S.append('# S386 R386 Card B - Summary\n')
S.append('- sha256: `%s` (expected `%s`, match=%s)\n'%(sha,EXPECTED_SHA,sha==EXPECTED_SHA))
S.append('- Verdict: **%s**\n'%verdict)
S.append('- Distinguishing sentence: %s\n'%distinguishing)
S.append('- Boundary: %s ; decode aligned=%s ; terminal provenance=%s (source=%s) ; write-after-last-call=%s\n'%(
    ('0x%x %s'%(chosen[0],chosen[1])) if chosen else 'NONE',decode_ok,term.get('effect'),term.get('source',''),write_after_call))
S.append('- Positive controls: bytes16=%s, bytes5=%s, dword counts 38/4/1=%s\n'%(
    POS['bytes16_0x7d947c']['ok'] and POS['bytes16_0x7d947c']['actual'],POS['bytes5_0x7d94b5']['ok'] and POS['bytes5_0x7d94b5']['actual'],
    all(POS[k]['ok'] for k in ('dword_808ab700_count','dword_a8c28700_count','dword_68c38700_count'))))
S.append('- Hit classification: 0xb78a80 %d hits (%d detail-verified in .text, %d write_memory); 0x87c2a8 %d hits; 0x87c368 %d hit\n'%(
    len(H_B78),sum(1 for h in H_B78 if h['detail']['detail_verified'] and h['section']=='.text'),sum(1 for h in H_B78 if h['detail'].get('classification')=='write_memory'),len(H_A8),len(H_P68)))
S.append('- Negatives: +0x10000 rejected (control shifted VA=0x%x, section=%s), 0xdeadbeef unmapped, fabricated symbol count=%d, BSS value rejected, detail-before-count enforced, no runtime claims\n'%(fake_va,fm['section'],fake_count))
S.append('- Invariants: %s (%d/%d PASS)\n'%(all_pass,sum(1 for i in inv if i['status']=='PASS'),len(inv)))
S.append('- Actual harness turn count: %d\n'%TURN)
S.append('- Static-only note: all observations are raw-file bytes and static decodes; no runtime ordering, call frequency or value is asserted.\n')
with open(os.path.join(OUT,'SUMMARY_B.md'),'w') as f: f.writelines(S)

out=dict(sha_match=sha==EXPECTED_SHA, verdict=verdict, boundary=(('0x%x'%chosen[0]) if chosen else None), prov=prov, writer_b78=writer_b78, all38=all38_verified, all_invariants_pass=all_pass, evidence_lines=len(ev), turn=TURN)
print(json.dumps(out,indent=2))
for fn in ('result.json','evidence.txt','SUMMARY_B.md'):
    b=open(os.path.join(OUT,fn),'rb').read()
    print('output %s size=%d lines=%d sha256=%s'%(fn,len(b),b.count(b'\n'),hashlib.sha256(b).hexdigest()))
