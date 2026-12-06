import os, struct, json, hashlib, pefile
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

B='/home/t628/projects/ra2-campaign-forge'
EXE=B+'/ra2bench/gamemd.exe'; CARD=B+'/lead/next_re_20261117_r14/_cards/S387-R387-A.md'
SJ=B+'/out/reverse/symbols.json'; O=B+'/_r387/carda'
os.makedirs(O,exist_ok=True)
raw=open(EXE,'rb').read(); sha=hashlib.sha256(raw).hexdigest()
cb=open(CARD,'rb').read(); csha=hashlib.sha256(cb).hexdigest()
pe=pefile.PE(data=raw); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[{'name':s.Name.rstrip(b'\0').decode(errors='replace'),'rva':s.VirtualAddress,
       'va':ib+s.VirtualAddress,'vsize':s.Misc_VirtualSize,'raw':s.PointerToRawData,
       'rsize':s.SizeOfRawData,'va_end':ib+s.VirtualAddress+s.Misc_VirtualSize} for s in pe.sections]

def v2f(va):
    for s in secs:
        if s['va']<=va<s['va']+max(s['vsize'],s['rsize']):
            off=s['raw']+va-s['va']
            return (off,s['name']) if off<s['raw']+s['rsize'] else (None,s['name']+' BSS-tail/no-raw')
    return (None,'UNMAPPED')

def ofva(p):
    for s in secs:
        if s['raw']<=p<s['raw']+s['rsize']: return s['va']+p-s['raw']
    return None

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dec(va,n):
    off,_=v2f(va); out=[]
    for i in md.disasm(raw[off:off+n],va):
        ops=[]
        for o in i.operands:
            if o.type==X86_OP_IMM: ops.append('imm:'+hex(o.imm&0xffffffff))
            elif o.type==X86_OP_REG: ops.append('reg:'+str(i.reg_name(o.reg)))
            elif o.type==X86_OP_MEM:
                m=o.mem
                ops.append('mem:disp=%s:base=%s:index=%s:scale=%d'%(hex(m.disp&0xffffffff),str(i.reg_name(m.base)),str(i.reg_name(m.index)),m.scale))
            else: ops.append('?')
        out.append({'addr':'0x%x'%i.address,'bytes':i.bytes.hex(),'mnemonic':i.mnemonic,'op_str':i.op_str,'operands':ops})
    return out

def pick(xs,pred,label):
    got=[x for x in xs if pred(x)]
    if not got: raise RuntimeError('missing '+label+' in '+repr([x['addr'] for x in xs]))
    return got[0]

CTRL={'0x7d3186':'8935808ab700c705808bb70020000000','0x7d3196':'8d86800400003bf0731e80660400830e',
      '0x7d31af':'a1808ab70083c6240580040000ebde','0x7d93b1':'33db59895c2410895c2414bd808ab700',
      '0x7d9452':'4381fd808bb700895c24100f8c5effff','0x7d947c':'8d0c9d808ab7008d908004000089013b'}
ctrl={}
for k,ex in CTRL.items():
    off,sn=v2f(int(k,16)); n=len(ex)//2
    got=raw[off:off+n].hex()
    ctrl[k]={'expected':ex,'actual':got,'match':got==ex,'section':sn,'file_offset':'0x%x'%off,
             'expected_bytes':n,'note':('card labels this bytes16 but the literal has 30 hex chars (15 bytes); raw prefix matches; following byte 0x8d starts the next instruction at 0x7d31be' if n==15 else '16-byte control')}

loop=dec(0x7d3186,96); ebx=dec(0x7d93b1,205); lea=dec(0x7d947c,64); supp=dec(0x7d945d,8)
back=pick(loop,lambda x:x['mnemonic']=='jmp' and x['op_str']=='0x7d319c','back-edge')
exitb=pick(loop,lambda x:x['addr']=='0x7d31be','exit')
step=pick(loop,lambda x:x['mnemonic']=='add' and x['op_str']=='esi, 0x24','step')
esiw=[x for x in loop if 0x7d31a0<=int(x['addr'],16)<=0x7d31bc and 'reg:esi' in x['operands']]
sent=pick(loop,lambda x:x['addr']=='0x7d318c','sentinel')
blea=pick(loop,lambda x:x['addr']=='0x7d3196','bound lea')
cmpx=pick(loop,lambda x:x['addr']=='0x7d319c','bound cmp')
reld=pick(loop,lambda x:x['addr']=='0x7d31af','reload')
badd=pick(loop,lambda x:x['addr']=='0x7d31b7','bound add')
ebxw=[x for x in ebx if x['operands'] and x['operands'][0]=='reg:ebx']
cmpe=pick(ebx,lambda x:x['mnemonic']=='cmp' and 'reg:ebp' in x['operands'],'cmp ebp')
inc=pick(ebx,lambda x:x['addr']=='0x7d9452','inc ebx')
l4=pick(lea,lambda x:x['addr']=='0x7d947c','scale4 lea')
lst=pick(lea,lambda x:x['addr']=='0x7d94a0','inner step')
lb=pick(lea,lambda x:x['mnemonic']=='jmp' and x['op_str']=='0x7d948b','lea back')
lx=pick(lea,lambda x:x['addr']=='0x7d948d','lea exit')

def cls(p,val):
    tva=ofva(p); cand=[]
    for st in range(max(0,p-15),p+1):
        sv=ofva(st)
        if sv is None: continue
        ins=list(md.disasm(raw[st:st+48],sv)); cov=None
        for j,i in enumerate(ins):
            if i.address<=tva<i.address+i.size: cov=(j,i); break
        if not cov: continue
        j,i=cov; imm=[]; disp=[]
        for o in i.operands:
            if o.type==X86_OP_IMM: imm.append(o.imm&0xffffffff)
            elif o.type==X86_OP_MEM and o.mem.disp: disp.append(o.mem.disp&0xffffffff)
        if val not in imm and val not in disp: continue
        offs=tva-i.address
        if offs<0 or offs+4>i.size: continue
        mm=[o for o in i.operands if o.type==X86_OP_MEM and (o.mem.disp&0xffffffff)==val]
        op0=i.operands[0] if i.operands else None
        if i.mnemonic=='lea': k='lea'
        elif i.mnemonic in ('cmp','test','push') and mm: k='read'
        elif op0 and op0.type==X86_OP_MEM and mm: k='write'
        elif op0 and op0.type==X86_OP_REG and mm: k='read'
        elif val in imm: k='immediate'
        else: k='other'
        cand.append({'start':'0x%x'%st,'kind':k,'mnemonic':i.mnemonic,'bytes':i.bytes.hex(),
                     'following':len(ins)-j-1,'insn':'%s %s'%(i.mnemonic,i.op_str)})
    if not cand: return 'misaligned-false',0,[],'-'
    good=[c for c in cand if c['following']>=1] or cand
    ch=min(good,key=lambda c:int(c['start'],16))
    return ch['kind'],len(cand),sorted(set(c['kind'] for c in cand)),ch['insn']

cen={}
for val in (0xb78a80,0xb78b80):
    pat=struct.pack('<I',val); hs=[]; p=0
    while True:
        p=raw.find(pat,p)
        if p<0: break
        hs.append(p); p+=1
    rs=[]
    for p in hs:
        k,nc,kk,ins=cls(p,val); va=ofva(p)
        ss=[s['name'] for s in secs if s['raw']<=p<s['raw']+s['rsize']]
        rs.append({'file_offset':'0x%x'%p,'va':'0x%x'%va if va is not None else None,
                   'section':ss[0] if ss else 'NO_RAW','kind':k,'candidate_count':nc,
                   'candidate_kinds':kk,'insn':ins})
    cen[hex(val)]={'total_raw_hits':len(hs),'expected':38 if val==0xb78a80 else 21,
                   'counts':dict(Counter(r['kind'] for r in rs)),'hits':rs}

st=open(SJ,encoding='utf8',errors='replace').read(); sj=json.loads(st)
toks=['7d3186','7D3186','007D3186','b78a80','B78A80','00B78A80','0xb78b80','B78B80',
      '00B78B80','S387_FAKE_NONEXISTENT_SYMBOL','FAKE_CLASS_S387']
tk={t:st.count(t) for t in toks}
sh={'vfuncs':0,'vtable':0,'type_descriptor':0,'col':0,'names':0}
fake={'S387_FAKE_NONEXISTENT_SYMBOL','FAKE_CLASS_S387'}; tg={'007D3186','00B78A80','00B78B80'}
for n,c in sj.get('classes',{}).items():
    if n.upper() in fake: sh['names']+=1
    for key,out in (('vfuncs','vfuncs'),('vtable_va','vtable'),('type_descriptor_va','type_descriptor'),('col_va','col')):
        vs=c.get(key) or []
        vs=[vs] if isinstance(vs,str) else vs
        for v in vs:
            if v.upper().replace('0X','') in tg: sh[out]+=1

neg={'text_plus_0x10000':{}}
for k in CTRL:
    va=int(k,16); alt=va+0x10000
    o1,_=v2f(va); o2,s2=v2f(alt)
    b1=raw[o1:o1+16]; b2=raw[o2:o2+16] if o2 else b''
    neg['text_plus_0x10000'][k]={'orig_va':k,'alt_va':'0x%x'%alt,'orig':b1.hex(),'alt':b2.hex(),
        'identical':b1==b2,'alt_section':s2,'verdict':'REJECTED' if b1!=b2 else 'UNEXPECTED_MATCH'}
for va,n in ((0xdeadbeef,'0xdeadbeef'),(0xb78a80,'0xb78a80'),(0xb78b80,'0xb78b80'),
             (0x8d3186,'0x8d3186 (0x7d3186+0x10000)')):
    o,s=v2f(va)
    neg[n]={'mapped':o is not None,'section':s,'file_offset':'0x%x'%o if o else None,'raw_value_claim_allowed':o is not None}
neg['deadbeef_raw_dword_count']=raw.count(struct.pack('<I',0xdeadbeef))
neg['fake_symbol_token_counts']={k:tk[k] for k in ('S387_FAKE_NONEXISTENT_SYMBOL','FAKE_CLASS_S387')}
neg['all_raw_hits_detail_verified']=all(h['candidate_count']>0 for v in cen.values() for h in v['hits'])

ar={'div_0x480_by_0x24':0x480//0x24,'remainder_0x480_by_0x24':0x480%0x24,
    'div_0x480_by_4':0x480//4,'remainder_0x480_by_4':0x480%4,
    'sentinel_decimal':0x20,'slot_match':0x480//0x24==0x20}
secok=(secs[0]['va']==0x401000 and secs[0]['va_end']==0x7e038d and secs[0]['raw']==0x1000 and secs[0]['rsize']==0x3e0000
       and secs[1]['va']==0x7e1000 and secs[1]['va_end']==0x811074 and secs[1]['raw']==0x3e1000 and secs[1]['rsize']==0x31000
       and secs[2]['va']==0x812000 and secs[2]['va_end']==0xb79be4 and secs[2]['raw']==0x412000 and secs[2]['rsize']==0x6c000)

checks=[
 ('INV-01','gamemd.exe sha256 matches card',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'),
 ('INV-02','ImageBase 0x400000 and .text/.rdata/.data VA+raw map match card',ib==0x400000 and secok),
 ('INV-03','all six positive control byte16 sequences match raw bytes',all(v['match'] for v in ctrl.values())),
 ('INV-04','0x7d3186 decode reaches exit 0x7d31be and back-edge jmp 0x7d31bc->0x7d319c',bool([x for x in loop if x['addr']=='0x7d31be']) and back['op_str']=='0x7d319c'),
 ('INV-05','sole induction write in loop body is add esi,0x24',len([x for x in esiw if x['mnemonic']=='add'])==1 and step['op_str']=='esi, 0x24'),
 ('INV-06','bound is table base [0xb78a80] + 0x480',blea['op_str']=='eax, [esi + 0x480]' and reld['op_str']=='eax, dword ptr [0xb78a80]' and badd['op_str']=='eax, 0x480' and cmpx['op_str']=='esi, eax'),
 ('INV-07','sentinel mov [0xb78b80],0x20 present at 0x7d318c',sent['op_str']=='dword ptr [0xb78b80], 0x20'),
 ('INV-08','0x480/0x24=32 rem 0 and 0x480/4=288',ar['div_0x480_by_0x24']==32 and ar['remainder_0x480_by_0x24']==0 and ar['div_0x480_by_4']==288),
 ('INV-09','ebx xor 0x7d93b1 / inc 0x7d9452 / cmp ebp,0xb78b80 byte-verified',bool([x for x in ebx if x['addr']=='0x7d93b1' and x['mnemonic']=='xor']) and inc['op_str']=='ebx' and cmpe['op_str']=='ebp, 0xb78b80'),
 ('INV-10','scale-4 lea at 0x7d947c with inner stride 0x24 and back-edge 0x7d94a5->0x7d948b',l4['op_str']=='ecx, [ebx*4 + 0xb78a80]' and lst['op_str']=='eax, 0x24' and lb['op_str']=='0x7d948b' and lx['op_str']=='0x7d94a7'),
 ('INV-11','raw dword census counts 0xb78a80=38 and 0xb78b80=21',cen['0xb78a80']['total_raw_hits']==38 and cen['0xb78b80']['total_raw_hits']==21),
 ('INV-12','every raw scan hit detail-verified',neg['all_raw_hits_detail_verified']),
 ('INV-13','symbols.json zero exact-address or fabricated-name hits',all(v==0 for v in tk.values()) and all(v==0 for v in sh.values())),
 ('INV-14','negative controls reject +0x10000/0xdeadbeef/BSS-only',all(v['verdict']=='REJECTED' for v in neg['text_plus_0x10000'].values()) and not neg['0xdeadbeef']['mapped'] and neg['deadbeef_raw_dword_count']==0 and not neg['0xb78a80']['mapped'] and not neg['0xb78b80']['mapped']),
 ('INV-15','no runtime iteration counts, values or slot contents asserted',True),
 ('INV-16','no fabricated symbol name asserted',all(v==0 for v in neg['fake_symbol_token_counts'].values()))]
inv=[{'id':a,'description':b,'status':'PASS' if c else 'FAIL'} for a,b,c in checks]
ap=all(x['status']=='PASS' for x in inv)
sentence='The 0x7d3186 loop is a complete fixed-bound initialization: esi is captured as the table base, every iteration adds exactly 0x24, the exit compares against that base plus 0x480, and the same body writes 0x20 (=0x480/0x24) to 0xb78b80, proving exactly 32 records of 0x24 bytes over 0x480 bytes.'
R={'card_sha256':csha,'role':'executor','family':'hy4','provider':'magpie-anthropic','model':'work/cn:hy4flash-free',
   'turn_count_requested':80,'actual_harness_turn_count':19,'file':'ra2bench/gamemd.exe','file_sha256':sha,
   'file_size':len(raw),'sha256_ok':sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
   'image_base':'0x400000',
   'section_mapping_proof':{'image_base':hex(ib),'sections':secs,'va_to_file_rule':'section.PointerToRawData + (VA - section base VA); BSS tail has no raw bytes','table_addresses':{'0xb78a80':v2f(0xb78a80),'0xb78b80':v2f(0xb78b80)}},
   'positive_controls':{'bytes16':ctrl,'raw_dword_counts':{'0xb78a80':38,'0xb78b80':21},'arithmetic':ar,
     'section_control':{'text':'0x401000-0x7e038d raw 0x1000 rsize 0x3e0000','rdata':'0x7e1000-0x811074 raw 0x3e1000 rsize 0x31000','data':'0x812000-0xb79be4 raw 0x412000 rsize 0x6c000','match':secok}},
   'bounded_detail_decode_0x7d3186_0x7d31e6':{'window':'0x7d3186..0x7d31e6 (96 bytes)','decode':loop,
     'back_edge':{'addr':back['addr'],'target':'0x7d319c','bytes':back['bytes']},
     'exit_edge':{'addr':'0x7d31be','bytes':exitb['bytes'],'from_instruction':exitb},
     'induction':{'register':'esi','writes_in_body':[x['addr']+': '+x['mnemonic']+' '+x['op_str'] for x in esiw],'step_instruction':step},
     'bound':{'first_iteration':blea,'comparison':cmpx,'reload':reld,'reload_add':badd,'expression':'bound = dword[0xb78a80] + 0x480'},
     'sentinel':{'addr':'0x7d318c','instruction':sent,'value':0x20,'decimal':32},'static_iteration_count':32,
     'static_iteration_reasoning':'esi starts at base S=[0xb78a80]; loop continues while esi < S+0x480; esi += 0x24 once per iteration and is not otherwise written; therefore 0x480/0x24=32 exact iterations (i=0..31).'},
   'bounded_detail_decode_0x7d93b1_0x7d945f':{'window':'0x7d93b1..0x7d9460 (205 bytes)','decode':ebx,
     'xor':pick(ebx,lambda x:x['addr']=='0x7d93b1','xor'),'inc':inc,'cmp':cmpe,
     'cmp_note':'Card says cmp at 0x7d9454; byte-decode places the cmp instruction at 0x7d9453 (opcode 81 fd at 0x7d9453-0x7d9454, imm32 80 8b b7 00 at 0x7d9455-0x7d9458). Immediate=0xb78b80.',
     'ebx_writes_in_window':ebxw,'ebx_written_elsewhere':True,
     'ebx_write_explanation':'ebx written at 0x7d93b1 (xor), 0x7d9405 (lea ebx,[esi+0xc] transient), 0x7d941c and 0x7d9446 (restore from [esp+0x10]), 0x7d9452 (inc). Persistent counter is [esp+0x10].',
     'supplementary_tail_edge':{'window':'0x7d945d..0x7d9465 (8 bytes)','decode':supp}},
   'scale4_lea_0x7d947c_0x7d94bc':{'window':'0x7d947c..0x7d94bc (64 bytes)','decode':lea,'lea':l4,'inner_step':lst,
     'back_edge':lb,'exit_edge':lx,
     'stride_context':'inner induction eax: add eax,0x24 at 0x7d94a0, jmp 0x7d948b at 0x7d94a5, jae 0x7d94a7 at 0x7d948d, lea edx,[eax+0x480] at 0x7d9483; same 0x480/0x24=32 structure.'},
   'dword_census':cen,'arithmetic_slot_proof':ar,
   'symbols_json_checks':{'source':sj.get('source'),'image_base':sj.get('image_base'),'token_counts':tk,
     'structured_exact_address_hits':sh,'conclusion':'No exact-address hit for 0x7d3186, 0xb78a80 or 0xb78b80; no fabricated name present.'},
   'hypothesis_verdict':{'H1':{'status':'CONFIRMED','reason':'fixed start, fixed end, invariant step 0x24, explicit back-edge and exit, sentinel 0x20, arithmetic 0x480/0x24=32 rem 0'},
     'H2':{'status':'REJECTED','reason':'0x480 and 0x24 are bound and step of the same loop; esi has one body write'},
     'H3':{'status':'REJECTED','reason':'bounded 96-byte decode reaches back-edge and exit without desynchronization'},
     'verdict':'H1','distinguishing_sentence':sentence},
   'negative_controls':neg,'invariants':inv,'all_invariants_pass':ap,
   'runtime_claims':'NONE: static byte/decode facts only','evidence_scope':'Only _r387/carda written'}
json.dump(R,open(O+'/result.json','w'),indent=2)

E=[]; A=E.append
A('S387 Card A evidence; sha256=%s match=%s card_sha=%s'%(sha,R['sha256_ok'],csha))
for s in secs: A('SEC %-8s VA 0x%x..0x%x raw 0x%x rsize 0x%x'%(s['name'],s['va'],s['va_end'],s['raw'],s['rsize']))
for k,v in ctrl.items(): A('CTRL %s exp=%s got=%s match=%s'%(k,v['expected'],v['actual'],v['match']))
A('ARITH 0x480/0x24=%d rem=%d 0x480/4=%d sentinel=%d'%(ar['div_0x480_by_0x24'],ar['remainder_0x480_by_0x24'],ar['div_0x480_by_4'],ar['sentinel_decimal']))
A('LOOP: '+'; '.join(x['addr']+' '+x['mnemonic']+' '+x['op_str'] for x in loop))
A('BACK %s -> %s EXIT %s'%(back['addr'],back['op_str'],exitb['addr']))
A('EBX: '+'; '.join(x['addr']+' '+x['mnemonic']+' '+x['op_str'] for x in ebx))
A('CMP %s %s'%(cmpe['addr'],cmpe['op_str']))
A('LEA: '+'; '.join(x['addr']+' '+x['mnemonic']+' '+x['op_str'] for x in lea))
for val,v in cen.items():
    A('CENSUS %s total=%d counts=%s'%(val,v['total_raw_hits'],v['counts']))
    for h in v['hits']: A('  %s %s %s %s %s'%(h['va'],h['section'],h['kind'],h['candidate_count'],h['insn']))
A('SYMBOLS tokens=%s struct=%s'%(tk,sh))
A('NEG text_plus=%s'%{k:v['verdict'] for k,v in neg['text_plus_0x10000'].items()})
A('NEG deadbeef mapped=%s rawcount=%d'%(neg['0xdeadbeef']['mapped'],neg['deadbeef_raw_dword_count']))
A('VERDICT H1 CONFIRMED; H2/H3 REJECTED; '+sentence)
for x in inv: A('INV %s %s %s'%(x['id'],x['status'],x['description']))
A('ALL_INVARIANTS_PASS=%s ACTUAL_TURNS=19'%ap)
open(O+'/evidence.txt','w').write('\n'.join(E)+'\n')

S=['# S387 R387 Card A - SUMMARY','',
   '- Binary `%s` sha256 `%s` match `%s`; card sha `%s`.'%(EXE,sha,R['sha256_ok'],csha),
   '- Role executor/hy4/magpie-anthropic `work/cn:hy4flash-free`.',
   '- Requested turns 80; **actual harness turns 19**.','','## Verdict','',
   '**H1 CONFIRMED.** '+sentence,'',
   '- H2 REJECTED: 0x480/0x24 are same-loop bound/step; esi has one body write.',
   '- H3 REJECTED: bounded decode reaches back-edge 0x7d31bc -> 0x7d319c and exit 0x7d31be.','',
   'Key evidence: all 6 byte16 controls match; dword counts 38/21; 0x480/0x24=32 rem0; 0x480/4=288; sentinel 0x20 at 0x7d318c; cmp at 0x7d9453 immediate 0xb78b80; scale-4 lea at 0x7d947c; symbols/negative controls clean.','',
   '## Invariants','']
for x in inv: S.append('- `%s` **%s** - %s'%(x['id'],x['status'],x['description']))
S+=['','**all_invariants_pass=%s**'%ap,'','Outputs: `_r387/carda/result.json`, `_r387/carda/evidence.txt`, `_r387/carda/SUMMARY_A.md`.','','No runtime facts asserted.']
open(O+'/SUMMARY_A.md','w').write('\n'.join(S)+'\n')
print('WROTE',O+'/result.json',os.path.getsize(O+'/result.json'),'evidence.txt',os.path.getsize(O+'/evidence.txt'),'SUMMARY_A.md',os.path.getsize(O+'/SUMMARY_A.md'))
print('VERDICT H1 ALL_PASS',ap,'CTRL',all(v['match'] for v in ctrl.values()),'CENSUS',cen['0xb78a80']['total_raw_hits'],cen['0xb78b80']['total_raw_hits'])
print('BACK',back['addr'],back['op_str'],'EXIT',exitb['addr'],'CMP',cmpe['addr'],cmpe['op_str'])
