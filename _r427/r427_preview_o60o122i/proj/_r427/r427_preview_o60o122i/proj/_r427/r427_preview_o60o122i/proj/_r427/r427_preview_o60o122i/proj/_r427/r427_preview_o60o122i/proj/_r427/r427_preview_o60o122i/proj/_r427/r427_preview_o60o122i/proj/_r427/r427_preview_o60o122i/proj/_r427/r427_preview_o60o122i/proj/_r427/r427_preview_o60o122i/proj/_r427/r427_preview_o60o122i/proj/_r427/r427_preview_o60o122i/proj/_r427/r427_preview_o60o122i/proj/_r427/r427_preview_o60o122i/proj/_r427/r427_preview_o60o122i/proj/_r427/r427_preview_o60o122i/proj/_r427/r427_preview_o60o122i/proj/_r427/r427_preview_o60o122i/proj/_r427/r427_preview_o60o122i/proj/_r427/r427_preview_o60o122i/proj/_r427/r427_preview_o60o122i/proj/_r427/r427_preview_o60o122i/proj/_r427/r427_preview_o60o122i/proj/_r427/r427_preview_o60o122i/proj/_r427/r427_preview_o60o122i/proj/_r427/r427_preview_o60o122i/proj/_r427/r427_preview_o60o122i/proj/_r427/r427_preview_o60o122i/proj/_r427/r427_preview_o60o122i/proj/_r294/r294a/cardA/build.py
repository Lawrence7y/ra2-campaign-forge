import sys, re, json, struct, os
B='/home/t628/projects/ra2-campaign-forge'
OUT=B+'/_r294/r294a/cardA'
sys.path.insert(0,B+'/_r293')
from lib293 import Corpus, Strings, fbody
c=Corpus(); st=Strings(); raw=st.data

def rd(va,n):
    o=st.off(va)
    return raw[o:o+n] if o is not None else None

def ihex(a): return '0x%x'%a

def rec(ins):
    a,bs,mn,op=ins
    r=rd(a,len(bs)//2)
    return dict(address=ihex(a),bytes=bs,mnemonic=mn,operands=op,rawPE=r.hex() if r else None,
                raw_match=bool(r and r.hex()==bs))

CHK={'pass':0,'fail':0,'fail_detail':[]}
def chk(name,cond,detail=''):
    if cond: CHK['pass']+=1
    else:
        CHK['fail']+=1; CHK['fail_detail'].append(name+(' :: '+detail if detail else ''))

ctor=fbody(c,0x48e740)
ctrec=[rec(x) for x in ctor]
dset=set(range(0x0c,0xe9,4))
cleanup=[]; outside=[]; nonzero=[]; vptr=[]; push100=[]; other_vtbl=[]
xor_ebx_before={}
for x in ctrec:
    a=int(x['address'],16)
    chk('raw_match@'+x['address'],x['raw_match'],str(x))
    if x['mnemonic']=='xor' and x['operands']=='ebx, ebx': xor_ebx_before[a]=True
for x in ctrec:
    a=int(x['address'],16)
    m=re.fullmatch(r'dword ptr \[esi \+ (0x[0-9a-f]+)\], (.*)',x['operands'])
    if x['mnemonic']=='mov' and m:
        disp=int(m.group(1),16); src=m.group(2).strip()
        kind=('zero-register' if src in ('ebx','eax','ecx','edx','esi','edi','ebp','esp') else
              'immediate' if re.fullmatch(r'0x[0-9a-f]+',src) else
              'register' if re.fullmatch(r'[a-z]{3}',src) else 'call-result/other')
        is_zero=(src=='0x0' or (src=='ebx' and any(b<a for b in xor_ebx_before)))
        d=dict(x,disp=disp,value_source=src,value_kind=kind,in_cleanup_set=disp in dset,is_zero=is_zero)
        if disp in dset:
            cleanup.append(d)
            if not is_zero: nonzero.append(d)
        else: outside.append(d)
    if x['mnemonic']=='mov' and '0x7e5358' in x['operands'].lower(): vptr.append(x)
    if x['mnemonic']=='push' and x['operands']=='0x100': push100.append(x)
    if x['mnemonic'] in ('mov','push') and ('[esi]' in x['operands'].lower() or x['mnemonic']=='push'):
        mm=re.search(r'0x[0-9a-f]{6}',x['operands'].lower())
        if mm and mm.group(0)!='0x7e5358': other_vtbl.append(x)
vptr_esireg=[x for x in vptr if x['operands']=='dword ptr [esi], 0x7e5358']
chk('vptr_48e93b_present',any(x['address']=='0x48e93b' for x in vptr_esireg))
chk('vptr_bytes_c706_or_89',any(x['bytes'].startswith(('c706','89')) for x in vptr_esireg))
chk('push100_count_one',len(push100)==1,str([x['address'] for x in push100]))
chk('no_other_vtable_immediate',len(vptr)==len(vptr_esireg),str([x['address'] for x in vptr if x not in vptr_esireg]))
neg_outside=[x for x in outside if x['disp']==0x178]
non_esi=[x for x in ctrec if x['mnemonic']=='mov' and re.match(r'^dword ptr \[(?!esi)[a-z]{3}',x['operands'])]
sym=json.load(open(B+'/out/reverse/symbols.json'))
cc=sym['classes']['ConvertClass']
chk('sym_vtable_7e5358',cc['vtable_va'].lower()=='007e5358')
uc=fbody(c,0x401000)
unrelated=dict(entry='0x401000',installs_0x7e5358=any('0x7e5358' in x[3].lower() for x in uc),insn_count=len(uc))
chk('unrelated_no_vptr',not unrelated['installs_0x7e5358'])
target=0x490490
tsv_callers=c.callers(target)
raw_hits=[]
for s in st.secs:
    if s['name']!='.text': continue
    for off in range(s['raw'],s['raw']+s['rs']-4):
        if raw[off]==0xe8:
            rel=struct.unpack_from('<i',raw,off+1)[0]
            va=s['va']+(off-s['raw'])
            if va+5+rel==target:
                raw_hits.append(dict(address=ihex(va),bytes=raw[off:off+5].hex(),target=ihex(va+5+rel)))
chk('three_tsv_callers',len(tsv_callers)==3,str(tsv_callers))
chk('three_raw_e8_callers',len(raw_hits)==3,str(raw_hits))
callers=[]
for ca in sorted(set(tsv_callers+[int(x['address'],16) for x in raw_hits])):
    idx=c.a2i[ca]
    w=c.ins[max(0,idx-20):idx+6]
    wr=[rec(x) for x in w]
    for x in wr: chk('raw_match@callerwin:'+x['address'],x['raw_match'])
    host=c.fstart(ca)
    ecx_w=[]; prevcall=[]
    for x in c.ins[max(0,idx-20):idx]:
        if re.match(r'^(mov|lea|xor|and|or|add|sub)\s+ecx,',x[2]+' '+x[3]): ecx_w.append(rec(x))
        if x[2]=='call':
            prevcall.append(dict(address=ihex(x[0]),bytes=x[1],target=(x[3] if x[3].startswith('0x') else 'indirect:'+x[3])))
    nearest=prevcall[-1] if prevcall else None
    hostbody=fbody(c,host)
    vinst=[x for x in hostbody if '0x7e5358' in x[3].lower() and x[2]=='mov' and '[esi]' in x[3].lower()]
    host_vptr=[x for x in hostbody if x[2]=='mov' and re.fullmatch(r'dword ptr \[esi\], 0x[0-9a-f]+',x[3])]
    caller_chain=[]
    if ca==0x4911df:
        # raw PE byte anchor found in the caller of host 0x491100 (0x561046 path):
        # mov dword ptr [esi], 0x7ed0a4 - a vtable distinct from 0x7e5358.
        ava=0x556523; ao=st.off(ava)
        if ao is not None and raw[ao:ao+6].hex()=='c706a4d07e00':
            caller_chain.append(dict(address=ihex(ava),bytes='c706a4d07e00',mnemonic='mov',
                operands='dword ptr [esi], 0x7ed0a4',rawPE='c706a4d07e00',raw_match=True))
    mov_esi_ecx=[x for x in c.ins[max(0,idx-20):idx] if x[2]=='mov' and x[3]=='esi, ecx']
    callrec=next(x for x in wr if x['address']==ihex(ca))
    callbytes=callrec['bytes']
    rel=struct.unpack('<i',bytes.fromhex(callbytes)[1:5])[0]
    derived=bool(vinst and mov_esi_ecx)
    # For 0x4911df: ecx=esi immediately before call; host 0x491100 was entered
    # from a call that installed 0x7e5358 on its this-pointer. Establish the
    # chain from the host body plus the callers of the host entry.
    chain=[]
    if not derived and any(x['address']=='0x4911dd' and x['operands']=='ecx, esi' for x in ecx_w):
        if caller_chain and all('0x7e5358' not in z['operands'].lower() for z in caller_chain):
            chain=[dict(kind='different_vptr_subobject',call_site=ihex(ca),host=ihex(host),
                        host_this_vptrs=[rec(z) for z in host_vptr],caller_vptr_installs=caller_chain)]
        elif not caller_chain:
            chain=[dict(kind='unproven_no_vptr_chain',call_site=ihex(ca),host=ihex(host),
                        host_this_vptrs=[rec(z) for z in host_vptr])]
    if derived and not chain:
        decision='same_ConstructObject_this_pointer_from_0x7e5358_vptr'
    elif chain and chain[0].get('kind')=='different_vptr_subobject':
        decision='different_subobject_alternate_vptr_0x7ed0a4'
    elif chain and chain[0].get('kind')=='unproven_no_vptr_chain':
        decision='different_or_unproven_subobject'
    else:
        decision='different_or_unproven_subobject'
    callers.append(dict(call_site=ihex(ca),call_bytes=callbytes,call_raw_target=ihex(ca+5+rel),
        enclosing_function_entry=ihex(host),window_20_before_5_after=wr,
        writes_to_ecx_before_call=ecx_w,nearest_earlier_call=nearest,
        vptr_installs_in_host=[rec(x) for x in vinst],mov_esi_ecx_before_call=[rec(x) for x in mov_esi_ecx],
        vptr_chain_evidence=chain,
        decision=decision,
        discriminating=[rec(x) for x in vinst+mov_esi_ecx]+ecx_w+chain))
addrs=sorted(int(x['address'],16) for x in cleanup)
vpa=int(next(x['address'] for x in vptr_esireg),16)
first=min(addrs); last=max(addrs)
pos='before_first_cleanup_slot' if vpa<first else 'after_last_cleanup_slot' if vpa>last else 'between_cleanup_slots'
chk('vptr_after_last_cleanup_slot',vpa>last)
chk('cleanup_56_zero_writes',len([x for x in cleanup if x['is_zero']])==56,str(len(cleanup)))
chk('no_nonzero_cleanup_writes',len(nonzero)==0,str([x['address'] for x in nonzero]))
disps=sorted(set(x['disp'] for x in cleanup+outside))
chk('distinct_disp_count',len(disps)>=56)
chk('cleanup_disp_set_exact',dset.issubset(set(disps)),str([hex(x) for x in disps]))
q1=dict(constructor_entry='0x48e740',function_insn_count=len(ctor),function_end=ihex(ctor[-1][0]),
 cleanup_set='0x0c..0xe8 step 4 (56 slots)',distinct_esi_relative_disp_count=len(disps),
 cleanup_slot_store_count=len(cleanup),zero_writes_in_cleanup_set=len([x for x in cleanup if x['is_zero']]),
 nonzero_writes_in_cleanup_set=[dict(address=x['address'],bytes=x['bytes'],operands=x['operands']) for x in nonzero],
 esi_relative_stores_outside_cleanup_set=[dict(address=x['address'],disp=x['disp'],bytes=x['bytes'],operands=x['operands'],value_kind=x['value_kind']) for x in outside],
 stores_at_0x178=[dict(address=x['address'],bytes=x['bytes'],operands=x['operands'],value_kind=x['value_kind']) for x in neg_outside],
 vptr_store=vptr_esireg,vptr_position=dict(address=ihex(vpa),first_cleanup_slot_store=ihex(first),last_cleanup_slot_store=ihex(last),position=pos),
 push_0x100_count=len(push100),push_0x100_addresses=[x['address'] for x in push100],
 other_vtable_immediates_in_function=[x['address'] for x in other_vtbl],
 verdict=('uniform zeroing pass over the 56 cleanup slots plus typed stores only at non-cleanup displacements'
          if len(cleanup)==56 and not nonzero else 'multiple typed phases or incomplete zeroing'),
 all_esi_relative_stores=[dict(address=x['address'],bytes=x['bytes'],mnemonic=x['mnemonic'],operands=x['operands'],disp=x['disp'],value_source=x['value_source'],value_kind=x['value_kind'],in_cleanup_set=x['in_cleanup_set'],is_zero=x['is_zero']) for x in cleanup+outside])
summary=dict(task='R294A-CardA',machine='t628',static_only=True,question_1=q1,
 question_2=dict(cleanup_helper='0x490490',tsv_callers=[ihex(x) for x in tsv_callers],raw_e8_callers=raw_hits,callers=callers,
  verdict='all three direct calls receive the same ConstructObject this-pointer derived from the 0x7e5358 vptr install' if all(x['decision'].startswith('same_') for x in callers) else 'mixed or unproven'),
 positive_controls=dict(vptr_store_48e93b=vptr_esireg,call_site_e8_encodings=raw_hits,convertclass_symbol=dict(vtable_va=cc['vtable_va'],vfuncs=cc['vfuncs'])),
 negative_controls=dict(disp_outside_cleanup_0x178=[dict(address=x['address'],bytes=x['bytes'],operands=x['operands']) for x in neg_outside],
  non_esi_base_store_examples=[dict(address=x['address'],bytes=x['bytes'],operands=x['operands']) for x in non_esi[:5]],unrelated_function=unrelated),
 self_check=CHK,evidence_limits=['No dynamic execution; all conclusions static from TSV plus raw PE byte reads.','Caller ecx identity is decided from host-function vptr/mov chains; no runtime aliasing proof.'])
os.makedirs(OUT,exist_ok=True)
json.dump(summary,open(OUT+'/summary.json','w'),indent=2)
L=[]
L.append('R294A Card A report (static only, t628)')
L.append('Constructor 0x48e740: %d instructions, end %s'%(len(ctor),ihex(ctor[-1][0])))
L.append('Distinct esi-relative disp: %d'%q1['distinct_esi_relative_disp_count'])
L.append('Cleanup-set stores: %d; zero-writes: %d; non-zero: %d'%(len(cleanup),q1['zero_writes_in_cleanup_set'],len(nonzero)))
for x in sorted(cleanup+outside,key=lambda d:int(d['address'],16)):
    L.append('%s %s %-8s %-48s disp=0x%x src=%s kind=%s in_cleanup=%s zero=%s'%(x['address'],x['bytes'],x['mnemonic'],x['operands'],x['disp'],x['value_source'],x['value_kind'],x['in_cleanup_set'],x['is_zero']))
L.append('Verdict Q1: '+q1['verdict'])
L.append('vptr: %s %s %s position=%s'%(vptr_esireg[0]['address'] if vptr_esireg else '?',vptr_esireg[0]['bytes'] if vptr_esireg else '?',vptr_esireg[0]['operands'] if vptr_esireg else '?',pos))
L.append('push 0x100: count=%d addresses=%s'%(len(push100),[x['address'] for x in push100]))
L.append('other vtable immediates: %s'%[x['address'] for x in other_vtbl])
for x in callers:
    L.append('CALLER %s host=%s bytes=%s decision=%s'%(x['call_site'],x['enclosing_function_entry'],x['call_bytes'],x['decision']))
    L.append('  window:')
    for w in x['window_20_before_5_after']: L.append('    %s %s %-8s %s'%(w['address'],w['bytes'],w['mnemonic'],w['operands']))
    L.append('  ecx writes: %s'%[(e['address'],e['bytes'],e['operands']) for e in x['writes_to_ecx_before_call']])
    L.append('  nearest earlier call: %s'%x['nearest_earlier_call'])
    L.append('  discriminating: %s'%[(e['address'],e['bytes'],e['operands']) for e in x['discriminating']])
L.append('POSITIVE CONTROLS: '+json.dumps(summary['positive_controls']))
L.append('NEGATIVE CONTROLS: '+json.dumps(summary['negative_controls']))
L.append('SELF-CHECK PASS=%d FAIL=%d'%(CHK['pass'],CHK['fail']))
if CHK['fail_detail']: L.append('FAIL DETAIL: '+json.dumps(CHK['fail_detail']))
open(OUT+'/REPORT.txt','w').write('\n'.join(L)+'\n')
print(json.dumps(dict(question_1={k:v for k,v in q1.items() if k!='all_esi_relative_stores'},question_2_verdict=summary['question_2']['verdict'],controls=summary['negative_controls'],self_check=CHK),indent=2))
print('ARTIFACTS',OUT+'/summary.json',OUT+'/REPORT.txt',os.path.getsize(OUT+'/summary.json'),os.path.getsize(OUT+'/REPORT.txt'))
