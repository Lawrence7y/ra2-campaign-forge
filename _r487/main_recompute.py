import hashlib,json,re,struct,sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
BASE=Path('/home/t628/projects/ra2-campaign-forge')
EXE=BASE/'ra2bench/gamemd.exe'
OUT=BASE/'_r487'
blob=EXE.read_bytes()
checks=[]
def chk(name,cond,detail=''):
    ok=bool(cond); checks.append((name,ok,detail)); print(('PASS' if ok else 'FAIL'),name,detail)
def hx(v): return '0x%x'%v
pe=pefile.PE(str(EXE))
secs=[]
for s in pe.sections:
    secs.append({'name':s.Name.rstrip(b'\0').decode('ascii','replace'),'va':pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress,'vsize':s.Misc_VirtualSize,'raw_ptr':s.PointerToRawData,'rsize':s.SizeOfRawData})
text=next(s for s in secs if s['name']=='.text')
def v2o(va):
    for s in secs:
        if s['va']<=va<s['va']+s['rsize']: return s['raw_ptr']+va-s['va']
    raise KeyError(hex(va))
def u32(va): return struct.unpack_from('<I',blob,v2o(va))[0]
def bytesva(va,n): return blob[v2o(va):v2o(va)+n]
chk('exe_sha',hashlib.sha256(blob).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','')
chk('image_base',pe.OPTIONAL_HEADER.ImageBase==0x400000,'')
chk('section_count',len(secs)==len(pe.sections),str(len(secs)))
chk('text_va',text['va']==0x401000,hx(text['va']))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
ins=list(md.disasm(bytesva(0x4d28d0,0x80),0x4d28d0))
first=[]
for i in ins:
    first.append(i)
    if i.mnemonic=='ret': break
body=[(hx(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in first]
chk('target_body_size',len(first)==18 and first[-1].address==0x4d2904,str(len(first)))
chk('target_ret4',first[-1].bytes.hex()=='c20400',first[-1].op_str)
srcs=[i for i in first if i.mnemonic=='mov' and re.search(r'\[ecx \+ 0x34\]',i.op_str)]
dst=[i for i in first if i.mnemonic=='mov' and re.search(r'\[ecx \+ 0x38\]',i.op_str)]
chk('target_read_34_38',len(srcs)==1 and len(dst)==1,'%s %s'%(srcs[0].address if srcs else '-',dst[0].address if dst else '-'))
for disp in (0,4,8,0xc):
    pat='[ecx + 0x%x]'%disp if disp else '[ecx]'
    n=sum(1 for i in first if pat in i.op_str)
    chk('target_no_slot_%x'%disp,n==0,str(n))
tabA=[u32(0x7e8b38+4*i) for i in range(25)]
tabB=[u32(0x7e8b1c+4*i) for i in range(6)]
allt=tabA+tabB
chk('tableA_25',len(tabA)==25 and tabA[24]==0x4d28d0,hx(tabA[24]))
chk('tableB_6',len(tabB)==6,str(len(tabB)))
chk('all_targets_text',all(text['va']<=v<text['va']+text['rsize'] for v in allt),'')
chk('targets_unique',len(set(allt))==31,str(len(set(allt))))
chk('thunk_0_2',all(bytesva(v,6).hex()=='836c240404e9' for v in (0x4105e0,0x4105f0,0x410600)),'836c240404e9')
chk('qi_prefix',bytesva(0x410260,8).hex()=='8b44240c5385c075','')
chk('addref_release_stubs',bytesva(0x410300,7).hex()=='b801000000c204' and bytesva(0x410310,7).hex()=='b801000000c204','')
A=json.loads((OUT/'cardA/evidence.json').read_text(encoding='utf-8'))
B=json.loads((OUT/'cardB/evidence.json').read_text(encoding='utf-8'))
chk('A_self_tests',A['self_test_pass']==A['self_test_total']==16,'%d/%d'%(A['self_test_pass'],A['self_test_total']))
chk('B_self_tests',sum(1 for t in B['self_tests'] if t['pass'])==len(B['self_tests'])==188,'%d/%d'%(sum(1 for t in B['self_tests'] if t['pass']),len(B['self_tests'])))
chk('A_exe_sha',A['meta']['exe_sha256']==hashlib.sha256(blob).hexdigest(),'')
chk('B_exe_sha',B['pe']['sha256']==hashlib.sha256(blob).hexdigest(),'')
for side,e in [('A',A),('B',B)]:
    s=(OUT/('card'+side)/'summary.md').read_text(encoding='utf-8')
    chk(side+'_summary_no_backticks','`' not in s,str(s.count('`')))
CH=0x10000
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
scan_ins=0; direct=0; ind60=0; chunks=0; cov=0
call60=[]
for ci in range((text['rsize']+CH-1)//CH):
    off=text['raw_ptr']+ci*CH; data=blob[off:off+CH]; start=text['va']+ci*CH
    chunks+=1; cov+=len(data)
    for (addr,size,mn,ops) in mdl.disasm_lite(data,start):
        scan_ins+=1
        if mn=='call' and ops.strip().lstrip('0x')=='%x'%0x4d28d0: direct+=1
        m=re.fullmatch(r'dword ptr \[(\w+) \+ 0x60\]',ops.strip())
        if mn=='call' and m:
            ind60+=1; call60.append((addr,m.group(1)))
chk('A_chunk_cap',all(len(blob[text['raw_ptr']+i*CH:text['raw_ptr']+(i+1)*CH])<=CH for i in range(chunks)),str(chunks))
chk('A_coverage',cov==text['rsize'],'%d/%d'%(cov,text['rsize']))
chk('A_instruction_count',scan_ins==A['text_scan']['instruction_count'],str(scan_ins))
chk('A_direct_e8_zero',direct==0 and len(A['text_scan']['direct_e8_to_target'])==0,str(direct))
chk('A_indirect60_count',ind60==A['text_scan']['indirect_call_60_total'],str(ind60))
chk('A_installer_dispatch_present',(0x4d266e,'edx') in call60,'')
chk('A_raw_dword_one',blob.count(struct.pack('<I',0x4d28d0))==A['raw_and_lite_references']['raw_dword_target_count']==1,str(blob.count(struct.pack('<I',0x4d28d0))))
for c,bv in [('0x7e8b38',0x7e8b38),('0x7e8b1c',0x7e8b1c)]:
    raw=blob.count(struct.pack('<I',bv))
    chk('B_raw_'+c,raw==B['linear_scan']['raw_dword_occurrence_count_all_sections'][c],str(raw))
for va in B['installers']:
    v=int(va,16); w=B['installers'][va]['pointer_writes']
    vals=[int(x['constant'],16) for x in w]
    chk('B_installer_'+va[2:],len(w)==4 and vals==[0x7e8b38,0x7e8b1c,0x7e8b14,0x7e8b0c],','.join(hx(x) for x in vals))
chk('B_eight_installers',len(B['installers'])==8,str(len(B['installers'])))
chk('B_edi_installers',sorted(k for k,vv in B['installers'].items() if vv['pointer_receiving_bases']==['edi'])==['0x4d0ef4','0x4d1654','0x4d2544'],'')
for va in ('0x4104c0','0x4104f0','0x410540'):
    m=B['slot_copy_methods'][va]
    chk('B_slotcopy_'+va[2:],not m['sources_include_0x7e8b1c'] and not m['sources_include_0x7e8b38'] and len(m['slot_writes'])>=3,'')
chk('B_qi_body',bytesva(0x410220,8)==blob[v2o(0x410220):v2o(0x410220)+8],'')
chk('B_swap_negative',B['controls']['internal_swapped_negative']['total_swapped_hits']==0,'')
res={'checks':[{'name':n,'pass':ok,'detail':d} for n,ok,d in checks],'pass':sum(1 for _,ok,_ in checks if ok),'total':len(checks),'body':body[:20],
     'tables':{'A':[hx(v) for v in tabA],'B':[hx(v) for v in tabB]},'scan':{'chunks':chunks,'instructions':scan_ins,'direct_e8':direct,'indirect60':ind60,'coverage':cov}}
(OUT/'main_recompute.json').write_text(json.dumps(res,ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'main_recompute.txt').write_text('%d/%d PASS\n'%(res['pass'],res['total']),encoding='utf-8')
print('RESULT',res['pass'],'/',res['total'])
sys.exit(0 if res['pass']==res['total'] else 1)
