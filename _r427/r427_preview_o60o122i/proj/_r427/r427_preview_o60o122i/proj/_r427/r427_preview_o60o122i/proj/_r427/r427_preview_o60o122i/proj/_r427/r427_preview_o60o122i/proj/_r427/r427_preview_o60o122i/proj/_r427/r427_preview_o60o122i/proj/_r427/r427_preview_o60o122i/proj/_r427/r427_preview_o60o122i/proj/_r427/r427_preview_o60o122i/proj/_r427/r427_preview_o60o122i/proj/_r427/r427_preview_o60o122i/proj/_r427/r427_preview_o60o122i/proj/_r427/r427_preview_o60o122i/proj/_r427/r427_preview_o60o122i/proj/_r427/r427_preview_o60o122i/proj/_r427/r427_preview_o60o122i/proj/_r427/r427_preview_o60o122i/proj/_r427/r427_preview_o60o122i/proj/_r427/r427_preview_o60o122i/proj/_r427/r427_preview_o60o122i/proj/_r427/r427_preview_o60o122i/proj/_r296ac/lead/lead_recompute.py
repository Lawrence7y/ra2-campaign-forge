import hashlib, re, struct, sys
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'
PE=ROOT/'ra2bench/gamemd.exe'
TSV_SHA='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond),detail))
    print(('PASS' if cond else 'FAIL'),name,detail)

# Input integrity
sha=hashlib.sha256(); n=0
for raw in open(TSV,'rb'):
    n+=1; sha.update(raw)
ck('tsv_sha',sha.hexdigest()==TSV_SHA,sha.hexdigest())
ck('tsv_rows',n==1392706,str(n))
peb=PE.read_bytes(); sha=hashlib.sha256(peb).hexdigest()
ck('pe_sha',sha==PE_SHA,sha)

# PE helpers
import pefile
pe=pefile.PE(data=peb)
def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize:
            return s.PointerToRawData+(rva-s.VirtualAddress)
    raise ValueError(hex(rva))
def rd8(va,n=8):
    o=rva2off(va-0x400000); return peb[o:o+n].hex()
def le32(va):
    o=rva2off(va-0x400000); return struct.unpack('<I',peb[o:o+4])[0]

# PE anchors and slot0
anchors={0x7e5b88:0x499cc0,0x7e5ba0:0x499da0,0x7e5bc4:0x49ee10}
for h,slot in anchors.items():
    b=rd8(h); ck(f'pe_{h:x}_slot0',le32(h)==slot,b)
ck('pe_thunk',(rd8(0x4c9150,4)=='33c0c390'),rd8(0x4c9150,8))

# Streaming exact-token census
heads=['7e5b88','7e5ba0','7e5bc4']
fakes=['7e5b89','7e5ba1','7e5bc5']
calls=['49ee10','499cc0','499da0']
callfakes=['49ee11','499cc1']
helper='7c8b3d'; thunk='4c9150'; helperfake='7c8b3e'; thunkfake='4c9151'
pat=lambda t: re.compile(r'(?<![0-9a-fA-F])'+t+r'(?![0-9a-fA-F])')
ptoks={t:pat(t) for t in heads+fakes+calls+callfakes+[helper,thunk,helperfake,thunkfake]}
head_count={t:0 for t in heads}; fake_count={t:0 for t in fakes}
call_count={t:0 for t in calls}; callfake_count={t:0 for t in callfakes}
helper_count=0; thunk_count=0; helperfake_count=0; thunkfake_count=0
head_class={t:{'c706_esi':0,'c700_eax':0,'c744_stack':0,'other_store':0,'other_read':0,'source':0} for t in heads}
rep_movsd=0; rep_head_windows=0; rep_head_source=0
prev12=[]; body=[]
for raw in open(TSV,'rb'):
    s=raw.decode('utf-8','replace').rstrip('\n').split('\t')
    if len(s)<4: continue
    addr,by,mn,op=s[0],s[1].strip(),s[2].strip(),s[3].strip()
    for t in heads:
        if ptoks[t].search(op):
            head_count[t]+=1
            m=re.match(r'c706[0-9a-f]{8}$',by)
            if m and 'dword ptr [esi]' in op: head_class[t]['c706_esi']+=1
            elif by.startswith('c700') and 'dword ptr [eax]' in op: head_class[t]['c700_eax']+=1
            elif by.startswith('c744') and 'stack' in op: head_class[t]['c744_stack']+=1
            elif 'ptr' in op and ', 0x' in op: head_class[t]['other_store']+=1
            else: head_class[t]['other_read']+=1
            # source means a read operand: the head token as register/memory source, not an immediate store value
            parts=op.split(',')
            if len(parts)>1 and ptoks[t].search(parts[1]) and head_class[t]['other_read']>0:
                head_class[t]['source']+=1
    for t in fakes:
        if ptoks[t].search(op): fake_count[t]+=1
    if mn=='call' and op.startswith('0x'):
        t=op[2:]
        if t in call_count: call_count[t]+=1
        elif t in callfake_count: callfake_count[t]+=1
        if t==helper: helper_count+=1
        if t==helperfake: helperfake_count+=1
    if ptoks[thunk].search(op): thunk_count+=1
    if ptoks[thunkfake].search(op): thunkfake_count+=1
    if 'rep movsd' in mn:
        rep_movsd+=1
        window=prev12[-12:]
        if any(ptoks[t].search(r[3]) for r in window for t in heads): rep_head_windows+=1
        if any(ptoks[t].search(r[3].split(',')[0]) for r in window for t in heads): rep_head_source+=1
    prev12.append((addr,by,mn,op))
    if len(prev12)>16: prev12=prev12[-16:]

ck('head_counts',[head_count[t] for t in heads]==[58,52,13],str([head_count[t] for t in heads]))
ck('fake_heads_zero',all(v==0 for v in fake_count.values()),str(fake_count))
ck('head_classes',head_class['7e5b88']['c706_esi']==58 and head_class['7e5ba0']['c706_esi']==52 and head_class['7e5bc4']['c706_esi']==8,str(head_class))
ck('head_source_zero',all(v['source']==0 and v['other_read']==0 for v in head_class.values()))
ck('direct_calls_zero',all(v==0 for v in call_count.values()) and all(v==0 for v in callfake_count.values()),str(call_count)+str(callfake_count))
ck('helper_count',helper_count==4498 and helperfake_count==0,str(helper_count))
ck('thunk_zero',thunk_count==0 and thunkfake_count==0,str((thunk_count,thunkfake_count)))
ck('rep_movsd_measured',rep_movsd==1482 and rep_head_windows==0 and rep_head_source==0,f'rep={rep_movsd} windows={rep_head_windows} src={rep_head_source}')

# Card A body around 0x49ee10 (ret-bounded, direct TSV seek)
rows=open(TSV,'rb').read().decode('utf-8','replace').splitlines()
idx=next(i for i,r in enumerate(rows) if r.split('\t')[0]=='49ee10')
pre=next(i for i in range(idx-1,-1,-1) if rows[i].split('\t')[2]=='ret')
post=next(i for i in range(idx+1,len(rows)) if rows[i].split('\t')[2]=='ret')
body=rows[pre+1:post+1]
ck('third_body_bounds',rows[pre].split('\t')[0]=='49ee03' and rows[post].split('\t')[0]=='49ee56',f'{rows[pre].split(chr(9))[0]}-{rows[post].split(chr(9))[0]}')
ck('third_body_entry_push_esi',body[0].split('\t')[0]=='49ee06' and body[10].split('\t')[1]=='56' and body[10].split('\t')[2]=='push' and body[10].split('\t')[3]=='esi',body[10])
ck('third_body_store_7e5c24',any(r.split('\t')[1]=='c706245c7e00' for r in body) and not any(r.split('\t')[1]=='c706c45b7e00' for r in body))
ck('third_body_two_helper_calls',sum(1 for r in body if r.split('\t')[2]=='call' and r.split('\t')[3]=='0x7c8b3d')==2)
ck('third_body_rowcount',len(body)==34,str(len(body)))

# artifact hygiene
for p in [ROOT/'_r296ac/cardA/result.txt',ROOT/'_r296ac/cardA/SUMMARY_A.md',ROOT/'_r296ac/cardB/result.txt',ROOT/'_r296ac/cardB/SUMMARY_B.md']:
    b=p.read_bytes()
    ck('hygiene_'+p.name,b'\r' not in b and b'`' not in b,f'cr={b.count(bytes([13]))} bt={b.count(bytes([96]))}')
ck('all_checks',all(c[1] for c in checks),f'{sum(1 for c in checks if c[1])}/{len(checks)}')
print('FINAL',sum(1 for c in checks if c[1]),'/',len(checks),'PASS' if all(c[1] for c in checks) else 'FAIL')
