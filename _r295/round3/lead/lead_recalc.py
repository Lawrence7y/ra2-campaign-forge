#!/usr/bin/env python3
# R295 round3 lead recalc: independently recompute all audit claims from PE + corpus
import hashlib, os, sys

ROOT='/home/t628/projects/ra2-campaign-forge'
PE=os.path.join(ROOT,'ra2bench/gamemd.exe')
CORPUS=os.path.join(ROOT,'_r281_lead/insn.tsv')
IB=0x400000
results=[]

def rec(ok,name,detail):
    results.append((bool(ok),name,detail))
    print(('PASS' if ok else 'FAIL'),name,detail)

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

pe_sha=sha(PE); cor_sha=sha(CORPUS)
rec(pe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','L1a_pe_sha',pe_sha)
rec(cor_sha=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','L1b_corpus_sha',cor_sha)

# single streaming pass over corpus
idx={}; lines=[]; e8=[]; e9=[]
with open(CORPUS,encoding='utf-8',errors='replace') as f:
    for lineno,line in enumerate(f,1):
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        va=int(parts[0],16); b=parts[1]; mn=parts[2]; op=parts[3]
        rec_t=(lineno,va,b,mn,op)
        lines.append(rec_t); idx[va]=rec_t
        if mn=='call' and len(b)>=10 and b.startswith('e8'):
            rel=int.from_bytes(bytes.fromhex(b[2:10]),'little',signed=True)
            e8.append((va,va+5+rel,lineno,b))
        elif mn=='jmp' and len(b)>=10 and b.startswith('e9'):
            rel=int.from_bytes(bytes.fromhex(b[2:10]),'little',signed=True)
            e9.append((va,va+5+rel,lineno,b))
rec(len(lines)==1392706,'L1c_corpus_lines',str(len(lines)))

# L2: store at 0x5c1530 unique and PE slot0
s1530=[r for r in lines if r[1]==0x5c1530]
rec(len(s1530)==1 and s1530[0][2]=='c70650e37e00' and '0x7ee350' in s1530[0][4],
    'L2a_store_5c1530',str(s1530))
with open(PE,'rb') as f:
    f.seek(0x7ee350-IB); slot0=int.from_bytes(f.read(4),'little')
rec(slot0==0x005c5990,'L2b_slot0',hex(slot0))
mov350=[r for r in lines if r[3].startswith('mov') and '0x7ee350' in r[4]]
rec(len(mov350)==1 and mov350[0][1]==0x5c1530,'L2c_only_one_mov_store',str([r[:4] for r in mov350]))

# L3: 0x7ac571 unique ff16, 80-line window controls
s71=[r for r in lines if r[1]==0x7ac571]
rec(len(s71)==1 and s71[0][2]=='ff16' and s71[0][4]=='dword ptr [esi]','L3a_call_7ac571',str(s71))
ln=s71[0][0]
win=lines[ln-80:ln]  # 80 lines ending at and including the call
w350=[r for r in win if '0x7ee350' in r[4] or '0x7ee350' in r[2]]
we8=[r for r in win if r[3]=='call' and r[2].startswith('e8') and any(t==0x5c1470 for (_,t,_,_) in [ (a,b,c,d) for a,b,c,d in [(x[0],x[1],x[2],x[3]) for x in e8] ] if False)]
# simpler: decode e8 in window directly
we8=[]
for r in win:
    if r[3]=='call' and r[2].startswith('e8') and len(r[2])>=10:
        rel=int.from_bytes(bytes.fromhex(r[2][2:10]),'little',signed=True)
        if r[1]+5+rel==0x5c1470: we8.append(r)
rec(len(w350)==0,'L3b_window_no_vtable',str(len(w350)))
rec(len(we8)==0,'L3c_window_no_e8_init',str(len(we8)))

# L4: fabricated controls
fab=0x12345678
fab_lines=[r for r in lines if r[1]==fab]
with open(PE,'rb') as f: pe_all=f.read()
fab_bytes=bytes.fromhex('78563412')
# aligned dword occurrences (4-byte alignment in file)
fab_aligned=sum(1 for o in range(0,len(pe_all)-3,4) if pe_all[o:o+4]==fab_bytes)
rec(len(fab_lines)==0 and fab_aligned==0,'L4a_fabricated_va',f'lines={len(fab_lines)} aligned={fab_aligned}')
fab_store=[r for r in lines if r[3].startswith('mov') and '0x7ee354' in r[4]]
rec(len(fab_store)==0,'L4b_fabricated_vtable',str(len(fab_store)))

# L5: E8/E9 edges to 0x5d7590
e8_7590=[x for x in e8 if x[1]==0x5d7590]
e9_7590=[x for x in e9 if x[1]==0x5d7590]
callers=[x[0] for x in e8_7590]
expect=[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36]
rec(len(e8_7590)==6 and callers==expect,'L5a_e8_edges',str([hex(x) for x in callers]))
rec(len(e9_7590)==0,'L5b_e9_edges',str(len(e9_7590)))
rec(all(t in idx for (_,t,_,_) in e8_7590),'L5c_targets_in_corpus',str([hex(x[1]) for x in e8_7590]))
deltas=[callers[i+1]-callers[i] for i in range(5)]
rec(all(d==44 for d in deltas),'L5d_stride_44',str(deltas))

# L6: PE bytes match corpus for first 8 instructions at 0x5d7590
seq=sorted([r for r in lines if 0x5d7590<=r[1]<0x5d75c0])[:8]
mism=[]
for r in seq:
    off=r[1]-IB
    if pe_all[off:off+len(r[2])//2].hex()!=r[2]: mism.append(r)
rec(len(seq)==8 and len(mism)==0,'L6_pe_corpus_bytes',f'seq={len(seq)} mism={len(mism)}')
fab_edges=[x for x in e8+e9 if x[1]==0x5d7591]
rec(len(fab_edges)==0,'L6b_fab_target',str(len(fab_edges)))

# L7: ret-boundary clusters + nop padding nuance
ret_bytes={('c3'),('5bc3'),('5fc3'),('c9c3')}
ret_lines=[r for r in lines if r[2] in ret_bytes]
import bisect
ret_vas=[r[1] for r in ret_lines]
starts=[]
for c in callers:
    j=bisect.bisect_right(ret_vas,c)-1
    starts.append(ret_vas[j]+1 if j>=0 else None)
rec(len(set(starts))==1,'L7a_cluster_count',f'clusters={len(set(starts))} starts={[hex(s) for s in starts]}')
rec(starts[0]==0x5d7cd7,'L7b_rule_literal_start',hex(starts[0]))
# auditor nuance: bytes after ret 0x5d7cd6
tail=[r for r in lines if 0x5d7cd6<=r[1]<0x5d7ce4]
rec(any(r[2]=='c3' and r[1]==0x5d7cd6 for r in tail),'L7c_ret_at_5d7cd6',str([(hex(r[1]),r[2]) for r in tail[:5]]))
nops=[r for r in tail if 0x5d7cd7<=r[1]<=0x5d7cdf and r[2].startswith('90')]
rec(len(nops)>=1,'L7d_nop_padding_confirmed',str([(hex(r[1]),r[2]) for r in nops[:5]]))
real_pro=[r for r in lines if r[1]==0x5d7ce0]
rec(len(real_pro)==1,'L7e_real_prologue_5d7ce0',str([(hex(r[1]),r[2]) for r in real_pro]))

# L8: deliverables exist, LF-only, DONE markers, verdicts
for lbl,p in [('A_py','_r295/round3/a/cardA.py'),('A_txt','_r295/round3/a/cardA.txt'),
              ('A_sum','_r295/round3/a/SUMMARY_A.md'),('B_py','_r295/round3/b/cardB.py'),
              ('B_txt','_r295/round3/b/cardB.txt'),('B_sum','_r295/round3/b/SUMMARY_B.md'),
              ('audit_py','_r295/round3/audit/audit.py'),('audit_txt','_r295/round3/audit/audit.txt'),
              ('audit_md','_r295/round3/audit/AUDIT_R295_ROUND3.md')]:
    fp=os.path.join(ROOT,p)
    ok=os.path.isfile(fp) and os.path.getsize(fp)>0
    if ok:
        d=open(fp,'rb').read(); ok=(d.count(b'\r')==0 and b'\x00' not in d)
    rec(ok,'L8_'+lbl,p)
for lbl,p,marker in [('A','_r295/round3/a/cardA.txt','DONE-A'),('B','_r295/round3/b/cardB.txt','DONE-B')]:
    d=open(os.path.join(ROOT,p),'rb').read().decode('utf-8','replace')
    rec(marker in d,'L8_'+lbl+'_done',marker)
    if lbl=='A': rec('H2' in d,'L8_A_verdict','H2')
    else: rec('VERDICT=H1' in d,'L8_B_verdict','H1')

npass=sum(1 for ok,_,_ in results if ok)
print(f'LEAD_RECALC {npass}/{len(results)} PASS')
for ok,name,det in results:
    if not ok: print('FAILED:',name,det)
sys.exit(0 if npass==len(results) else 1)
