from pathlib import Path
import hashlib, re
root=Path('/home/t628/projects/ra2-campaign-forge')
corpus=root/'_r281_lead/insn.tsv'; pe=root/'ra2bench/gamemd.exe'
a=root/'_r353/cardA/result.txt'; b=root/'_r353/cardB/result.txt'
out=[]
def h(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def chk(name, cond, detail=''):
    out.append(('PASS' if cond else 'FAIL')+'\t'+name+('\t'+detail if detail else ''))
chk('TSV_SHA',h(corpus)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',h(corpus))
chk('PE_SHA',h(pe)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',h(pe))
for p in (a,b):
    raw=p.read_bytes(); chk(p.name+'_LF_ONLY',b'\r' not in raw and b'`' not in raw, f'bytes={len(raw)} cr={raw.count(bytes([13]))} bt={raw.count(bytes([96]))}')
# One bounded streaming pass indexing only explicit assertion addresses and call targets.
A_rows=[0x7c93e8,0x7c93f1,0x7c93f3,0x7c93f9,0x7c9406,0x7c940b,0x7c940d,0x7c9416,0x7c9417,0x7c9419,0x7c9428,0x7c942f]
B_rows=[0x7ca090,0x7ca1d8,0x7ca1ee]
wanted=set(A_rows+B_rows)
idx={}
A_calls=[]; B_calls=[]; fakeA=0; fakeB=0
targetA=0x7c93e8; targetB=0x7ca090
total=0; parse_fail=0
with corpus.open('r',encoding='utf-8',errors='strict') as f:
    for line in f:
        total+=1
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: parse_fail+=1; continue
        try: addr=int(parts[0],16)
        except: parse_fail+=1; continue
        if addr in wanted: idx[addr]=parts
        if parts[2]=='call' and parts[1].startswith('e8'):
            try: dest=int(parts[3],16)
            except: continue
            if dest==targetA: A_calls.append(addr)
            elif dest==targetB: B_calls.append(addr)
            elif dest==targetA+1: fakeA+=1
            elif dest==targetB+1: fakeB+=1
chk('TSV_ROWS',total==1392706,str(total))
chk('TSV_PARSE_FAILURES',parse_fail==0,str(parse_fail))
def row(addr): return idx.get(addr)
def bf(addr,prefix,prefixmn=None):
    r=row(addr); ok=r is not None and r[1].startswith(prefix) and (prefixmn is None or r[2]==prefixmn)
    chk(f'ROW_{addr:x}_{prefix}',ok, ' '.join(r) if r else 'MISSING')
# Card A critical rows.
bf(0x7c93e8,'56'); bf(0x7c93f1,'6a09'); bf(0x7c93f3,'e8'); bf(0x7c93f9,'e8')
bf(0x7c9406,'e8'); bf(0x7c940b,'6a09'); bf(0x7c940d,'e8'); bf(0x7c9416,'c3','ret')
bf(0x7c9417,'6a09'); bf(0x7c9419,'e8'); bf(0x7c9428,'ff157c127e00','call'); bf(0x7c942f,'c3','ret')
chk('A_CALL_COUNT',len(A_calls)==172,str(len(A_calls)))
chk('A_FAKE_COUNT',fakeA==0,str(fakeA))
# Card B critical rows and jump-table data caveat.
bf(0x7ca090,'55'); bf(0x7ca1d8,'e8'); bf(0x7ca1ee,'c3','ret')
chk('B_CALL_COUNT',len(B_calls)==188,str(len(B_calls)))
chk('B_FAKE_COUNT',fakeB==0,str(fakeB))
# Cross-check claims literally present in the summaries.
sa=a.read_text(encoding='utf-8'); sb=b.read_text(encoding='utf-8')
suma=(root/'_r353/cardA/SUMMARY_A.md').read_text(encoding='utf-8')
chk('A_VERDICT_H2', 'VERDICT H2' in suma or 'VERDICT\tH2' in suma)
chk('B_VERDICT_H2', bool(re.search(r'VERDICT\s+H2', sb)))
chk('A_KEY_TOTALS', all(f'KEY_CLASS {k} count={v}' in sa for k,v in [('immediate_9',0),('other_immediate',0),('register_derived',146),('stack_derived',10),('unknown',16)]))
chk('B_BODY_ROWS', 'BODY_ROW_COUNT\t113' in sb)
chk('B_RELEASE_CALLS', 'IAT_RELEASE_CALLS_IN_BODY\t0' in sb)
# PE bytes agree with TSV bytes at critical addresses (one bounded PE parse).
import struct
data=pe.read_bytes()
secs=[]
peoff=struct.unpack_from('<I',data,0x3c)[0]
nsec=struct.unpack_from('<H',data,peoff+6)[0]
optsz=struct.unpack_from('<H',data,peoff+20)[0]
base=struct.unpack_from('<I',data,peoff+24+28)[0]
for i in range(nsec):
    o=peoff+24+optsz+40*i
    name=data[o:o+8].rstrip(b'\0').decode()
    vs,va,rs,rp=struct.unpack_from('<IIII',data,o+8)
    secs.append((name,va,vs,rs,rp))
chk('PE_BASE',base==0x400000,hex(base))
def va2off(va):
    rva=va-base
    for name,v,vs,rs,rp in secs:
        if v<=rva<v+max(vs,rs): return rp+(rva-v)
    return None
for addr in sorted(wanted):
    r=row(addr); o=va2off(addr)
    if r and o is not None:
        rb=bytes.fromhex(r[1].replace(' ','')); pb=data[o:o+len(rb)]
        chk(f'PE_TSV_BYTES_{addr:x}',rb==pb,r[1])
    else:
        chk(f'PE_TSV_BYTES_{addr:x}',False,f'MISSING row={bool(r)} off={o}')
# Negative control: fake addresses have no matching row used as critical body row.
chk('FAKE_7c93e9_ABSENT',row(0x7c93e9) is None or row(0x7c93e9)[2]!='call')
out.append(('ALL_LEAD_ASSERTIONS_PASS='+str(all(x.startswith('PASS') for x in out))))
(root/'_r353/lead/lead_recompute.txt').write_text('\n'.join(out)+'\n',encoding='utf-8')
print('\n'.join(out))
print('TOTAL',len([x for x in out if '\t' in x]),'PASS',len([x for x in out if x.startswith('PASS')]),'FAIL',len([x for x in out if x.startswith('FAIL')]))
