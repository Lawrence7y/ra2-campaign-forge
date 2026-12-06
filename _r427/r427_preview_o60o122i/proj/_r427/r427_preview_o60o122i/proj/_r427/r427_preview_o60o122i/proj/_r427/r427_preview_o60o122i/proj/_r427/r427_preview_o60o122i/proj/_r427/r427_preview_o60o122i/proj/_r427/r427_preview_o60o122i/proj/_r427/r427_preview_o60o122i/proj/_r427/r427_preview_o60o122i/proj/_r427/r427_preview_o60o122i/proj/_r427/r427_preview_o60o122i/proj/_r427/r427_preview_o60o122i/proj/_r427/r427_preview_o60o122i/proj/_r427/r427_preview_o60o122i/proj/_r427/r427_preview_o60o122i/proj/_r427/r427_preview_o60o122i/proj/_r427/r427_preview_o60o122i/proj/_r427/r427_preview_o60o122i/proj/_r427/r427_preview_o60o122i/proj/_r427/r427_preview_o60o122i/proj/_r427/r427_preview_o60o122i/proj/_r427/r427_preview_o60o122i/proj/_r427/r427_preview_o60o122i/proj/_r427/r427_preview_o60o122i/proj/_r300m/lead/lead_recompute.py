from pathlib import Path
import hashlib,struct
root=Path('/home/t628/projects/ra2-campaign-forge')
pe=(root/'ra2bench/gamemd.exe').read_bytes()
tsv=root/'_r281_lead/insn.tsv'
peoff=struct.unpack_from('<I',pe,0x3c)[0]
nsec=struct.unpack_from('<H',pe,peoff+6)[0]; optsz=struct.unpack_from('<H',pe,peoff+20)[0]
secs=[]
for i in range(nsec):
    o=peoff+24+optsz+40*i
    vs=struct.unpack_from('<I',pe,o+8)[0]; va=struct.unpack_from('<I',pe,o+12)[0]
    rs=struct.unpack_from('<I',pe,o+16)[0]; ro=struct.unpack_from('<I',pe,o+20)[0]
    secs.append((va,vs,rs,ro))
def rd(va,n):
    rva=va-0x400000
    for sva,vs,rs,ro in secs:
        if sva<=rva<sva+max(vs,rs): return pe[ro+rva-sva:ro+rva-sva+n]
    raise ValueError(hex(va))
checks=[]
def ck(name,got,exp): checks.append((name,got==exp,got,exp))
ck('tsv_sha',hashlib.sha256(tsv.read_bytes()).hexdigest(),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('pe_sha',hashlib.sha256(pe).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
for a,e in [(0x7d06ca,'8b35c882b700'),(0x7d06d2,'a3c882b700'),(0x7cd991,'bea8c28700'),(0x7cda5c,'ff3485a8c28700'),(0x7cd9fc,'833c85a8c2870000'),(0x7cda04,'8d3485a8c28700')]:
    ck('pe_%x'%a,rd(a,len(e)//2).hex(),e)
hits=[]; fake=[]; calls=[]; calls_fake=[]; rows=0
want={0x7d06ca:None,0x7d06d2:None,0x7cd991:None,0x7cda5c:None,0x7cd9fc:None,0x7cda04:None}
with tsv.open('rb') as f:
    for line in f:
        rows+=1
        p=line.split(b'\t')
        if len(p)<4: continue
        addr=int(p[0],16); bs=p[1].decode(); ops=p[3].decode().lower()
        if addr in want and want[addr] is None: want[addr]=bs
        if '00b782c8' in ops or 'b782c8' in ops: hits.append(hex(addr))
        if '00b782c9' in ops: fake.append(addr)
        if p[2]==b'call' and ops.strip() in ('0x7cd9f5','0x7cda56'): calls.append(addr)
        if p[2]==b'call' and ops.strip()=='0x7cd9f6': calls_fake.append(addr)
ck('rows',rows,1392706)
for a,e in want.items(): ck('tsv_%x'%a,e,'8b35c882b700' if a==0x7d06ca else 'a3c882b700' if a==0x7d06d2 else 'bea8c28700' if a==0x7cd991 else 'ff3485a8c28700' if a==0x7cda5c else '833c85a8c2870000' if a==0x7cd9fc else '8d3485a8c28700')
ck('b782c8_hits',hits,['0x7d06ca','0x7d06d2','0x7d06e2','0x7d06e8'])
ck('fake_token',len(fake),0); ck('calls_helpers',len(calls),126); ck('calls_fake',len(calls_fake),0)
for label,path,sha,needle in [
 ('A','_r300m/cardA/result.txt','ee9644a88b03f75d439f54d8645fe393ad2fc32332495d601f67945cb7c8337b','H1_pairings=0'),
 ('B','_r300m/cardB/result.txt','7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8','VERDICT=H1')]:
    b=(root/path).read_bytes()
    ck(path+'_cr',b.count(b'\r'),0); ck(path+'_ticks',b.count(b'`'),0)
    ck(path+'_sha',hashlib.sha256(b).hexdigest(),sha)
    ck(label+'_verdict',needle in b.decode('utf-8'),True)
lines=[]
for n,ok,g,e in checks: lines.append(('PASS' if ok else 'FAIL')+' '+n+' got='+str(g)+' exp='+str(e))
lines.append('TOTAL %d/%d PASS'%(sum(1 for _,ok,_,_ in checks if ok),len(checks)))
out='\n'.join(lines)+'\n'
(root/'_r300m/lead/lead_recompute_run.txt').write_text(out,encoding='utf-8')
print(out)
