import pickle,pefile,struct,re,json
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
print("=== any mention of 0x7c5ee4 / 0x7c5ef0 anywhere ===")
for t in ('0x7c5ee4','0x7c5ef0','0x7c5ee0'):
    hits=[('%08x'%v,ins[i][2].strip()) for i,(v,b,tx) in enumerate(ins) if tx.strip().endswith(t)]
    print("  %s -> %d %s"%(t,len(hits),hits[:5]))
print("=== .data raw-backed window containing 0x822d80 ===")
d=p.sections[2]; print("  .data VA %08x..%08x (raw-backed) ; 0x822d80 in raw part: %s"%(
 base+d.VirtualAddress, base+d.VirtualAddress+d.SizeOfRawData, 0x822d80<base+d.VirtualAddress+d.SizeOfRawData))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
print("=== slot kind ranges ===")
for k in ('A','B','C','W'):
    L=M[k]; print("  %s n=%d uniq=%d min=%08x max=%08x inc=%s"%(k,len(L),len(set(L)),min(L),max(L),L==sorted(L)))
allS=[x for k in M for x in M[k]]
print("  total entries=%d uniq=%d ; all in .data=%s"%(len(allS),len(set(allS)),all(0x812000<=x<0xb79be4 for x in allS)))
print("  W byte-width use: fild DWORD on W count=%d"%sum(1 for i,(v,b,t) in enumerate(ins) if t.strip().startswith('fild') and any(int(m.group(1),16) in set(M['W']) for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',t))))
