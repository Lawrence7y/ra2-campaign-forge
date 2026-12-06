import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
TSV='_r281_lead/insn.tsv'
W=[];R=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); mn=f[2]; op=f[3]
    if ', ' not in op: continue
    dst,src=op.split(', ',1)
    if mn in ('mov','or','and','xor') and dst.startswith(('byte ptr','dword ptr','word ptr')) and ('+ 0x1ec]' in dst or '+ 0x1ed]' in dst):
        W.append((a,mn,op))
    if mn=='cmp' and ('+ 0x1ec]' in dst or '+ 0x1ed]' in dst): R.append((a,mn,op))
print("=== writers of +0x1ec/+0x1ed (dest-anchored), n=%d ==="%len(W))
for a,mn,op in W: print("  %08x %-6s %-40s %s"%(a,mn,op," ".join("%02x"%b for b in rd(a,8))))
print("=== cmp readers n=%d (first 10) ==="%len(R))
for a,mn,op in R[:10]: print("  %08x %-6s %s"%(a,mn,op))
print()
print("=== provenance of the 5 register-form stores to +0x21c ===")
for site in (0x669a54,0x6f2d1b,0x6f4610,0x701735,0x7018c4,0x707a8e,0x75f1d3,0x595aa5,0x665958):
    print("--- %08x"%site)
    for a,sz,mn,op in dis(site-0x30,0x38):
        m=" <<<" if a==site else ""
        print("   %08x %-22s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,m))
