import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
for va,n in [(0x7d3482,30),(0x7c9430,25),(0x7d3374,25),(0x7cd917,20),(0x6bec20,30)]:
    print('==== %08x  iat?'%va)
    for i in X.insns(va,n,2048):
        print('  %08x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
