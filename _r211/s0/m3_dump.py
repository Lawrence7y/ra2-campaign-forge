import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
for va,n in [(0x7b86b0,40),(0x7d9f66,70),(0x7c979c,16),(0x7d386a,10)]:
    print('==== %08x'%va)
    for i in X.insns(va,n,4096):
        print('  %08x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('IAT 0x7e11dc=%s 0x7e11f0=%s 0x7e11e0=%s 0x7e11d8=%s'%(X.iatn(0x7e11dc),X.iatn(0x7e11f0),X.iatn(0x7e11e0),X.iatn(0x7e11d8)))
