import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L
ins=sorted(L.cfg(0x7daf28),key=lambda i:i.address)
print("count",len(ins))
for i in ins:
    print("%08x %-22s %-8s %s"%(i.address,L.bytes_at(i.address,i.size).hex(),i.mnemonic,i.op_str))
