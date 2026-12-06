import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L
t=int(sys.argv[1],16)
r=L.extent(t)
for a,sz,mn,op in r[2]:
    print('%08x  %-20s %s %s' % (a, L.bytes_at(a,sz).hex(), mn, op))
