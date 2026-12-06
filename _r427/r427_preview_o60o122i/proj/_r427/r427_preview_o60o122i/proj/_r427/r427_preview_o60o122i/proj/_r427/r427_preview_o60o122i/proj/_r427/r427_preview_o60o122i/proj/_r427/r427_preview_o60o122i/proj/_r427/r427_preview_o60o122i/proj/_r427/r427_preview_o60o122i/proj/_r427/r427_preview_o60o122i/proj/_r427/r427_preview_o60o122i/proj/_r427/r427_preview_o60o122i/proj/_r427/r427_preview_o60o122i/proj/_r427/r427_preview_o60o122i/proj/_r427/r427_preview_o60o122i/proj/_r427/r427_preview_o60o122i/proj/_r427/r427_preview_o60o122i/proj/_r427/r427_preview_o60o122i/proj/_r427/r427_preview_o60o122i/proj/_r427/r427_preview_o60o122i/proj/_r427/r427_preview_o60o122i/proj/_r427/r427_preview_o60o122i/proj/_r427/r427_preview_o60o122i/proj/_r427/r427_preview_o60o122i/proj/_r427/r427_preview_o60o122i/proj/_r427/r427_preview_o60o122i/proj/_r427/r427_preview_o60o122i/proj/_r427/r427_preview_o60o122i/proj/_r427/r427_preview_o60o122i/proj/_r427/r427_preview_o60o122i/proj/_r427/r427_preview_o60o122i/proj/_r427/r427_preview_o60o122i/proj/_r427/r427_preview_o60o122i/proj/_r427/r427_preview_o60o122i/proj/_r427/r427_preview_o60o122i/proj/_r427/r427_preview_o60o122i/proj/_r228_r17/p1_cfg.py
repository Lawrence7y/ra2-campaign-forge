import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L
for t in [0x7d7374,0x7d7577,0x7c9b72,0x7d7020,0x7d6f86,0x7d6cf0,0x7cd790,0x7d468c,0x7d745b,0x7d7491]:
    r = L.extent(t)
    ins = r[2]
    print('%08x CFG=%3d [%08x,%08x) rets=%d %s calls=%d jcc=%d' % (
        t, len(ins), r[0], r[1], len(L.rets(ins)),
        ','.join('%x'%x for x in L.rets(ins)[:5]), len(L.calls(ins)), len(L.jccs(ins))))
