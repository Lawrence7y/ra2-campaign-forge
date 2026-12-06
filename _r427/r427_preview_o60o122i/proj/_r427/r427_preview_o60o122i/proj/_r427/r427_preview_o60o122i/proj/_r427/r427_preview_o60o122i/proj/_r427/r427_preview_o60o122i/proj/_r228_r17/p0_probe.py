"""R228 p0: linear bodies of the next-batch functions (lite only)."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

TARGETS = [0x7d7374, 0x7d745b, 0x7d7491, 0x7d7020, 0x7d6f86, 0x7d6cf0,
           0x7cd790, 0x7d468c, 0x7d46b9, 0x7c9b72, 0x7d7577]
for t in TARGETS:
    ins = L.dis(t, 400, maxlen=2000)
    rets = [a for a, sz, mn, op in ins if mn == 'ret']
    print('%08x n=%3d bytes=%3d rets=%s first=%s' % (
        t, len(ins), (ins[-1][0] + ins[-1][1] - t) if ins else 0,
        ','.join('%x' % r for r in rets[:6]),
        (ins[0][2] + ' ' + ins[0][3]) if ins else 'NONE'))
    print('   head:', ' | '.join('%x %s %s' % (a, mn, op) for a, sz, mn, op in ins[:8]))
