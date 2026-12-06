import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
for want in ('.?AVAbstractClass@@', '.?AVAircraftClass@@', '.?AVAnimClass@@',
             '.?AVStageClass@@', '.?AVFlasherClass@@', '.?AVBounceClass@@',
             '.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@',
             '.?AV?$CComObject@VCChatEventSink@@@ATL@@', '.?AV?$Node@PAUINIEntry@INIClass@@@@'):
    hits = [t for t in P if P[t]['name'] == want]
    if not hits:
        print('== %s : NO OWN RTTI UNIT (not in P)' % want); continue
    X = hits[0]
    print('== %s  td=0x%08x  chd=0x%08x  attr=%d num=%d bca=0x%08x'
          % (want, X, P[X]['chd'], P[X]['attr'], P[X]['num'], P[X]['bca']))
    for p in P[X]['cols']:
        c = COLS[p]
        print('   COL 0x%08x offset=%-5d sig=%d pTD=0x%08x %-44s pCHD=0x%08x ownCHD=%s +0x14=0x%08x'
              % (p, dd(c['mdisp']), rd32(p), c['td'], nm(c['td'])[:44], c['chd'],
                 'YES' if c['chd'] == P[X]['chd'] else 'no', rd32(p + 0x14)))
    vs = VTS.get([p for p in P[X]['cols']][0], [])
    for p in P[X]['cols']:
        print('      vtables for COL 0x%08x: %s' % (p, [hex(v) for v in VTS.get(p, [])]))
