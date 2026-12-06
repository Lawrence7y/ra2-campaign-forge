# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
TARG=[0x510d10,0x510fb0,0x510e10,0x510f60,0x475540,0x475610,0x510cf0,0x5117d0,0x5113f0,0x510f00]
for t in TARG:
    pat=struct.pack('<I',t); locs=[]
    i=0
    while True:
        j=P.RAW.find(pat,i)
        if j<0: break
        va=None
        for s in P.SECS:
            if s['rawsize'] and s['rawptr']<=j<s['rawptr']+s['rawsize']: va=s['lo']+(j-s['rawptr'])
        locs.append((j,va)); i=j+1
    print('0x%-8x data-refs=%d %s'%(t,len(locs),[(hex(o),hex(v) if v else None) for o,v in locs[:10]]))
