# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('B keys:',list(X.B.keys()))
for k,v in X.B.items(): print(' ',k,v)
print('SECS type',type(X.SECS), X.SECS if not isinstance(X.SECS,dict) else list(X.SECS.items())[:6])
