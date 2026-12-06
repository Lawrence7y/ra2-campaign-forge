import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,fbody_tbl,window
c=Corpus(); S=Strings()
for va in (0x829ea0,0x829f5c,0x829fa0,0x829fb4,0x829fc8,0x829fe0,0x829f9c,0x829ef0):
    print("str %x = %r"%(va,S.cstr(va,minlen=1)))
for nm,t in [('slot0 dtor 0x55a0d0',None),('slot1 0x559d60',0x559d60),('slot2 0x559e40',0x559e40),('slot3 0x559eb0',0x559eb0)]:
    if t is None: continue
    print("=== %s ==="%nm)
    for a,bs,mn,op in fbody_tbl(c,t,S): print("   %x %s %s"%(a,mn,op))
