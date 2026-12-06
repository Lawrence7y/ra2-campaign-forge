import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# A. is 0xa8b238 the base of a larger global? ecx-relative offsets in 0x69bb40
b=fbody_tbl(c,0x69bb40,S)
print("0x69bb40 insns=%d range %x..%x"%(len(b),b[0][0],b[-1][0]))
offs=[]
for a,bs,mn,op in b:
    m=re.search(r'\[ecx \+ (0x[0-9a-f]+)\]',op)
    if m: offs.append((a,int(m.group(1),16),op))
print("ecx-relative offsets:",[(hex(a),hex(o)) for a,o,_ in offs])
for a,o,op in offs:
    print("   %x off=%#x -> abs 0x%x   %s"%(a,o,0xa8b238+o,op))
print("--- global refs to derived addresses ---")
for g in sorted({0xa8b238+o for _,o,_ in offs}):
    n=sum(1 for a,bs,mn,op in c.ins if ('0x%x'%g) in op)
    print("  0x%x direct refs=%d"%(g,n))
# B. slot3 0x559eb0: what is [0x7e10e0]
print("--- 0x7e10e0 window ---")
for a,mn,op in window(c,0x7e10a0,0x7e1140): print("   %x %s %s"%(a,mn,op))
# resolve import name via PE imports
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.address and 0x7e1000<=imp.address<0x7e1200:
            print("   IAT %x %s!%s"%(imp.address,e.dll.decode(),imp.name.decode() if imp.name else ''))
chk("0x69bb40 reads at least one ecx-relative field", len(offs)>0)
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
