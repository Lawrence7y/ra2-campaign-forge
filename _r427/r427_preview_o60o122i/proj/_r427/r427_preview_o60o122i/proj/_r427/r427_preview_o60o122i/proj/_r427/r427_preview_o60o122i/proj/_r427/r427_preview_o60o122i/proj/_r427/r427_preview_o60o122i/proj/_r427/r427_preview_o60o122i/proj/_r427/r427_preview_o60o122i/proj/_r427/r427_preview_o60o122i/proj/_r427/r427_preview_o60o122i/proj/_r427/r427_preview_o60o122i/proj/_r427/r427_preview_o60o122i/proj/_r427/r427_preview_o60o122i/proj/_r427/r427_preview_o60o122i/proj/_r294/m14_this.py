import sys,re,collections,struct,pefile
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# A. immediate-address uses of 0xa8b238 (this-pointer) vs memory loads
imm_sites=[];mem_sites=[]
for a,bs,mn,op in c.ins:
    if re.search(r'(?<!\[)0xa8b238',op) and '[' not in op: imm_sites.append((a,mn,op))
    elif '0xa8b238' in op: mem_sites.append((a,mn,op))
print("immediate-address uses=%d ; memory uses=%d"%(len(imm_sites),len(mem_sites)))
for a,mn,op in imm_sites: print("   %x %s %s"%(a,mn,op))
chk("at least one immediate-address (this-pointer) use exists", len(imm_sites)>0, str(len(imm_sites)))
# B. [ecx+0xa8b238] form
ecxform=[(a,mn,op) for a,bs,mn,op in c.ins if '[ecx + 0xa8b238]' in op]
print("[ecx+0xa8b238] sites:",[(hex(a),mn,op) for a,mn,op in ecxform])
# C. IAT resolution
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
name={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.name: name[imp.address]='%s!%s'%(e.dll.decode(),imp.name.decode())
for va in (0x7e11c4,0x7e15e4,0x7e1530,0x7e10e0,0x887640):
    print("0x%x -> %s"%(va,name.get(va,'(not import)')))
# D. 0x67fd20 full body
print("=== 0x67fd20 body ===")
b=fbody_tbl(c,0x67fd20,S)
for a,bs,mn,op in b: print("   %x %s %s"%(a,mn,op))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
