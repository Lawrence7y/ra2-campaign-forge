import hashlib, re, struct, sys
from pathlib import Path
root = Path('/home/t628/projects/ra2-campaign-forge')
exe = root/'ra2bench/gamemd.exe'
tsv = root/'_r281_lead/insn.tsv'
exe_sha = hashlib.sha256(exe.read_bytes()).hexdigest()
lines = tsv.read_text(errors='replace').splitlines()
insns = []
for ln in lines:
    p = ln.split('\t', 3)
    if len(p) >= 4:
        insns.append((int(p[0],16), p[1], p[2], p[3]))
print('exe_sha256', exe_sha)
print('tsv_lines', len(lines), 'parsed', len(insns))
# allocator calls
alloc = [i for i in insns if i[2]=='call' and '0x7c8e17' in i[3]]
print('allocator_calls', len(alloc))
# callers of 0x58bdc0 via rel32
callers=[]
for va,hb,mn,op in insns:
    if mn=='call' and re.fullmatch(r'0x[0-9a-f]+', op or ''):
        pass
for va,hb,mn,op in insns:
    if mn=='call':
        m = re.search(r'0x([0-9a-f]+)', op)
        if m and int(m.group(1),16)==0x58bdc0:
            callers.append((va,hb))
print('bdc0_direct_callers', callers)
# byte anchors
import pefile
pe = pefile.PE(str(exe), fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
rawoff = None
for s in pe.sections:
    if base+0x1000 <= 0x401000 < base+0x1000+s.Misc_VirtualSize: pass
text = next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
def raw(va):
    return va - (base + text.VirtualAddress) + text.PointerToRawData
data=exe.read_bytes()
for va in (0x58bdef,0x58be0e,0x59e2ea,0x5f1966,0x59e2f2):
    print(hex(va), data[raw(va):raw(va)+6].hex())
