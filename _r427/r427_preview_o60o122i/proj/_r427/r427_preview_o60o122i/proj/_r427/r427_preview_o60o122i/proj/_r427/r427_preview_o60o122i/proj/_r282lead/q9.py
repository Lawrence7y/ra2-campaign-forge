import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
s='0x52ba60'
print("callers of 0x52ba60:",[("%x"%a,m) for a,b,m,o in rows if m in('call','jmp') and o==s])
# search data dword
import struct
pat=struct.pack('<I',0x52ba60); data=open('ra2bench/gamemd.exe','rb').read()
pos=[]; st=0
while True:
    p=data.find(pat,st)
    if p<0: break
    pos.append(p); st=p+1
print("dword 0x52ba60 in file at %s"%[hex(x) for x in pos[:6]])
# also try entry 0x52ba51
for c in (0x52ba51,0x52ba5a):
    pat=struct.pack('<I',c); pos=[]; st=0
    while True:
        p=data.find(pat,st)
        if p<0: break
        pos.append(p); st=p+1
    print("dword 0x%x in file at %s"%(c,[hex(x) for x in pos[:6]]))
# 'Init Game' string ref search
for va in (0x826180,):
    pat=struct.pack('<I',va); pos=[]; st=0
    while True:
        p=data.find(pat,st)
        if p<0: break
        pos.append(p); st=p+1
    print("refs to string dword 0x%x: %s"%(va,[hex(x+0x400000-0x1000 if x>=0x1000 else x) for x in pos[:6]]))
