#!/usr/bin/env python3
# R262 m5: 失步窗口内是否藏有 R256-R261 证据形态的指令（c7 05 abs 存点 / ff 5x 虚调 / c7 06|46|86 vptr 存）
import json,re,pefile,struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n):
    o=T.PointerToRawData+(va-TB); return BUF[o:o+n]
md=Cs(CS_ARCH_X86,CS_MODE_32)
D=json.load(open(BASE+"/_r262_r17/m4_desync.json"))
miss=[int(x,16) for x in D["missed_targets"]]
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
SW={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); parts=m.group(2).split("\t")
    if len(parts)>=2 and parts[1].strip(): SW[a]=(parts[0].split(),parts[1].strip())
import bisect
S=sorted(SW)
def resync(G,WIN=64):
    """从 G 入口对齐反汇编，找一个地址 E 使 E 也是扫描起点（即两边重新对齐）"""
    out=[]
    for ins in md.disasm(raw(G,WIN),G):
        out.append((ins.address,ins.size,ins.mnemonic,ins.op_str))
        if ins.address+ins.size in SW and ins.address>G:
            return out,ins.address+ins.size
    return out,None
PATS={'abs_store_c705':lambda m,o:m=='mov' and o.startswith('dword ptr ds:0x'),
      'vcall_ff5x':None,'vptr_store':None}
res=[]
for G in miss:
    seq,E=resync(G)
    hits=[]
    for a,n,mn,ops in seq:
        if mn=='mov' and ops.startswith('dword ptr ds:0x') and ops.endswith(', 0x') is False: pass
        b=raw(a,n)
        if len(b)>=2 and b[0]==0xc7 and b[1]==0x05: hits.append(('c7_05_abs',hex(a)))
        if len(b)>=2 and b[0]==0xc7 and b[1] in (0x06,0x46,0x86): hits.append(('c7_vptr',hex(a)))
        if len(b)>=2 and b[0]==0xff and 0x50<=b[1]<=0x57: hits.append(('ff_vcall',hex(a)))
        if len(b)>=2 and b[0]==0xff and b[1]==0x12: hits.append(('ff12_vcall',hex(a)))
    res.append({'G':hex(G),'resync':hex(E) if E else None,'n_insn':len(seq),
                'hits':hits,'bytes':raw(G,min(24,max(1,seq[-1][0]+seq[-1][1]-G))).hex()})
sel={'exe_sha256':D['selftest']['exe_sha256'],'n_missed':len(miss),
     'n_resynced':sum(1 for r in res if r['resync']),'n_with_hits':sum(1 for r in res if r['hits'])}
# 正控：已知失步点 0x4cb990 应从 0x4cb990 起解出 xor eax,eax，且其后 resync
r0=[r for r in res if r['G']=='0x4cb990'][0]
sel['pos_4cb990_resync']=r0['resync']; sel['pos_4cb990_bytes']=r0['bytes']
# 反控：把同样窗口法施于随机 90 个假入口，统计能 resync 的比例
import random
random.seed(20261130)
fake=[0x401000+random.randrange(0x3df000) for _ in range(90)]
ok=0
for G in fake:
    seq,E=resync(G,32)
    if E: ok+=1
sel['negctrl_fake_resync']=ok; sel['negctrl_fake_total']=len(fake)
print(json.dumps(sel,indent=1,ensure_ascii=False))
for r in res:
    if r['hits'] or r['resync'] is None: print(r['G'],'resync',r['resync'],r['hits'],r['bytes'])
json.dump({'selftest':sel,'detail':res},open(BASE+"/_r262_r17/m5_desync_writes.json","w"),indent=1)
