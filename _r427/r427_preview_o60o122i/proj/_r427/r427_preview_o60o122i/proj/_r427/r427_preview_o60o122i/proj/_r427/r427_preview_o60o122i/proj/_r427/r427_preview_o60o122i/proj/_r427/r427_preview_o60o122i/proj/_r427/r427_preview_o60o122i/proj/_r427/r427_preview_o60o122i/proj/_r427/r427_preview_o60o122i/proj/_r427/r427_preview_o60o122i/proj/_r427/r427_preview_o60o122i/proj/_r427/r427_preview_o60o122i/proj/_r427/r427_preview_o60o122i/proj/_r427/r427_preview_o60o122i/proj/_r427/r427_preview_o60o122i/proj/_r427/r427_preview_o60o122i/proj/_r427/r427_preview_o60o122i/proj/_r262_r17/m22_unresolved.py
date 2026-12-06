#!/usr/bin/env python3
# R262 m22: 定性质 0x5df100 / 0x5df104 —— 它们是 .text 内 193 字节 0x02 数据串，两个 "jmp" 是表内字节巧合
import json,re,hashlib,pefile
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n): return BUF[T.PointerToRawData+(va-TB):T.PointerToRawData+(va-TB)+n]
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]
starts=sorted(INS)
# 0x02 连续串的边界
lo=0x5df100
while raw(lo-1,1)==b"\x02": lo-=1
hi=0x5df100
while raw(hi,1)==b"\x02": hi+=1
# 谁把 0x5df100/0x5df104 当目标
refs=[(a,INS[a][1],INS[a][0]) for a in starts if re.match(r'^(call|jmp)\s+0x5df10[04]$',INS[a][1])]
# 这些引用所在的字节是否落在 4 字节 .text 指针表的项内：检查 0x5df09e..0x5df0ad 的 dword 值
dw={hex(a):hex(int.from_bytes(raw(a,4),'little')) for a in range(0x5df09c,0x5df0b4,4)}
# 结论判据：0x5df100 处不是任何函数（其前后 193 字节全为 0x02），且引用它的 “jmp” 字节串位于一个
# dword 常量表内部（表项值指向 .text 地址 0x5deb90 / 0x5debd4 / 0x5def17）
tbl=[a for a in range(0x5df0a0,0x5df0ac,4) if 0x401000<=int.from_bytes(raw(a,4),'little')<0x7e038d]
sel={"exe_sha256":SHA,"zero02_run":[hex(lo),hex(hi),hi-lo],
     "refs":[[hex(a),t,bytes(b).hex()] for a,t,b in refs],
     "dwords_near":dw,"table_dword_starts":[hex(a) for a in tbl],
     "is_func_entry":any(0x5df100==a for a in starts),
     "ref_bytes_in_table":[[hex(a)] for a,t,b in refs if any(x<=a<x+4 for x in tbl)]}
print(json.dumps(sel,indent=1))
json.dump(sel,open(BASE+"/_r262_r17/m22_unresolved.json","w"),indent=1)
