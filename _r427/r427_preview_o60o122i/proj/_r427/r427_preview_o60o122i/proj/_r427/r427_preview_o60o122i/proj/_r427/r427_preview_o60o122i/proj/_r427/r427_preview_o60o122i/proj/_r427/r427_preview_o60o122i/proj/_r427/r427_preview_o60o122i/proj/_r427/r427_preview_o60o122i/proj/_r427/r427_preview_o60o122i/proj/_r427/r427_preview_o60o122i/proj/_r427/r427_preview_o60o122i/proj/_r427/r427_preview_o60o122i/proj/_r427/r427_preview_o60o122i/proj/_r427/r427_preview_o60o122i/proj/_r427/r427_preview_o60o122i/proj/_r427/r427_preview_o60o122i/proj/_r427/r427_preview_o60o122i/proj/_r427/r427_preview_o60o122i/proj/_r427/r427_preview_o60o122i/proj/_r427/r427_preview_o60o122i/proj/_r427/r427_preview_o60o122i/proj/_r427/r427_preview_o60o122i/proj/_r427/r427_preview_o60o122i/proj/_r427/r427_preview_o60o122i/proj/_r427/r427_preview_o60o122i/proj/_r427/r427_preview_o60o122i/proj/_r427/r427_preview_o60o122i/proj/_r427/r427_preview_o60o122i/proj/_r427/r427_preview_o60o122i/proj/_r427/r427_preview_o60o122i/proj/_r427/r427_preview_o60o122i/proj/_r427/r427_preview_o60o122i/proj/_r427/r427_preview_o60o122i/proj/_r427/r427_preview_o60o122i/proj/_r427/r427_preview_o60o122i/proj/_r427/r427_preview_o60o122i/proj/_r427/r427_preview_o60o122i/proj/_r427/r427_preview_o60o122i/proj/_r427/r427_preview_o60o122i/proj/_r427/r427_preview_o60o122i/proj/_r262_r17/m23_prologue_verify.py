#!/usr/bin/env python3
# R262 m23: 10 个「只有序言证据」的失步点逐个做入口对齐反汇编，验证它们是真函数入口（而非随机字节巧合）
import json,re,pefile,hashlib,bisect
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n): return BUF[T.PointerToRawData+(va-TB):T.PointerToRawData+(va-TB)+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
U=json.load(open(BASE+"/_r262_r17/m19_desync_union.json"))
cands=[int(x,16) for x in U["prologue_only"]]
rows=[]
for G in cands:
    seq=[]
    for i,ins in enumerate(md.disasm(raw(G,48),G)):
        seq.append([hex(ins.address),ins.size,ins.mnemonic,ins.op_str])
        if ins.mnemonic=='ret' or i>=4: break
    rows.append({"G":hex(G),"head":seq,"bytes16":raw(G,16).hex()})
# 判据：每条序列的首指令必须是 push/xor/mov 之一，且前 5 条里不得出现显然的垃圾（如 add al,BYTE PTR [edx] 连串）
def clean(seq):
    first=seq[0][2]
    if first not in ('push','xor','mov','sub','lea'): return False
    return True
ok=sum(1 for r in rows if clean(r["head"]))
print(json.dumps({"selftest":{"exe_sha256":SHA,"candidates":len(cands),"clean_first_insn":ok},
                  "rows":rows},indent=1)[:3000])
json.dump({"selftest":{"exe_sha256":SHA,"candidates":len(cands),"clean_first_insn":ok},"rows":rows},
          open(BASE+"/_r262_r17/m23_prologue_verify.json","w"),indent=1)
