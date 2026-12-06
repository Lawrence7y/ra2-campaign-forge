# -*- coding: utf-8 -*-
"""定位 0x66f7xx..0x66faxx 三个装载器调用者所属类：esi 来源、+0xcc8/+0xd1c/+0x1194/+0xbe4 归属、
   以及这些偏移在其他函数中的引用面（判类与排除）。"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
def lin(va,lim=6000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
R={}
for h in (0x66f6e4,0x66f731,0x66f760):
    I=lin(h)
    R['0x%06x'%h]={'lin_n':len(I),'span':I[-1].address+I[-1].size-h,
      'ret':[i.op_str for i in I if i.mnemonic in('ret','retn')],
      'head':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in I[:14]],
      'vtables':[('0x%06x'%i.address,i.op_str) for i in I if re.search(r'mov dword ptr \[e[a-z]{2}\], 0x7[0-9a-f]{5}',i.op_str)]}
# 偏移引用面：全 .text 里 [reg+off] 的出现次数与所属函数粗略统计
buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
def count_off(off):
    # 直接字节模式：8x 8x / 8x 8d ..
    pats=[bytes([0x80,off&0xff,off>>8]) if off<0x80 else None]
    pat=bytes([0x80,off&0xff,off>>8])
    n=0;i=0
    while True:
        i=buf.find(pat,i)
        if i<0: break
        n+=1;i+=1
    return n
R['off_counts']={hex(o):count_off(o) for o in (0xbe4,0xcc8,0xd1c,0x1194)}
# 谁写 0x7eac28 族表（TypeList/VC 之外）—— 反控：这三个宿主不装表
R['neg_hosts_no_vfptr']=all(not v['vtables'] for k,v in list(R.items()) if k.startswith('0x'))
json.dump(R,open('_r209/n23_class.json','w'),indent=1)
print(json.dumps(R,indent=1)[:3000])
