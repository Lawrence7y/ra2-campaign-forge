#!/usr/bin/env python3
# R293AA 审计结论复算：逐裸字节命中点归属解码，独立验证地面真值分布。
# 不用 insn.tsv（其在 0x5a0fff 解码失步），直接从 gamemd.exe 逐点 Capstone 解码。
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_AC_WRITE

EXE='ra2bench/gamemd.exe'
data=open(EXE,'rb').read()
sha=hashlib.sha256(data).hexdigest()
IMAGE_BASE=0x400000
P=[];F=[]
def chk(n,c,d=''):
    (P if c else F).append(n); print(('PASS' if c else 'FAIL'),n,d)

# 节表（pefile）确定 .text 边界
try:
    import pefile
    pe=pefile.PE(data)
    text=[s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'][0]
    t_va=IMAGE_BASE+text.VirtualAddress
    t_raw=text.PointerToRawData
    t_size=text.SizeOfRawData
    print('TEXT', hex(t_va), hex(t_raw), hex(t_size))
except Exception as e:
    print('PEFILE_ERR',repr(e)); t_va=IMAGE_BASE+0x1000; t_raw=0x400; t_size=0x3d0000

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
pat=b'\xdc\xc2\x89\x00'
# 全部裸字节命中
hits=[]; i=0
while True:
    j=data.find(pat,i)
    if j<0: break
    hits.append(j); i=j+1
chk('raw_hits_227',len(hits)==227,str(len(hits)))

# 逐命中点：往前最多 12 字节尝试起点，选一条覆盖该点且操作数含 disp=0x89c2dc 的指令
from collections import Counter
mnem=Counter(); unattributed=[]; writes=0; detail_rows=[]
for h in hits:
    found=None
    for back in range(0,13):
        st=h-back
        if st<0: continue
        # 最多解码 16 字节
        for ins in md.disasm(data[st:st+16], IMAGE_BASE+st):
            if ins.address <= IMAGE_BASE+h < ins.address+ins.size:
                # 该指令覆盖命中点，检查是否含 0x89c2dc 内存操作数
                has=False; is_write=False
                for op in ins.operands:
                    if op.type==CS_OP_MEM and op.mem.disp==0x89c2dc:
                        has=True
                        if op.access & CS_AC_WRITE: is_write=True
                if has:
                    found=(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str,is_write)
                    break
        if found: break
    if found:
        mnem[found[2]]+=1
        if found[4]: writes+=1
        detail_rows.append(found)
    else:
        unattributed.append(h)

print('MNEMONIC_DIST',dict(mnem))
print('WRITE_COUNT',writes,'UNATTRIBUTED',len(unattributed),[hex(x) for x in unattributed[:10]])
# 关键断言：mov 64（1 写 + 63 读）、imul 163、add 0
chk('mov_total_64',mnem.get('mov',0)==64,str(mnem.get('mov',0)))
chk('imul_total_163',mnem.get('imul',0)==163,str(mnem.get('imul',0)))
chk('add_total_0',mnem.get('add',0)==0,str(mnem.get('add',0)))
chk('write_count_1',writes==1,str(writes))
chk('all_attributed',len(unattributed)==0,str(len(unattributed)))
chk('sum_227',sum(mnem.values())==227,str(sum(mnem.values())))

# 唯一写指令必须是 42ac60 a3dcc28900
wr=[r for r in detail_rows if r[4]]
print('WRITE_ROW',[(hex(r[0]),r[1],r[2],r[3]) for r in wr])
chk('write_is_42ac60',len(wr)==1 and wr[0][0]==0x42ac60 and wr[0][1]=='a3dcc28900')

# 所有命中必须落在 .text VA 区间
text_hits=[h for h in hits if t_va<=IMAGE_BASE+h<t_va+t_size]
chk('all_hits_in_text',len(text_hits)==len(hits),'text=%d total=%d'%(len(text_hits),len(hits)))

# 0x5a0fff 失步核验：从精确起点解码应为 imul，disp32 为 dcc28900
ins_list=list(md.disasm(data[0x5a0fff-IMAGE_BASE:0x5a0fff-IMAGE_BASE+8], 0x5a0fff))
found=(hex(ins_list[0].address),ins_list[0].bytes.hex(),ins_list[0].mnemonic,ins_list[0].op_str) if ins_list else None
print('0x5a0fff_INSN',found)
chk('0x5a0fff_is_imul',found is not None and found[2]=='imul' and found[1]=='0faf05dcc28900',str(found))

chk('POS_ALWAYS_TRUE',1==1,'正控框架可用')
chk('NEG_89c2dd_zero',b'\xdd\xc2\x89\x00' not in data,'负控 0x89c2dd 零命中')

print('RESULT',len(P),'PASS',len(F),'FAIL')
import json
json.dump({'pass':P,'fail':F,'sha':sha,'mnemonic':dict(mnem),'write_rows':[[hex(r[0]),r[1],r[2],r[3]] for r in wr],
           'detail':[[hex(r[0]),r[1],r[2],r[3],r[4]] for r in detail_rows]},
          open('_r293/r293aa/audit_recalc.json','w'),ensure_ascii=False,indent=1)
sys.exit(1 if F else 0)
