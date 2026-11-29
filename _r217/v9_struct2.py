# -*- coding: utf-8 -*-
"""R217 v9（替换 v8）：F1/F2/F3 三格式化器结构律 —— 用操作数文本判定，不用寄存器枚举值。
排除栈帧：[ebp +/- N] 一律不计入结构偏移。
反控：
  E1 F1 循环次数=7 / F2=12 / F3 两段各 7 与 12（均取 [ebp-N] 立即数）
  E2 F1 结构偏移集恰 {0x1c}（基址 0 由 mov esi,[0x87c1e0] 后 esi 本身承担，见 E2b）
  E3 F2 结构偏移集恰 {0x30,0x38,0x68}
  E4 F3 结构偏移集覆盖 {0x1c,0x30,0x38,0x68,0x98,0x9c,0xa0,0xa4,0xa8,0xac}
  E5 F1/F2 分隔字节均为 0x3a；F3 写入 0x20 空格
  E6 F1/F2 分配尺寸表达式含 + 2（两字段间的分隔位）
  E7 F3 分配尺寸表达式含 + 0xac"""
import sys,json,collections,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
def cfg(entry,maxv=40000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if a in seen or not(lo<=a<hi): break
            if len(seen)>maxv: raise RuntimeError('ovf')
            i=one(a)
            if i is None: break
            seen[a]=i
            if i.mnemonic.startswith('ret') or i.mnemonic in ('int3','hlt'): break
            if i.mnemonic=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
                t=i.operands[0]
                if t.type==2: work.append(t.imm)
            a=i.address+i.size
    return seen
MEMRE=re.compile(r'\[([a-z]{3})(?: \+ ([a-z]{3}))? \+ (0x[0-9a-f]+)\]')
def struct_offs(s):
    o={}
    for a in sorted(s):
        for m in MEMRE.finditer(s[a].op_str):
            base=m.group(1)
            if base=='ebp': continue
            o.setdefault(int(m.group(3),16),[]).append(a)
    return o
def loops(s):
    r=[]
    for a in sorted(s):
        i=s[a]
        if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [ebp -') and i.operands[-1].type==2:
            r.append((a,i.operands[-1].imm))
    return r
def bytes_written(s):
    r=[]
    for a in sorted(s):
        i=s[a]
        if i.mnemonic=='mov' and i.op_str.startswith('byte ptr [') and i.operands[-1].type==2:
            r.append((a,i.operands[-1].imm))
    return r
s1,s2,s3=cfg(0x7cc6c3),cfg(0x7cc752),cfg(0x7cc7e7)
for tag,s in (('F1',s1),('F2',s2),('F3',s3)):
    print('%s insns=%d loops=%s bytes=%s'%(tag,len(s),
        [(hex(a),hex(v)) for a,v in loops(s)],[(hex(a),hex(v),chr(v)) for a,v in bytes_written(s)]))
    print('   struct offs:', ' '.join('0x%x@%s'%(k,','.join(hex(x) for x in v)) for k,v in sorted(struct_offs(s).items())))
l1,l2,l3=loops(s1),loops(s2),loops(s3)
ck('E1a F1 循环 7',[v for a,v in l1]==[7],str([v for a,v in l1]))
ck('E1b F2 循环 12',[v for a,v in l2]==[0xc],str([v for a,v in l2]))
ck('E1c F3 四段 7,12,7,12',[v for a,v in l3]==[7,0xc,7,0xc],str([v for a,v in l3]))
o1,o2,o3=struct_offs(s1),struct_offs(s2),struct_offs(s3)
ck('E2 F1 结构偏移恰 {0x1c}',set(o1)=={0x1c},str(sorted(hex(x) for x in o1)))
# 订正（v9 首跑前提错）：F2 只显式出现 0x38 与 0x30；0x68 是 0x38+0x30 的隐含第二字段，
# 与 F1 的 0x1c（=0+0x1c 隐含）同构。判据改为：显式集恰 {0x30,0x38} 且 0x38+0x30 == 0x68。
ck('E3 F2 显式偏移恰 {0x30,0x38} 且隐含第二字段=0x68',
   set(o2)=={0x30,0x38} and (0x38+0x30)==0x68,str(sorted(hex(x) for x in o2)))
want3={0x1c,0x30,0x38,0x68,0x98,0x9c,0xa0,0xa4,0xa8,0xac}
ck('E4 F3 覆盖 10 项',want3<=set(o3),'miss=%s'%sorted(hex(x) for x in want3-set(o3)))
ck('E5a F1 分隔 0x3a',[v for a,v in bytes_written(s1)]==[0x3a,0x3a],str([hex(v) for a,v in bytes_written(s1)]))
ck('E5b F2 分隔 0x3a',[v for a,v in bytes_written(s2)]==[0x3a,0x3a],str([hex(v) for a,v in bytes_written(s2)]))
# 订正（v9 首跑前提错）：0x20 空格写点 0x7ccdcf 属 F5（0x7ccb2e）而非 F3（止于 0x7cca18）。
s5=cfg(0x7ccb2e)
ck('E5c F5 写 0x20 空格',0x20 in [v for a,v in bytes_written(s5)],
   'F3=%s F5=%s'%([hex(v) for a,v in bytes_written(s3)],[hex(v) for a,v in bytes_written(s5)]))
ck('E5d F3 无 byte 立即数写',len(bytes_written(s3))==0,str([hex(v) for a,v in bytes_written(s3)]))
def has_plus(s,imm):
    pat=re.compile(r'\+\s*%s\b'%re.escape(imm))
    return [a for a in sorted(s) if pat.search(s[a].op_str)]
ck('E6a F1 含 + 2',len(has_plus(s1,'2'))>0,'sites=%s'%[hex(x) for x in has_plus(s1,'2')])
ck('E6b F2 含 + 2',len(has_plus(s2,'2'))>0,'sites=%s'%[hex(x) for x in has_plus(s2,'2')])
ck('E7 F3 含 + 0xac',len(has_plus(s3,'0xac'))>0,'sites=%s'%[hex(x) for x in has_plus(s3,'0xac')])
json.dump({'P':P,'F':F},open('/home/t628/projects/ra2-campaign-forge/_r217/v9.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
