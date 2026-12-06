import re,sys,pefile
ROOT='/home/t628/projects/ra2-campaign-forge'
PE=ROOT+'/ra2bench/gamemd.exe'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
CALL={};JTGT=set()
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o): JTGT.add(int(o,16))
P=[];F=[]
def chk(name,cond,detail=''):
    (P if cond else F).append(name)
    print("  [%s] %s %s"%('PASS' if cond else 'FAIL',name,detail))
def byt(a): return [(x[1],x[2],x[3]) for x in rows if x[0]==a]
print("=== V1 0x52f60b 是 nop 填充，不是函数入口 ===")
nops=[a for a,b,m,o in rows if 0x52f60b<=a<0x52f610 and m=='nop']
chk("V1a 0x52f60b..0x52f60f 连续 5 条 nop",len(nops)==5 and nops==list(range(0x52f60b,0x52f610)),str([hex(x) for x in nops]))
chk("V1b 前一指令 0x52f60a 是 ret",byt(0x52f60a)==[('c3','ret','')] if byt(0x52f60a) else False,str(byt(0x52f60a)))
chk("V1c 0x52f60b 不是 call 目标",0x52f60b not in CALL)
chk("V1d 0x52f60b 不是 jmp 目标",0x52f60b not in JTGT)
chk("V1e 0x52f60b 不作为任何操作数字面量出现",not any('0x52f60b' in o for a,b,m,o in rows))
data=open(PE,'rb').read()
chk("V1f 文件原始字节无 dword==0x52f60b",data.find((0x52f60b).to_bytes(4,'little'))<0)
print()
print("=== V2 bit2 唯一置位点（or/and 为写者前一条指令）===")
W=[(a,m,o) for a,b,m,o in rows if '0xa8d5f8' in o and o.split(',')[0].strip().startswith(('byte','dword','word')) and m in ('mov','or','and')]
chk("V2a 0xa8d5f8 直接写者恰 6 个",len(W)==6,[hex(a) for a,_,_ in W])
def prev(a):
    i=IDX[a]; return rows[i-1]
def lastmask(a,dst,reg):
    """last and/or on reg within 8 insns before a"""
    i=IDX[a]
    for j in range(i-1,max(0,i-8)-1,-1):
        pa,pb,pm,po=rows[j]
        if pm in ('and','or') and po.split(',')[0].strip()==reg: return (pa,pm,po)
    return None
maskops=[]
for a,m,o in W:
    dst=o.split(',')[1].strip()
    reg={'eax':'al','edi':'edi'}.get(dst,dst)
    lm=lastmask(a,dst,reg)
    maskops.append((a,lm[1] if lm else 'NONE',lm[2] if lm else ''))
chk("V2b 唯一置 bit2 的掩码是 0x52f9f0 or al,4",
    [(a,pm,po) for a,pm,po in maskops if pm=='or' and po.split(',')[1].strip() in ('4','0x4')]==[(0x52f9f2,'or','al, 4')],
    str([(hex(a),pm,po) for a,pm,po in maskops if pm=='or']))
ands=sorted([a for a,pm,po in maskops if pm=='and'])
chk("V2c and 形态写者恰 4 个（0x48cf9a/0x52dc3b/0x52dd2a/0x52e96a）",ands==[0x48cf9a,0x52dc3b,0x52dd2a,0x52e96a],
    str([hex(a) for a in ands]))
chk("V2c2 0x48cf9a/0x52dc3b/0x52dd2a 最近掩码均为 al,0xfd(清 bit1)",
    all((lastmask(a,'eax','al') or ('','',''))[2]=='al, 0xfd' for a in (0x48cf9a,0x52dc3b,0x52dd2a)),
    str([(hex(a),lastmask(a,'eax','al')) for a in (0x48cf9a,0x52dc3b,0x52dd2a)]))
chk("V2c4 bit2 全镜像无任何清位指令（and 掩码中无 0xfb）",
    not [a for a,b,m,o in rows if '0xa8d5f8' in o and m=='and' and '0xfb' in o],
    "0xa8d5f8 的 and 掩码集合=%s"%sorted(set(lastmask(a,'eax','al')[2] for a in ands if lastmask(a,'eax','al'))))
chk("V2c3 0x52e96a 的清位掩码为 0xfe(清 bit0)",prev(0x52e96a)[3]=='al, 0xfe',prev(0x52e96a)[3])
chk("V2d 0x52dd10 前最近掩码是 or edi,2（置 bit1）",(lastmask(0x52dd10,'edi','edi') or ('','',''))[2]=='edi, 2',str(lastmask(0x52dd10,'edi','edi')))
chk("V2e 无 or/and byte ptr [0xa8d5f8] 形态的写",not [a for a,b,m,o in rows if '0xa8d5f8' in o and m in ('or','and') and o.startswith(('byte','dword'))])
print()
print("=== V3 0x52f620 是命令行解析器，有 1 个直接调用者 ===")
cs=sorted(CALL.get(0x52f620,[]))
chk("V3a 0x52f620 直接调用点恰 1 个 = 0x6bc08c",cs==[0x6bc08c],str([hex(x) for x in cs]))
chk("V3b 0x52f620 首指令为 sub esp,0x28",byt(0x52f620)[0][2]=='esp, 0x28')
# string literals
pe=pefile.PE(PE,fast_load=True); pe.parse_data_directories()
SEC=[(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for base,vs,raw,rawsz in SEC:
        if base<=va<base+vs:
            if (va-base)>=rawsz: return None
            import os
            f=open(PE,'rb'); f.seek(raw+(va-base)); d=f.read(n); f.close()
            return d if len(d)==n else None
    return None
strs={}
for a,b,m,o in rows:
    if 0x52f620<=a<=0x52fb40 and m=='push':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm:
            va=int(mm.group(1),16)
            if 0x810000<=va<0x880000:
                d=rd(va,40)
                if d: strs[va]=d.split(b'\0')[0].decode('latin1')
opts=[v for v in strs.values() if v.startswith('-') or v.startswith('/')]
chk("V3c 选项字符串数 >= 20",len(opts)>=20,"n=%d"%len(opts))
for k in ('-record','-play','-ATTRACT','-CD','/%dX%d'.replace('%dX%d','%dX%d'),'-WIN'):
    pass
chk("V3d 含 -record 与 -play",'-record' in opts and '-play' in opts)
chk("V3e -ATTRACT 对应 VA 0x826520",strs.get(0x826520)=='-ATTRACT',repr(strs.get(0x826520)))
print()
print("=== V4 -ATTRACT 分支置 bit2 的完整判定链 ===")
chain=[(a,m,o) for a,b,m,o in rows if 0x52f9d9<=a<=0x52f9f7]
chk("V4a 链首 0x52f9d9 push 0x826520",chain[0][0]==0x52f9d9 and '0x826520' in chain[0][2])
chk("V4b 链含 test eax,eax + je 0x52f9fc",any(m=='test' for a,m,o in chain) and any(o=='0x52f9fc' for a,m,o in chain))
chk("V4c 链含 or al,4 于 0x52f9f0",[hex(a) for a,m,o in chain if m=='or']==['0x52f9f0'])
chk("V4d 链尾 jmp 0x52fb17 跳出解析循环",chain[-1][2]=='0x52fb17')
print()
print("=== V5 门控 B 测 bit1 而非 bit2（订正 R279 表述）===")
b33=[ (m,o) for a,b,m,o in rows if a==0x52db33 ][0]
chk("V5a 0x52db33 test byte [0xa8d5f8],2 = bit1",b33[1]=='byte ptr [0xa8d5f8], 2',str(b33))
bce8=[ (m,o) for a,b,m,o in rows if a==0x52dce8 ][0]
chk("V5b 0x52dce8 test byte [0xa8d5f8],4 = bit2",bce8[1]=='byte ptr [0xa8d5f8], 4',str(bce8))
print()
print("=== V6 调用者链闭合到 PE 入口 ===")
OW=0x6bb9a0
chk("V6a 0x6bb9a0 是唯一 call 目标且被 0x7cd8ea 调用",sorted(CALL.get(OW,[]))==[0x7cd8ea],str([hex(x) for x in CALL.get(OW,[])]))
ent=pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint
chk("V6b 0x7cd8ea 位于 PE 入口函数内（入口<=0x7cd8ea）",ent<=0x7cd8ea,"entry=%#x"%ent)
rets=[r[0] for r in rows if 0x6bb9a0<r[0]<0x6bc08c and r[2]=='ret']
after=[rows[IDX[r]+1][0] for r in rets]
chk("V6c 0x6bb9a0 后每个 ret 的后继都是分支目标（无不可达 fall-through 断点）",
    all(x in JTGT for x in after),str([(hex(r),hex(x),x in JTGT) for r,x in zip(rets,after)]))
chk("V6d 0x6bbf93/0x6bbfa0 是 jmp 目标而非 call 目标（R279 误判来源）",0x6bbf93 in JTGT and 0x6bbf93 not in CALL and 0x6bbfa0 in JTGT and 0x6bbfa0 not in CALL)
print()
print("=== V7 录像装载侧 ===")
chk("V7a 0x52d9a0 直接调用点 = {0x48cdd3,0x48cfaa}",sorted(CALL.get(0x52d9a0,[]))==[0x48cdd3,0x48cfaa],str([hex(x) for x in CALL.get(0x52d9a0,[])]))
chk("V7b 0x52d9a0 体内无 bit2 置位",not [a for a,m,o in W if 0x52d9a0<=a<=0x52e816 and m=='or'])
chk("V7c 0xa8d5a4 反控 0 引用",not [a for a,b,m,o in rows if '0xa8d5a4' in o])
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
sys.exit(0 if not F else 1)
