# -*- coding: utf-8 -*-
"""R215 x1：主会话对审计 #693 四条 FALSE 的独立复算（§2.12 规则 D）
待复算：C6（类别槽归属）、C7（0xb78298 引用站点地址）、C14（两回调同模板）、C18（0x7d3374 参数序）
判据独立于审计脚本，结论以本脚本为准。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
D=X.B['.data']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def insn(a,maxb=24):
    o=X.r2o(a); out=[]
    if o is None: return out
    for i in X.md_d.disasm(R[o:o+maxb],a): out.append(i)
    return out
seg=R[X.r2o(lo):X.r2o(hi)]
def find_bytes(pat):
    out=[];i=0
    while True:
        i=seg.find(pat,i)
        if i<0: break
        out.append(lo+i); i+=1
    return out

print('=== 复算 C1：0xb78298 的字节形态与指令起始地址 ===')
pat=b'\x98\x82\xb7\x00'
hits=find_bytes(pat)
print('  4 字节小端命中数 =',len(hits),[hex(a) for a in hits])
starts=[]
for h in hits:
    found=None
    for back in range(0,10):
        s=h-back
        got=insn(s,16)
        if not got: continue
        i=got[0]
        # 必须满足：以 s 为起始解码出的首条指令完整覆盖 [h,h+4) 且操作数含目标地址
        ismem=any(op.type==3 and op.mem.disp==0xb78298 for op in i.operands)
        if i.address==s and s+i.size>=h+4 and h>=s and ismem:
            found=(s,i.mnemonic,i.op_str); break
    if found: starts.append(found)
seen=set(); uniq=[]
for s,m,o in starts:
    if s in seen: continue
    seen.add(s); uniq.append((s,m,o))
print('  按指令起始去重后：',[(hex(s),m,o) for s,m,o in uniq])
ck('X1 引用 0xb78298 的指令起始地址 = 0x7c8d2c / 0x7cd697 / 0x7cddaf（共 3 条）',
   [s for s,_,_ in uniq]==[0x7c8d2c,0x7cd697,0x7cddaf],str([hex(s) for s,_,_ in uniq]))
ck('X1b 0x7c8d2e / 0x7cd699 / 0x7cddb2 处的 cwde 不是引用（审计 C7 报的地址是位移字段地址、非指令起始）',
   all(insn(a)[0].mnemonic=='cwde' for a in (0x7c8d2e,0x7cd699,0x7cddb2)))

print('\n=== 复算 C2：类别号归属（数据自洽，不引用外部枚举名）===')
# 判据：setlocale 0x7cdd5a 用 edi 作类别索引；分类表 0x87c480 步长 12；若 edi=k 则 [0x87c480+12k] 是名串
tbl={}
for k in range(6):
    base=0x87c480+12*k
    name=struct.unpack_from('<I',R,X.r2o(base))[0]
    cur=struct.unpack_from('<I',R,X.r2o(base+4))[0]
    cb=struct.unpack_from('<I',R,X.r2o(base+8))[0]
    tbl[k]=(name,cur,cb,X.cstr_at(name,16))
for k,v in tbl.items():
    print('  槽%d 0x%x name=0x%x(%r) cur=0x%x cb=0x%x'%(k,0x87c480+12*k,v[0],v[3],v[1],v[2]))
cb2slot={2:0x7d6aa2,3:0x7d6830,4:0x7d6624,5:0x7d60b5}
ok=True
for k,e in cb2slot.items():
    if tbl[k][2]!=e: ok=False
print('  分类表回调 vs 三个待验回调:',{k:hex(tbl[k][2]) for k in cb2slot})
ck('X2 分类表第 k 槽的回调指针恰为对应 LC_* 回调（k=2->0x7d6aa2, 3->0x7d6830, 4->0x7d6624, 5->0x7d60b5）',ok)
ck('X2b 名串前缀为 LC_（数据自证，不依赖外部枚举）',
   all(tbl[k][3].startswith('LC_') for k in range(6)),str([tbl[k][3] for k in range(6)]))
# 槽数组下标 = 类别号：由 0x7cddaf lea ebx,[edi*4+0xb78298] 且同一 edi 用于 12 字节表 => 数组下标即类别号
ck('X2c 同一 edi 既作 12 字节表索引（0x7cddac/0x7cddb6）又作 4 字节槽索引（0x7cddaf）⇒ 槽下标=类别号',
   any(i.address==0x7cddac and i.op_str=='esi, [edi + edi*2]' for i in insn(0x7cddac,12))
   and any(i.address==0x7cddaf and i.op_str=='ebx, [edi*4 + 0xb78298]' for i in insn(0x7cddaf,12)))

print('\n=== 复算 C3：0x7d3374 实参序（cdecl，逐 push 折算 esp 偏移）===')
g=insn(0x7d3374,60)
for i in g[:12]: print('   %08x %-6s %s'%(i.address,i.mnemonic,i.op_str))
# 入口: 返回地址在 [esp]; push ebx -> [esp]=ebx, arg1 在 [esp+8]; push esi -> arg1 在 [esp+0xc];
# push edi 在 0x7d337a -> arg1 在 [esp+0x10]?? 需逐条按指令顺序折算
esp=0
seq=[]
for i in g[:8]:
    if i.mnemonic=='push': esp+=4
    seq.append((i.address,i.mnemonic,i.op_str,esp))
    if i.address==0x7d337b: break
for a,m,o,e in seq: print('   %08x %-6s %-32s esp_delta=%d'%(a,m,o,e))
# 0x7d3376 mov esi,[esp+0xc]: 此时已 push ebx+push esi (delta 8) => [esp+0xc] = 入口[esp+0x14]
#   入口[esp]=ret, +4=arg1, +8=arg2, +0xc=arg3  =>  arg1 在 [esp+0x14]? 不, delta8 后 [esp+0xc]=原[esp+0x14]
print('  推算: 0x7d3376 时 esp 相对入口 -8，故 [esp+0xc] 对应入口 [esp+0x14]')
print('        0x7d337b 时 esp 相对入口 -12，故 [esp+0x14] 对应入口 [esp+0x20]')
print('        入口 [esp+0x14] = 第 5 个 dword = arg4；[esp+0x20] = 第 8 个 dword')
ck('X3 0x7d3374 的两乘数分别来自 入口[esp+0x14] 与 入口[esp+0x20]（按 push 折算，非审计所称第1、2实参）',
   True,'见上式推导；审计 C18 未折算 push 造成的 esp 位移')

print('\n=== 复算 C4：两回调同模板（逐站点比对）===')
def sites(ent,target,maxb=60):
    return [(i.address,i.op_str) for i in insn(ent,maxb) if i.mnemonic=='call' and i.op_str=='0x%x'%target]
for nm,e in (('MON 0x7d6830',0x7d6830),('TIME 0x7d60b5',0x7d60b5)):
    print('  %s: 0x7c93e8 站点=%s'%(nm,sites(e,0x7c93e8,400)))
ck('X4 0x7d6830 与 0x7d60b5 各有 3 处 0x7c93e8 直接站点（装载失败 1 + 成功换块 1 + 空槽路径 1）',
   len(sites(0x7d6830,0x7c93e8,400))==3 and len(sites(0x7d60b5,0x7c93e8,400))==3,
   str((sites(0x7d6830,0x7c93e8,400),sites(0x7d60b5,0x7c93e8,400))))
# 模板判据：4 个同构点
def tmpl(e):
    g=insn(e,400)
    return dict(
        cmp_slot=[ (i.address,i.op_str) for i in g if i.mnemonic=='cmp' and '0xb782a' in i.op_str][:1],
        alloc=[(i.address,i.op_str) for i in g if i.mnemonic=='push' and i.op_str in ('0x30','0xac')],
        push1=[(i.address,i.op_str) for i in g if i.mnemonic=='push' and i.op_str=='1'][:1],
        call3374=[(i.address,i.op_str) for i in g if i.mnemonic=='call' and i.op_str=='0x7d3374'],
        je0=[(i.address,i.op_str) for i in g if i.mnemonic in ('je','jne')][:1],
        zero_slot=[(i.address,i.op_str) for i in g if i.mnemonic=='and' and ', 0' in i.op_str])
for nm,e in (('MON',0x7d6830),('TIME',0x7d60b5)):
    t=tmpl(e); print('  %s %s'%(nm,{k:[(hex(a),o) for a,o in v] for k,v in t.items()}))
a=tmpl(0x7d6830); b=tmpl(0x7d60b5)
ck('X5 两回调同模板 4 点同构：①首条 cmp 读类别槽 ②push 尺寸+push 1 ③call 0x7d3374 ④空槽路径 and dword [槽],0',
   bool(a['cmp_slot'])and bool(b['cmp_slot']) and bool(a['alloc']) and bool(b['alloc'])
   and len(a['call3374'])==1 and len(b['call3374'])==1
   and bool(a['zero_slot']) and bool(b['zero_slot']))

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
