import re,json
# 自抓错订正：m7 用「按第一个逗号切 dst/src」判读写，对 FPU 单操作数指令全错
# （fdivl mem / fldl mem / fildl mem 无逗号 ⇒ 整句落 dst 被判 W）。
# 本脚本改用助记符表判定，重算 R/W 并与执行卡 A 的 census.json 逐槽比对。
LO,HI=0xabefc0,0xabf018
W_MN={'mov','movl','fstp','fstpl','fstps','fst','faddp','fmulp','fsubp','fdivp','or','and','xor','add','sub','inc','dec','movzx','movsx','setne','setg','sete','stos','movsw','movsb','movsl','rep'}
READ_MN={'fldl','flds','fildl','fild','fdiv','fdivl','fmul','fmull','fsubl','fsubl' ,'fcom','fcoms','fcompl','fadd','faddl','fsub','fsubs','test','cmp','lea','push'}
RD_WO_MEM={'fstp','fstpl','fstps','faddp','fmulp','fsubp','fdivp'}
# 规则：含逗号 → dst 侧写、src 侧读；无逗号 → 查助记符：以 f 开头且属「存储类」=W，属「装载/运算类」=R，其余按 CISC 单操作数（inc/dec/not/neg）=W
linepat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
immre=re.compile(r'0x([0-9a-f]{4,8})\b')
census={}
for ln in open('/tmp/text_r262_a.txt','r',errors='replace'):
    m=linepat.match(ln)
    if not m: continue
    va=int(m.group(1),16); txt=m.group(3).strip()
    mn=txt.split()[0] if txt else ''
    if ',' in txt:
        dst,src=txt.split(',',1); parts=((dst,'W'),(src,'R'))
    else:
        mnc=mn.split()[0]
        kind='W' if (mnc in ('fstp','fstpl','fstps','fst','faddp','fmulp','inc','dec','not','neg','stos')) else 'R'
        parts=((txt,kind),)
    for part,k in parts:
        for mm in immre.finditer(part):
            v=int(mm.group(1),16)
            if LO<=v<=HI:
                e=census.setdefault('%08x'%v,{'W':set(),'R':set()})
                e[k].add('%08x'%va)
out={s:{'W':sorted(v['W']),'R':sorted(v['R']),'n':len(v['W'])+len(v['R'])} for s,v in census.items()}
tw=sum(len(v['W']) for v in out.values()); tr=sum(len(v['R']) for v in out.values())
print('slots=%d refs=%d  W=%d R=%d'%(len(out),tw+tr,tw,tr))
for s in sorted(out): print('  %s W=%s R=%s'%(s,out[s]['W'],out[s]['R']))
A=json.load(open('_r263/A_cluster/census.json'))
d=[]
for s,v in sorted(out.items()):
    a=A.get(s) or A.get('0x'+s)
    if not a: d.append((s,'MISSING')); continue
    if a['count']!=v['n']: d.append((s,'A=%d mine=%d'%(a['count'],v['n'])))
    # site sets
    asites=set()
    for st in a['sites']:
        asites.add(st['insn_va'] if isinstance(st,dict) and 'insn_va' in st else (st[0] if isinstance(st,(list,tuple)) else str(st)))
    mine=set(v['W'])|set(v['R'])
    a2={'0x'+x if not x.startswith('0x') else x for x in asites}
    m2={'0x'+x for x in mine}
    if a2!=m2: d.append((s,'sites diff +%r -%r'%(sorted(m2-a2)[:3],sorted(a2-m2)[:3])))
print('diff vs A:',d if d else 'NONE (counts and site sets identical)')
json.dump({'slots':out,'diff':d},open('_r263/m17_rw_fix.json','w'),indent=1)
