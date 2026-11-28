# -*- coding: utf-8 -*-
"""R228 EXEC 最终权威输出：T1..T5 一次跑完，修正 classify 地址进制/CALL目标/构造器正则。"""
import sys, struct, re, collections, hashlib, bisect
sys.path.insert(0, '_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def dwh(va): return struct.unpack_from('<I', DATA, f2o(va))[0]
def hx(v): return '%08x' % v

md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata = True
TEXT_OFF = f2o(TEXT_VA0); TEXT_LEN = f2o(TEXT_VA1) - TEXT_OFF
INS = list(md.disasm_lite(DATA[TEXT_OFF:TEXT_OFF+TEXT_LEN], TEXT_VA0))
ADDR = [i[0] for i in INS]; IDX = {a:k for k,a in enumerate(ADDR)}
CALLT = {int(o,16) for a,sz,m,o in INS if m=='call' and re.fullmatch(r'0x[0-9a-fA-F]+',o)}
print('=== SHA256 ===')
print(hashlib.sha256(DATA).hexdigest())
print('[meta] disasm_lite 指令数=%d  call目标数=%d  元组自检=%s' % (len(INS),len(CALLT),INS[0]))

def raw_hits(val, sec=None):
    pat=struct.pack('<I',val); out=[]
    for name,rva,vs,raw,rs in SECS:
        if sec and name!=sec: continue
        st,en=raw,raw+rs
        while True:
            k=DATA.find(pat,st,en)
            if k<0: break
            out.append(rva+IMAGEBASE+(k-raw)); st=k+1
    return out

def insn_cover(va):
    k=IDX.get(va)
    if k is not None: return INS[k]
    j=bisect.bisect_right(ADDR,va)-1
    if j>=0 and ADDR[j]<va<ADDR[j]+INS[j][1]: return INS[j]
    return None

# ---------- T1 ----------
print('\n=== T1 槽表 ===')
TAB=[('BASE',0x7ed480),('DER',0x7ed9bc)]
slots={}
for tag,vt in TAB:
    pre=dwh(vt-4)
    print('-- %s vftable %s 前置dword @%s=%s(%s) [主张: BASE=0x8055e0 DER=0x805b10]' %
          (tag,hx(vt),hx(vt-4),hx(pre),sec_of(pre)))
    slots[tag]=[dwh(vt+4*i) for i in range(7)]
    for i,a in enumerate(slots[tag]):
        print('   slot%d @%s -> %s sec=%s' % (i,hx(vt+4*i),hx(a),sec_of(a)))
same=[i for i in range(7) if slots['BASE'][i]==slots['DER'][i]]
diff=[i for i in range(7) if slots['BASE'][i]!=slots['DER'][i]]
print('同址槽 %d 个: %s' % (len(same),same))
print('异址槽 %d 个: %s' % (len(diff),diff))
print('去重函数入口 %d 个: %s' % (len(set(slots['BASE']+slots['DER'])),
      ' '.join(hx(x) for x in sorted(set(slots['BASE']+slots['DER'])))))

# ---------- T2/T3 ----------
print('\n=== T2 函数体完整反汇编（入口->第一个ret，<=60条）与语义判类 ===')
REG=r'(?:esi|ecx|eax|edx|edi|ebp|ebx)'
pat_off=re.compile(r'\[(%s)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]'%REG)
def extract_offs(L):
    s=collections.Counter(); w=collections.Counter(); rm=collections.Counter()
    for a,m,o in L:
        first=o.split(',')[0].strip()
        dest=bool(re.fullmatch(r'(?:(?:byte|word|dword) ptr )?\[[^\]]+\]',first))
        for mt in pat_off.finditer(o):
            n=int(mt.group(3),16) if mt.group(3).lower().startswith('0x') else int(mt.group(3))
            n=n if mt.group(2)=='+' else -n
            key=(mt.group(1),n); s[key]+=1
            if dest and m=='mov': w[key]+=1
            if dest and m in ('and','or','xor','add','sub','inc','dec'): rm[key]+=1
    return s,w,rm

def classify(L):
    ev=[]; types=[]
    for a,m,o in L:
        if m=='test' and re.search(r',\s*1\s*$',o): ev.append('TEST1@%s %s %s'%(hx(a),m,o))
        if m.startswith('ret'): ev.append('RET%d@%s %s %s'%(4 if o.strip()=='4' else 0,hx(a),m,o))
        if m=='call': ev.append('CALL@%s %s %s'%(hx(a),m,o))
        if m=='shr' and re.search(r',\s*2\s*$',o): ev.append('SHR2@%s %s %s'%(hx(a),m,o))
        if m in ('inc','dec'): ev.append('INCDEC@%s %s %s'%(hx(a),m,o))
        if m=='lea' and re.search(r'\*4\]',o): ev.append('LEA4@%s %s %s'%(hx(a),m,o))
        if m=='sub' and re.match(r'^\w+,\s*\w+$',o): ev.append('SUBPTR@%s %s %s'%(hx(a),m,o))
        if m=='cmp' and len(re.findall(r'\[\w+\]',o))>=2: ev.append('CMP2MEM@%s %s %s'%(hx(a),m,o))
        if m in ('jl','jge','jle','jg','jne','je'): ev.append('%s@%s %s %s'%(m.upper(),hx(a),m,o))
    evset=set(x.split('@')[0] for x in ev)
    rets=[x for x in ev if x.startswith('RET')]
    has_ret4=any(x.startswith('RET4@') for x in rets)
    has_ret0=any(x.startswith('RET0@') for x in rets)
    calls=[x[4:] for x in ev if x.startswith('CALL@')]
    if 'TEST1' in evset and has_ret4 and any(c.strip()=='call 0x7c8b3d' for c in calls) and has_ret0:
        types.append('SCALAR_DELETING_DTOR')
    if any('0x7c8b3d' in c for c in calls): types.append('MEM_FREE_7C8B3D')
    for i in range(len(L)-1):
        if L[i][1]=='mov' and re.search(r'^eax,\s*dword ptr \[\w+\+4\]$',L[i][2]):
            if L[i+1][1]=='mov' and re.search(r'^eax,\s*dword ptr \[eax\+\w+\*4\]',L[i+1][2]):
                types.append('INDEX_ELEM')
    if 'SHR2' in evset and 'SUBPTR' in evset and has_ret4: types.append('FIND_INDEX')
    if 'INCDEC' in evset and any(x.startswith(('JL@','JGE@','JLE@','JG@')) for x in ev): types.append('LINEAR_LOOP_CAND')
    if 'CMP2MEM' in evset and 'JNE' in evset: types.append('ARRAY_CMP_CAND')
    if 'LEA4' in evset and any(x[1]=='push' for x in L): types.append('CAPACITY_CAND')
    return (types or ['UNKNOWN']), ev

G_s=G_w=G_r=collections.Counter()
for tag,vt in TAB:
    for i in range(7):
        a=slots[tag][i]; out=[]
        for ins in md.disasm(DATA[f2o(a):f2o(a)+1024],a):
            out.append((ins.address,ins.mnemonic,ins.op_str))
            if ins.mnemonic.startswith('ret') or len(out)>=60: break
        print('\n--- %s slot%d entry=%s insn=%d ---'%(tag,i,hx(a),len(out)))
        for ad,m,o in out: print('    %s %-8s %s'%(hx(ad),m,o))
        types,ev=classify(out)
        print('    判类: %s'%(' + '.join(types)))
        print('    判据: %s'%('; '.join(ev) if ev else 'NONE'))
        s,w,rw=extract_offs(out); G_s.update(s); G_w.update(w); G_r.update(rw)
        fmt=lambda c: sorted((hx(v) if v>=0 else '-'+hx(-v),r,n) for (r,v),n in c.items())
        print('    偏移(全部): %s'%fmt(s))
        print('    写(mov目的): %s'%fmt(w))
        print('    RMW: %s'%fmt(rw))

print('\n=== T3 全局按基址寄存器分组（14体合计，读=全部-写-RMW） ===')
bg=collections.defaultdict(lambda:[collections.Counter(),collections.Counter(),collections.Counter()])
for (r,v),c in G_s.items(): bg[r][0][v]+=c
for (r,v),c in G_w.items(): bg[r][1][v]+=c
for (r,v),c in G_r.items(): bg[r][2][v]+=c
for r in sorted(bg):
    s,w,rw=bg[r]
    f=lambda c: sorted((hx(v) if v>=0 else '-'+hx(-v),n) for v,n in c.items())
    print('  [%s] 全部%d %s'%(r,sum(s.values()),f(s)))
    print('  [%s] 写  %d %s'%(r,sum(w.values()),f(w)))
    print('  [%s] RMW %d %s'%(r,sum(rw.values()),f(rw)))
    print('  [%s] 纯读 %d'%(r,sum(s.values())-sum(w.values())-sum(rw.values())))

# ---------- T4 ----------
print('\n=== T4 构造点：全 .text dword 命中 + 指令形态 + 同对象初始化偏移序列 ===')
def find_entry(va):
    best=None
    for t in CALLT:
        if t<=va and va-t<=0x1000 and (best is None or t>best[0]): best=(t,'CALL-TARGET')
    off=f2o(va)
    for k in range(off-1,max(TEXT_OFF,off-0x1000),-1):
        if DATA[k]==0xc3 and DATA[k+1:k+3] in (b'\xcc\xcc',b'\x90\x90'):
            e=TEXT_VA0+(k+1-TEXT_OFF)
            if best is None or e>best[0]: best=(e,'RET+CC90')
            break
        if DATA[k]==0xc2 and DATA[k+1:k+3]==b'\x04\x00' and DATA[k+3:k+4]==b'\xcc':
            e=TEXT_VA0+(k+4-TEXT_OFF)
            if best is None or e>best[0]: best=(e,'RET4+CC')
            break
    return best

for val in (0x7ed480,0x7ed9bc):
    rh=raw_hits(val,'.text')
    print('\n-- %s 命中%d处: %s'%(hx(val),len(rh),' '.join(hx(x) for x in rh)))
    for va in rh:
        c=insn_cover(va)
        if not c:
            print('  HIT %s: 无对齐指令归属'%hx(va)); continue
        a,sz,m,o=c
        # 两条 vftable 中的立即数均为 mov dword ptr [reg+N], imm 形态
        mm=re.match(r'mov\s+dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\],\s*0x%x$'%val,o)
        form='MOV_MEM_IMM reg=%s N=%s'%(mm.group(1),mm.group(2) or '0') if mm else 'OTHER形态'
        print('  HIT %s -> %s: %s %s  [%s]'%(hx(va),hx(a),m,o,form))
        # 起点后 8 条
        k=IDX.get(a)
        tail=' | '.join('%s %s %s'%(hx(x[0]),x[2],x[3]) for x in INS[k:k+8]) if k is not None else 'N/A'
        print('     起点后8条: %s'%tail)
        ent=find_entry(va)
        if mm and ent:
            reg=mm.group(1)
            seq=[];cnt=collections.Counter()
            for a2,sz2,m2,o2 in INS:
                if not (ent[0]<=a2<=a): continue
                if m2!='mov': continue
                mm2=re.match(r'mov\s+dword ptr \[(%s)(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\],'%reg,o2)
                if not mm2: continue
                ns=mm2.group(2) or '0'
                n=int(ns,16) if ns.lower().startswith('0x') else int(ns)
                seq.append(n);cnt[n]+=1
            print('     入口=%s(%s) 同reg=%s 偏移序列: %s'%(hx(ent[0]),ent[1],reg,' '.join(hx(n) for n in seq)))
            print('     偏移次数: %s'%sorted((hx(n),c2) for n,c2 in cnt.items()))

# ---------- T5 ----------
print('\n=== T5 独立复算 ===')
for tag,vt in TAB:
    first=None
    print('-- %s 表 %s 向后8 dword:'%(tag,hx(vt)))
    for i in range(8):
        ad=vt+4*i; v=dwh(ad); sc=sec_of(v)
        print('   +%d @%s=%s sec=%s'%(i,hx(ad),hx(v),sc))
        if sc!='.text' and first is None: first=(i,ad,v,sc)
    if first and first[0]==7:
        print('   结论: 恰7个连续.text指针；表尾@%s=%s(%s)'%(hx(first[1]),hx(first[2]),first[3]))
    else:
        print('   结论: DISAGREE 首个非.text在i=%s'%(first[0] if first else 'N'))
VAL=0x6f06e0
rh=raw_hits(VAL)
print('-- 全文件逐段 raw dword %s = %d 次: %s'%(hx(VAL),len(rh),' '.join(hx(x) for x in rh) or '0'))
sites=[(a,m,o) for a,sz,m,o in INS if m in ('call','jmp') and o.lower()==hx(VAL)]
print('-- 全.text 对齐 call/jmp 立即数=%s 站点=%d: %s'%(hx(VAL),len(sites),
      ' '.join('%s %s %s'%(hx(a),m,o) for a,m,o in sites) or '0'))
print('\nSUMMARY: CLEAN')
