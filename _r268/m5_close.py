#!/usr/bin/env python3
"""R268 m5: 收口三问
Q1 0x406de0 静态可达性（R267 待办遗留）
Q2 0x87beb8 的写入者与 .data 初值（CRT 遍历前的那个单函数指针）
Q3 表索引 1..26 每个函数写了哪些全局槽（把构造表与 R264/R267 的槽族接上）
"""
import struct, re, collections

EXE='ra2bench/gamemd.exe'; DIS='/tmp/r268_text.dis'
pe=open(EXE,'rb').read()
SECS=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
      ('.data',0x812000,0x367be4,0x412000,0x6c000)]
def rd(va,n):
    for name,sva,vs,raw,rs in SECS:
        if sva<=va<sva+rs: return pe[raw+(va-sva):raw+(va-sva)+n]
    return b''
def dd(v): return struct.unpack('<I',rd(v,4))[0]

lines=open(DIS,errors='replace').read().splitlines()
ins=[]
for ln in lines:
    p=ln.split(':',1)
    if len(p)<2: continue
    try: a=int(p[0].strip(),16)
    except: continue
    ins.append((a,p[1].strip()))
print(f"[in] insns={len(ins)}")

# ---------- Q1: 0x406de0 ----------
print("\n== Q1 0x406de0 静态可达性 ==")
pat=struct.pack('<I',0x406de0)
cnt=pe.count(pat)
print(f"  全文件 dword 立即数出现次数 = {cnt}")
for a,t in ins:
    if '0x406de0' in t:
        print(f"   ref @ {a:#x}: {t}")
# 它前后的表项
tbl=[dd(0x812000+4*i) for i in range(3945)]
nb=[ (i,v) for i,v in enumerate(tbl) if 0x406d00<=v<=0x406f00 ]
print(f"  0x406d00..0x406f00 区间内的表项: {[(i,hex(v)) for i,v in nb]}")
# 0x406de0 前一个字节 & 后一个 ret
print(f"  0x406de0 前 1 字节 = {rd(0x406ddf,1).hex()}   0x406de0 首 8 字节 = {rd(0x406de0,8).hex()}")
# 谁在 0x406dxx 区块里被表引用
print(f"  0x406d40 in table? {0x406d40 in tbl}   0x406d40 dword count={pe.count(struct.pack('<I',0x406d40))}")
for a,t in ins:
    if '0x406d40' in t: print(f"   ref@ {a:#x}: {t}")

# ---------- Q2: 0x87beb8 ----------
print("\n== Q2 0x87beb8 ==")
print(f"  .data 初值 = {dd(0x87beb8):#010x}")
for a,t in ins:
    if '0x87beb8' in t:
        print(f"   ref @ {a:#x}: {t}")
print(f"  dword 立即数出现次数(全文件) = {pe.count(struct.pack('<I',0x87beb8))}")
# 0x7cbdaf 函数的入口
print("  驱动函数 0x7cbdaf 的直接调用站点：")
for a,t in ins:
    if t.startswith(('call','jmp')) and '0x7cbdaf' in t: print(f"   {a:#x}: {t}")

# ---------- Q3: 表索引 1..26 写槽 ----------
print("\n== Q3 表索引 1..26 每个函数写入的全局槽 ==")
tblset=set(v for v in tbl if v)
import bisect
def fn_end(start):
    i=bisect.bisect_right(tbl,start)
    if i<len(tbl) and tbl[i]: return tbl[i]
    return start+0x400
glob_re=re.compile(r'0x(8[0-9a-f]{5})\b')
mov_dst=re.compile(r'^(mov|movl|movb|movw|movsbl|movzbl|fstpl|fstps|fstl|fsts|movsd|movss|or|and|add|sub|inc|dec|xor)\s+%?\w+,\s*(0x[0-9a-f]+)$')
for i in range(1,27):
    s=tbl[i]; e=fn_end(s)
    txt=[t for a,t in ins if s<=a<e]
    ws=[];rs_=[]
    for t in txt:
        m=mov_dst.match(t)
        if m:
            d=int(m.group(2),16)
            if 0x812000<=d<0x8b9be4: ws.append(d)
    # 读：出现 0x8xxxxx 但不是 dst
    for t in txt:
        for g in glob_re.findall(t):
            v=int(g,16)
            if v not in ws: rs_.append(v)
    print(f"  [{i:2d}] {s:#010x}..{e:#010x} len={e-s:#5x} W={[hex(x) for x in ws]} "
          f"reads={[hex(x) for x in sorted(set(rs_))][:6]}")
