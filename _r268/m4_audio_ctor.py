#!/usr/bin/env python3
"""R268 m4: 音频簇 静态构造顺序 + 与 R264 252 组的关系统计

问题：R267 遗留「0x4069f0/0x406a30/0x406a60/0x406a90 四 tick 派生函数直接 call 站点 = 0，
      到达路径未定」。m3 已证它们由图 0x812000..0x815da4 的静态构造表间接调用。
      本脚本做三件事：
      A. 把音频簇附近的表项按索引顺序排开，给出静态构造顺序（= 运行期初始化顺序）。
      B. 统计 R264 记录的 252 组生成函数与表的对应关系（是否全在表内、索引分布形态）。
      C. 反控：表项是否唯一到达路径（每个目标 VA 在整文件中的 dword 出现次数）。
"""
import struct, bisect, collections, re

EXE = 'ra2bench/gamemd.exe'
DIS = '/tmp/r268_text.dis'
pe = open(EXE, 'rb').read()
SECS = [('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
        ('.data',0x812000,0x367be4,0x412000,0x6c000)]
def rd(va,n):
    for name,sva,vs,raw,rs in SECS:
        if sva<=va<sva+rs: return pe[raw+(va-sva):raw+(va-sva)+n]
    return b''
def dd(v): return struct.unpack('<I', rd(v,4))[0]
TBL_A, TBL_Z = 0x812000, 0x815da4
N = (TBL_Z-TBL_A)//4
tbl = [dd(TBL_A+4*i) for i in range(N)]
pos = {v:i for i,v in enumerate(tbl) if v}

# ---- A. 音频簇表项顺序 ----
print("== A1 音频簇相关表项（按索引=静态构造顺序）==")
audi = [0x403ce0,0x403d10,0x403d30,0x403d50,0x403d70,0x403d90,0x403db0,0x403df0,
        0x403e20,0x403e50,0x403e80,0x403e90,0x403eb0,0x403ed0,
        0x406920,0x406950,0x406970,0x406990,0x4069b0,0x4069d0,
        0x4069f0,0x406a30,0x406a60,0x406a90,0x406ac0,0x406ad0,0x406af0,
        0x406b10,0x406d40]
print(" idx  表地址      目标VA      在表内")
for a in audi:
    i = pos.get(a)
    print(f"  {str(i):>5}  {TBL_A+4*i if i is not None else 0:#08x}  {a:#010x}  {i is not None}")
missing = [hex(a) for a in audi if a not in pos]
print(f"  不在表内: {missing}")

# 索引 14..26 的完整序列（是否与地址严格连续）
print("\n== A2 表索引 1..30 的目标地址（看 '值计算块' 与 '音频块' 的分界）==")
for i in range(0,31):
    v=tbl[i]
    print(f"  [{i:2d}] {TBL_A+4*i:#08x} -> {v:#010x}" + ("" if v else "  (NULL)"))

# ---- B. 与 R264 252 组的关系 ----
lines=open(DIS,errors='replace').read().splitlines()
tan=[];ata=[]
for ln in lines:
    p=ln.split(':',1)
    if len(p)<2: continue
    try: a=int(p[0].strip(),16)
    except: continue
    t=p[1].strip()
    if t.startswith('call'):
        if '0x4cad50' in t: tan.append(a)
        elif '0x4cade0' in t: ata.append(a)
def owner(site):
    i=bisect.bisect_right(tbl,site)-1
    return tbl[i] if i>=0 and tbl[i] else None
ct=collections.Counter(owner(s) for s in tan)
ca=collections.Counter(owner(s) for s in ata)
print(f"\n== B1 tan 站点 {len(tan)}，归属函数 {len(ct)}；atan 站点 {len(ata)}，归属函数 {len(ca)} ==")
print(f"   全部归属函数在表内? tan={all(k in pos for k in ct)} atan={all(k in pos for k in ca)}")
# 每个归属函数调用 tan 的次数分布
print(f"   tan 每宿主调用次数分布: {collections.Counter(ct.values())}")
print(f"   atan 每宿主调用次数分布: {collections.Counter(ca.values())}")
idx_t=sorted(pos[k] for k in ct)
print(f"   tan 宿主索引: n={len(idx_t)} min={idx_t[0]} max={idx_t[-1]}")
# 是否严格连续段
seg=[]; cur=[idx_t[0]]
for x in idx_t[1:]:
    if x==cur[-1]+1: cur.append(x)
    else: seg.append(cur); cur=[x]
seg.append(cur)
print(f"   连续索引段数={len(seg)} 最大段长={max(len(s) for s in seg)} 段长分布={collections.Counter(len(s) for s in seg)}")

# 每个宿主里 tan 与 atan 各 1 次 => 配对
pair=sum(1 for k in ct if ca.get(k,0)>=1)
print(f"   同时在 tan 与 atan 宿主集合里的函数 {pair}")

# ---- C. 唯一到达路径反控 ----
print("\n== C1 表项唯一到达路径反控 ==")
def occ(v):
    pat=struct.pack('<I',v); c=0; i=0
    while True:
        j=pe.find(pat,i)
        if j<0: break
        c+=1; i=j+1
    return c
sample=[0x4069f0,0x406a30,0x406a60,0x406a90,0x406ac0,0x403ce0,0x403ed0,0x406920]
for v in sample:
    print(f"   {v:#010x} dword 出现次数（全文件）={occ(v)}  表索引={pos.get(v)}")
print("   => 出现次数 1 表示除构造表外无其它数据指针；仍可能有 e8/e9 直接调用，见 C2")
print("\n== C2 直接 call/jmp 站点 ==")
for v in sample:
    s=f"0x{v:x}"
    c=sum(1 for ln in lines if (('\tcall   '+s) in ln) or (('\tjmp    '+s) in ln))
    print(f"   {v:#010x} 直接 call/jmp 站点={c}")

# ---- D. 0x87beb8 的单函数指针 ----
print("\n== D1 0x87beb8（驱动函数在遍历表前调用的指针）==")
w=[ln.strip() for ln in lines if '0x87beb8' in ln]
for l in w[:12]: print("   "+l)
