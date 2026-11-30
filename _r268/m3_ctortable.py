#!/usr/bin/env python3
"""R268 m3: .data 静态构造表（__xc_a..__xc_z）结构实证
问题：0x4069f0/0x406a30/0x406a60/0x406a90 四个 tick 派生函数直接 call 站点 = 0，
      它们如何被到达？H1 = 函数指针表 + CRT 遍历器；H2 = 其它间接调用。
判别观察：若 H1，则①这 4 个 VA 必须出现在某个连续的指针表里；②该表的驱动代码必须
      逐项 call *[table+i]；③表的两端必须是驱动代码里的立即数 push 操作数。
"""
import struct, sys, collections

EXE = 'ra2bench/gamemd.exe'
DIS = '/tmp/r268_text.dis'
pe = open(EXE, 'rb').read()

SECS = [('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
        ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
        ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def rd(va, n):
    for name,sva,vs,raw,rs in SECS:
        if sva <= va < sva+rs:
            o = raw + (va-sva)
            return pe[o:o+n]
    return b''
def dword(va):
    b = rd(va,4)
    return struct.unpack('<I', b)[0] if len(b)==4 else None

TEXT_LO, TEXT_HI = 0x401000, 0x7e038d

# ---------- 1. 表读取 ----------
TBL_A = 0x812000      # 驱动里 push $0x812000
TBL_Z = 0x815da4      # 驱动里 push $0x815da4 (exclusive)
n = (TBL_Z - TBL_A)//4
ents = [dword(TBL_A+4*i) for i in range(n)]
print(f"== T1 候选表 {TBL_A:#x}..{TBL_Z:#x}  n={n} dwords ==")
print(f"   首项 {ents[0]:#010x}  末项 {ents[-1]:#010x}")
nonnull = [e for e in ents if e]
in_text = [e for e in ents if e and TEXT_LO <= e < TEXT_HI]
print(f"   非空 {len(nonnull)}  落入 .text {len(in_text)}  非 text 非空 {len(nonnull)-len(in_text)}")
print(f"   全部 {len(in_text)} 个 text 目标跨度 {min(in_text):#x}..{max(in_text):#x}")
asc = sum(1 for i in range(len(in_text)-1) if in_text[i] < in_text[i+1])
print(f"   单调递增相邻对 {asc}/{len(in_text)-1}")

# 表外一项 0x815da4 之后到 0x815dbc 的第二表
TBL2_A, TBL2_Z = 0x815da8, 0x815dbc
e2 = [dword(TBL2_A+4*i) for i in range((TBL2_Z-TBL2_A)//4)]
print(f"\n== T2 第二表 {TBL2_A:#x}..{TBL2_Z:#x} ==")
print("   " + " ".join(f"{x:#010x}" for x in e2))
print(f"   全 text? {all(TEXT_LO<=x<TEXT_HI for x in e2 if x)}")

# ---------- 2. 驱动代码确认 ----------
lines = open(DIS, errors='replace').read().splitlines()
def insns(lo, hi):
    out=[]
    for ln in lines:
        s = ln.split(':')[0].strip()
        try: a=int(s,16)
        except: continue
        if lo <= a <= hi: out.append(ln.strip())
    return out
print("\n== T3 驱动片段 0x7cbed3 (_initterm) 与 0x7cbdaf (driver) ==")
for l in insns(0x7cbed3, 0x7cbeec): print("   "+l)
print("   --- driver ---")
for l in insns(0x7cbdaf, 0x7cbddb): print("   "+l)

# ---------- 3. 目标函数成员性 ----------
print("\n== T4 目标 VA 是否在表内 ==")
idx = {}
for i,v in enumerate(ents):
    if v: idx.setdefault(v, []).append(i)
targets = [0x4069f0,0x406a30,0x406a60,0x406a90,0x406de0,0x406b10,0x402c70,0x5b3c20,
           0x401000,0x403ed0,0x403ce0,0x403d90,0x406920,0x406950]
for t in targets:
    print(f"   {t:#010x} -> 表索引 {idx.get(t,'NOT-IN-TABLE')}")

# ---------- 4. 反控 ----------
print("\n== T5 反控 ==")
# 4a: 表整体 +4 / -4 平移后，text 命中数（应为相近，说明区间判定不敏感）
for d in (-4, 0, 4):
    a2 = [dword(TBL_A+d+4*i) for i in range(n)]
    c = sum(1 for e in a2 if e and TEXT_LO <= e < TEXT_HI)
    print(f"   shift {d:+d}: text-entries={c}")
# 4b: 用同长度但错位到 .data 其它位置的"表"（0x81a000）
FAKE = 0x81a000
fa = [dword(FAKE+4*i) for i in range(n)]
c = sum(1 for e in fa if e and TEXT_LO <= e < TEXT_HI)
print(f"   伪表 0x{FAKE:x} 同长度 text-entries={c}")
# 4c: 随机 500 个 .data dword，落 .text 的比例（基线）
import random
random.seed(268)
hit = 0
for _ in range(500):
    v = dword(random.randrange(0x812000, 0x8b9000, 4))
    if v and TEXT_LO <= v < TEXT_HI: hit += 1
print(f"   随机 500 个 .data dword 落 .text 比例 = {hit}/500 = {hit/5:.1f}%")
# 4d: 每个表项是否是可调用入口（前一字节是 c3/c2 或对齐填充 0x90/0xcc）
def callable_start(va):
    b = rd(va-1,1)
    if not b: return None
    return b[0] in (0xc3,0xc2,0x90,0xcc,0x00)
ok = sum(1 for e in in_text if callable_start(e))
print(f"   入口前一条字节属 {{c3,c2,90,cc,00}} 的比例 = {ok}/{len(in_text)} = {ok*100//len(in_text)}%")

# ---------- 5. 全表落盘 ----------
with open('_r268/m3_ctor_table.txt','w') as f:
    f.write(f"# .data static-ctor table {TBL_A:#x}..{TBL_Z:#x} n={n}\n")
    for i,v in enumerate(ents):
        f.write(f"{i}\t{TBL_A+4*i:#08x}\t{v:#010x}\n")
print(f"\n[out] _r268/m3_ctor_table.txt ({n} 行)")
