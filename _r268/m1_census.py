#!/usr/bin/env python3
"""R268 m1: 全局槽族普查器（校准 + -1/+1 扰动 + 自估）
判据：objdump 单条指令内出现"绝对地址操作数"（非 call/jmp 目标的 disp32/imm32 指向该地址，
且指令不是控制流跳转、且该地址落在 .data/.rdata 内）。
输出：
  P0 校准：已知 11 槽（R267 A1 实测）-> 本脚本算子给出的命中数，与 R267 台账逐槽对比
  P1 桶表：0x87e1a0..0x8b8000 按 0x2000 桶 -> (命中数, 去重站点数)
  P2 反向对照：桶右移 -1 / +1 后同法计数（用于估计"任意地址也会命中"的基线）
  P3 自估：随机 300 个 .data 地址命中分布
"""
import re, sys, collections, random, json

DIS = '/tmp/r268_text.dis'
DATA_LO, DATA_HI = 0x812000, 0x8b9be4   # .data VA 窗
RDATA_LO, RDATA_HI = 0x7e1000, 0x811074 # .rdata VA 窗

# 指令解析：地址: <hex bytes> \t mnemonic operands   (--no-show-raw-insn 时无字节)
line_re = re.compile(r'^\s*([0-9a-f]+):\t(\(bad\)|\S+)\s*(.*)$')
hex_re  = re.compile(r'\b(0x[0-9a-f]{4,8})\b')
# 跳转/调用类：其操作数不是"槽引用"
cf_re = re.compile(r'^(call|calll|jmp|jmpl|j[a-z]+|loop\w*|ret\w*)$')

BUCKET = 0x2000
B_LO, B_HI = 0x87e1a0, 0x8b8000

def in_data(a):
    return DATA_LO <= a < DATA_HI
def in_rdata(a):
    return RDATA_LO <= a < RDATA_HI

def parse(path):
    """yield (insn_addr, mnem, operands, [imm/abs addrs])"""
    bad = 0
    n = 0
    with open(path, 'r', errors='replace') as f:
        for ln in f:
            if not ln.startswith(' ') and not ln[0].isdigit():
                continue
            m = line_re.match(ln)
            if not m:
                continue
            a = int(m.group(1), 16)
            mn = m.group(2)
            ops = m.group(3)
            n += 1
            if mn == '(bad)':
                bad += 1
                continue
            mn_l = mn.lower()
            cf = bool(cf_re.match(mn_l))
            vals = [int(x, 16) for x in hex_re.findall(ops)]
            # 去掉比例因子/小位移噪声：只保留落在数据段的
            keep = [v for v in vals if in_data(v) or in_rdata(v)]
            yield a, mn_l, ops, keep, cf
    sys.stderr.write(f"[parse] insns={n} bad={bad}\n")

def census(target_lo, target_hi, rows=None, want_detail=False):
    """统计 [target_lo,target_hi) 内被绝对操作数引用的地址：addr -> set(site)"""
    hits = collections.defaultdict(list)
    sites = collections.Counter()
    for a, mn, ops, keep, cf in rows:
        if cf:
            continue
        for v in keep:
            if target_lo <= v < target_hi:
                hits[v].append(a)
                sites[a] += 1
    return hits, sites

def main():
    rows = list(parse(DIS))
    sys.stderr.write(f"rows={len(rows)}\n")

    # ---- 校准集（R267 A1 实测 11 槽，见 COMPACT_STATE R267）----
    cal = [0x87e720,0x87e724,0x87e728,0x87e730,0x87e734,0x87e738,0x87e73c,
           0x87e848,0x87e89c,0x87e8a0,0x87eaa8]
    h, s = census(min(cal), max(cal)+4, rows)
    print("== P0 校准（本算子命中数 / R267 台账）==")
    ledger = {0x87e720:'9W/83R? no',0x87e724:'',0x87e728:'',0x87e730:'2W/2R',
              0x87e734:'',0x87e738:'8W',0x87e73c:'',0x87e848:'',0x87e89c:'',
              0x87e8a0:'2W/15R',0x87eaa8:''}
    for c in cal:
        print(f"  {c:#08x} hits={len(h.get(c,[]))} sites={len(set(h.get(c,[])))} ledger={ledger.get(c,'')}")

    # ---- P1 桶表 ----
    print("\n== P1 桶表 (0x%x..0x%x, 桶 0x%x) ==" % (B_LO, B_HI, BUCKET))
    print("bucket_lo  hits_cells  sites")
    buck = collections.OrderedDict()
    hB, sB = census(B_LO, B_HI, rows)
    cellbucket = collections.defaultdict(list)
    for addr, sites in hB.items():
        b = (addr - B_LO) // BUCKET
        cellbucket[b].append(addr)
    sitebucket = collections.defaultdict(set)
    for addr, sites in hB.items():
        b = (addr - B_LO) // BUCKET
        sitebucket[b].update(sites)
    tot_sites = len(sB)
    out = []
    for b in range((B_HI - B_LO) // BUCKET):
        lo = B_LO + b * BUCKET
        cells = len(cellbucket.get(b, []))
        st = len(sitebucket.get(b, ()))
        out.append((lo, cells, st))
        print(f"  {lo:#08x}  {cells:5d}  {st:6d}")
    print(f"TOTAL cells={len(hB)} sites={tot_sites}")

    # ---- P2 -1/+1 扰动 ----
    print("\n== P2 扰动对照（同一桶区间，整体 -1 / +1 后再统计）==")
    for delta, tag in ((-1, '-1'), (+1, '+1')):
        hX, sX = census(B_LO + delta, B_HI + delta, rows)
        print(f"  delta={tag}: cells={len(hX)} sites={len(sX)}")
    # 全局随机基线
    random.seed(268)
    rand_hit = 0
    trial = 300
    for _ in range(trial):
        a = random.randrange(DATA_LO, DATA_HI, 4)
        if a in hB:
            rand_hit += 1
    print(f"  random {trial} .data dword 地址: 在本桶集内 {rand_hit}")

    # ---- 逐地址导出（供后续结构洞检验）----
    with open('_r268/m1_cells.txt', 'w') as f:
        for addr in sorted(hB):
            ss = hB[addr]
            f.write(f"{addr:#08x}\thits={len(ss)}\tsites={len(set(ss))}\t{','.join(hex(x) for x in sorted(set(ss))[:6])}\n")
    json.dump({'buckets': out, 'total_cells': len(hB), 'total_sites': tot_sites},
              open('_r268/m1_buckets.json', 'w'), indent=1)

if __name__ == '__main__':
    main()
