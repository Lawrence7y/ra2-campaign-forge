# -*- coding: utf-8 -*-
"""R90 主会话实测：.data 虚拟尾部 + 272 B overlay + 引用普查。
每条断言必须能真的失败；末尾打印 自测项数/FAIL 数。
读者注意：本脚本不 import 仓库内任何模块，只依赖 pefile / capstone。
"""
import json, os, struct, sys, hashlib
import pefile, capstone

EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ra2bench', 'gamemd.exe')
IMG = 0x400000
res = {}
fails = []
ntest = [0]

def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-52s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok

raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
chk('file size == 4825360', len(raw) == 4825360, '%d' % len(raw))

secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b'\x00').decode('latin1'),
                     va=IMG + s.VirtualAddress, vs=s.Misc_VirtualSize,
                     roff=s.PointerToRawData, rsz=s.SizeOfRawData))
res['sections'] = secs
by = {s['name']: s for s in secs}
chk('5 sections', len(secs) == 5, ','.join(s['name'] for s in secs))
d = by['.data']
TAIL0 = d['va'] + d['rsz']
TAIL1 = d['va'] + d['vs']
TAILN = TAIL1 - TAIL0
res['tail'] = dict(va0=TAIL0, va1=TAIL1, nbytes=TAILN, mib=round(TAILN / 1048576.0, 4))
chk('.data tail = [0x87E000,0xB79BE4)', (TAIL0, TAIL1) == (0x87E000, 0xB79BE4), '%#x..%#x' % (TAIL0, TAIL1))
chk('tail bytes == 3128292 (2.9834 MiB)', TAILN == 3128292, '%d %.4f' % (TAILN, TAILN / 1048576.0))
chk('VirtualSize(-)-RawSize = tail bytes',
    d['vs'] - d['rsz'] == TAILN, '%d - %d = %d' % (d['vs'], d['rsz'], d['vs'] - d['rsz']))
# 之前登记「约 3.4 MB」的来源：VirtualSize 3.4052 MiB 是整段，不是尾部长度
chk('VirtualSize 3.4052 MiB != tail 2.9834 MiB (旧记「约3.4MB」是整段)',
    abs(d['vs'] / 1048576.0 - 3.4052) < 5e-4, '%.4f' % (d['vs'] / 1048576.0))

# --- 尾部为何无文件字节：装载器行为的两条必要条件 ---
reloc_va, reloc_sz = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress, pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size
dllch = pe.OPTIONAL_HEADER.DllCharacteristics
img_end = IMG + pe.OPTIONAL_HEADER.SizeOfImage
res['loader'] = dict(reloc_va=reloc_va, reloc_sz=reloc_sz, dll_characteristics=dllch,
                     dynamic_base=bool(dllch & 0x40), size_of_image=img_end)
chk('reloc dir empty (0,0)', (reloc_va, reloc_sz) == (0, 0), '%#x/%#x' % (reloc_va, reloc_sz))
chk('DYNAMIC_BASE(0x40) clear', not (dllch & 0x40), '%#x' % dllch)
chk('tail inside SizeOfImage', TAIL1 <= img_end, 'tail1=%#x imgsz=%#x' % (TAIL1, img_end))

# --- overlay ---
last = max(secs, key=lambda s: s['roff'] + s['rsz'])
ov0 = last['roff'] + last['rsz']
ov = raw[ov0:]
hdr = pe.OPTIONAL_HEADER.SizeOfHeaders
sumraw = sum(s['rsz'] for s in secs)
res['overlay'] = dict(off=ov0, nbytes=len(ov), first64=ov[:64].hex(),
                      size_of_headers=hdr, sum_raw=sumraw, total=hdr + sumraw + len(ov),
                      file_size=len(raw))
chk('overlay start == 0x49A000', ov0 == 0x49A000, '%#x' % ov0)
chk('overlay 272 B', len(ov) == 272, '%d' % len(ov))
chk('identity: hdr+sumraw+overlay == filesize',
    hdr + sumraw + len(ov) == len(raw), '%d+%d+%d=%d' % (hdr, sumraw, len(ov), hdr + sumraw + len(ov)))
# 反控：把 overlay 算 0 则恒等式必须不成立
chk('NEGCTL identity fails if overlay ignored', hdr + sumraw != len(raw), '%d != %d' % (hdr + sumraw, len(raw)))
asc = []
cur = b''
for b in ov:
    if 32 <= b < 127:
        cur += bytes([b])
    else:
        if len(cur) >= 4:
            asc.append(cur.decode())
        cur = b''
if len(cur) >= 4:
    asc.append(cur.decode())
res['overlay']['ascii'] = asc
chk('overlay has >=2 printable runs', len(asc) >= 2, str(asc))

# --- 引用普查（capstone，按操作数类型取绝对地址，不用正则猜） ---
text = by['.text']
code = raw[text['roff']:text['roff'] + text['vs']]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
mem_tail, imm_tail = [], []
mem_data, imm_data = [], []
DATA0, DATA1 = d['va'], d['va'] + d['rsz']
n_ins = 0
for ins in md.disasm(code, text['va']):
    n_ins += 1
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            m = op.mem
            # 只有 base/index 全缺省时 displacement 才是绝对地址
            if m.base == 0 and m.index == 0 and m.disp != 0:
                v = m.disp & 0xFFFFFFFF
                (mem_tail if TAIL0 <= v < TAIL1 else (mem_data if DATA0 <= v < DATA1 else [])).append((ins.address, v))
        elif op.type == capstone.x86.X86_OP_IMM:
            v = op.imm & 0xFFFFFFFF
            (imm_tail if TAIL0 <= v < TAIL1 else (imm_data if DATA0 <= v < DATA1 else [])).append((ins.address, v))
chk('disassembled ~155k insns', 150000 < n_ins < 165000, '%d' % n_ins)
tgt = sorted({v for _, v in mem_tail} | {v for _, v in imm_tail})
res['tail_refs'] = dict(insn_hits=len(mem_tail) + len(imm_tail), mem=len(mem_tail), imm=len(imm_tail),
                        distinct=len(tgt), min=hex(tgt[0]), max=hex(tgt[-1]),
                        pages=len({v >> 12 for v in tgt}), pages_total=(TAILN >> 12) + 1)
chk('tail distinct targets > 1000', len(tgt) > 1000, '%d (mem %d + imm %d, %d insn)'
    % (len(tgt), len(mem_tail), len(imm_tail), len(mem_tail) + len(imm_tail)))
data_tgt = {v for _, v in mem_data} | {v for _, v in imm_data}
# 密度口径而非总量口径：raw 区 108 页、尾部 764 页，总量不可比
den_raw = len(data_tgt) / float(d['rsz'] >> 12)
den_tail = len(tgt) / float(((TAILN >> 12) + 1))
res['tail_refs']['density'] = dict(raw_region=round(den_raw, 3), tail=round(den_tail, 3),
                                   raw_pages=d['rsz'] >> 12, tail_pages=(TAILN >> 12) + 1,
                                   raw_distinct=len(data_tgt), tail_distinct=len(tgt))
chk('POSCTL: raw-region ref density > tail density', den_raw > den_tail,
    '%.2f/page vs %.2f/page (%d/>%dd vs %d/%dd)' % (den_raw, den_tail, len(data_tgt), d['rsz'] >> 12,
                                                     len(tgt), (TAILN >> 12) + 1))
# 反控：随机基线（固定种子）
import random
rng = random.Random(20261123)
N = 200000
hit = 0
for _ in range(N):
    v = rng.randrange(0x401000, 0xB79BE4) & ~3
    if TAIL0 <= v < TAIL1:
        hit += 1
res['tail_refs']['rand_baseline'] = dict(n=N, hit=hit, rate=round(hit / float(N), 6),
                                        theory=round(TAILN / float(0xB79BE4 - 0x401000), 6))
chk('random baseline ~ tail/sizeofimage', abs(hit / float(N) - TAILN / float(0xB79BE4 - 0x401000)) < 0.01,
    '%.4f vs %.4f' % (hit / float(N), TAILN / float(0xB79BE4 - 0x401000)))
# 静态指针表：.rdata / .data 内 dword 指向尾部
def scan_dwords(sec):
    blk = raw[sec['roff']:sec['roff'] + sec['rsz']]
    hits = []
    for i in range(0, len(blk) - 3, 4):
        v = struct.unpack_from('<I', blk, i)[0]
        if TAIL0 <= v < TAIL1:
            hits.append((sec['va'] + i, v))
    return hits
rd = scan_dwords(by['.rdata'])
dd = scan_dwords(d['name'] and d)
res['ptr_tables'] = dict(rdata=len(rd), data=len(dd), rdata_first5=[(hex(a), hex(v)) for a, v in rd[:5]])
chk('.rdata dword->tail >= 1', len(rd) >= 1, '%d' % len(rd))
chk('.data dword->tail >= 1', len(dd) >= 1, '%d' % len(dd))
# 正控：.data 内区自指指针数量应远大于尾部
sh = 0
blk = raw[d['roff']:d['roff'] + d['rsz']]
for i in range(0, len(blk) - 3, 4):
    v = struct.unpack_from('<I', blk, i)[0]
    if DATA0 <= v < DATA1:
        sh += 1
res['ptr_tables']['data_self'] = sh
chk('POSCTL .data self-pointers >> tail pointers', sh > 10 * (len(rd) + len(dd)), '%d vs %d' % (sh, len(rd) + len(dd)))
# 反控：尾部区间平移 +0x1000 后命中应不同（说明不是随便一段都命中）
def ptr_cnt(lo, hi):
    c = 0
    for sec in (by['.rdata'], d):
        blk = raw[sec['roff']:sec['roff'] + sec['rsz']]
        for i in range(0, len(blk) - 3, 4):
            v = struct.unpack_from('<I', blk, i)[0]
            if lo <= v < hi:
                c += 1
    return c
pos_ptr = len(rd) + len(dd)
neg1 = ptr_cnt(TAIL0 + 0x400000, TAIL1 + 0x400000)      # 同长度窗口、平移到镜像外
neg2 = ptr_cnt(TAIL1, TAIL1 + TAILN)                     # 紧邻尾部的同长度窗口
res['ptr_tables']['neg_outside'] = neg1
res['ptr_tables']['neg_adjacent'] = neg2
chk('NEGCTL same-size window outside image has fewer pointers', neg1 < pos_ptr, '%d vs %d' % (neg1, pos_ptr))
chk('NEGCTL adjacent same-size window has fewer pointers', neg2 < pos_ptr, '%d vs %d' % (neg2, pos_ptr))

res['self_test'] = dict(items=ntest[0], fails=len(fails), fail_list=fails)
json.dump(res, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tail_r90.json'), 'w'),
          ensure_ascii=False, indent=1)
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
sys.exit(0 if not fails else 1)
