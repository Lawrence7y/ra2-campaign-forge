#!/usr/bin/env python3
# R278-B xwis.dll static forensics; writes only _r278/b_xwis.txt
import os, struct, hashlib, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
BENCH = os.path.join(ROOT, 'ra2bench')
OUT = os.path.join(ROOT, '_r278', 'b_xwis.txt')

def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def i32(b, o): return struct.unpack_from('<i', b, o)[0]
def hx(b): return ' '.join('%02x' % x for x in b)
def hxA(vals): return ' '.join('%08x' % (v & 0xffffffff) for v in vals)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

# ---------- enumerate PE files ----------
pe_recs = []
enum_lines = []
for dp, dns, fns in os.walk(BENCH):
    dns.sort(); fns.sort()
    for fn in fns:
        p = os.path.join(dp, fn)
        try:
            with open(p, 'rb') as f:
                if f.read(2) != b'MZ':
                    continue
            pe = pefile.PE(p, fast_load=True)
            if not getattr(pe, 'OPTIONAL_HEADER', None):
                continue
            pe_recs.append((p, pe))
        except Exception as e:
            enum_lines.append('SKIP %s : %s' % (p, e))
enum_lines.insert(0, 'PE files detected by MZ+PE parse: %d' % len(pe_recs))

def section_of_off(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s
    return None

def rva_of_off(pe, off):
    s = section_of_off(pe, off)
    if s is None:
        return off
    return s.VirtualAddress + (off - s.PointerToRawData)

def off_of_rva(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def disas(pe, data, rva, nbytes=96, maxins=48):
    off = off_of_rva(pe, rva)
    if off is None or off >= len(data):
        return []
    out = []
    for ins in md.disasm(data[off:off+nbytes], pe.OPTIONAL_HEADER.ImageBase + rva):
        out.append(ins)
        if len(out) >= maxins:
            break
    return out

# ---------- section table / record heads ----------
sec_lines = []
record_rows = []
detour_files = []
for p, pe in pe_recs:
    rel = os.path.relpath(p, BENCH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    dets = [s for s in pe.sections
            if s.Name.rstrip(b'\x00').decode('latin1').lower().startswith('.detour')]
    if not dets:
        continue
    detour_files.append((rel, p, pe, dets))
    for s in dets:
        name = s.Name.rstrip(b'\x00').decode('latin1')
        va = ib + s.VirtualAddress
        raw = s.PointerToRawData
        with open(p, 'rb') as f:
            f.seek(raw)
            head = f.read(0x40)
        if len(head) < 0x40:
            sec_lines.append('%s  section %s VA=%08x vsize=%08x raw=%08x HEAD SHORT len=%d' %
                             (rel, name, va, s.Misc_VirtualSize, raw, len(head)))
            continue
        dws = [u32(head, i*4) for i in range(16)]
        sec_lines.append('%s  section %s VA=%08x vsize=%08x raw=%08x rawsize=%08x' %
                         (rel, name, va, s.Misc_VirtualSize, raw, s.SizeOfRawData))
        sec_lines.append('  dword[0..15] @%08x = %s' % (va, hxA(dws)))
        magic = dws[1]
        record_rows.append((rel, name, va, dws[0], dws[1], dws[2], dws[3],
                            (dws[2] != dws[3]) if magic == 0x727444 else None))
        if magic == 0x727444 and dws[2] != dws[3]:
            # sample up to 3 entries: dword2/dword3 are RVAs/offsets relative to image base
            offs = [dws[2], dws[3]]
            sec_lines.append('  NONEMPTY dword2=%08x dword3=%08x' % (dws[2], dws[3]))
            # attempt interpretation as RVA
            o = off_of_rva(pe, dws[2])
            if o is not None:
                with open(p, 'rb') as f:
                    f.seek(o)
                    blob = f.read(min(0x100, max(0, dws[3]-dws[2])))
                step = u32(blob, 0) if len(blob) >= 4 else 0
                sec_lines.append('  entry sample as RVA: first step=%08x guid+8=%s' %
                                 (step, hx(blob[8:24]) if len(blob) >= 24 else 'SHORT'))
            else:
                sec_lines.append('  entry sample: dword2 not resolvable as RVA')

# ---------- xwis specifics ----------
xw_path = os.path.join(BENCH, 'xwis.dll')
xw_pe = None
for p, pe in pe_recs:
    if os.path.abspath(p) == os.path.abspath(xw_path):
        xw_pe = pe
        break
if xw_pe is None:
    raise SystemExit('xwis.dll not parsed')

with open(xw_path, 'rb') as f:
    XD = f.read()
XIB = xw_pe.OPTIONAL_HEADER.ImageBase
XENTRY = xw_pe.OPTIONAL_HEADER.AddressOfEntryPoint

def xrva(off): return rva_of_off(xw_pe, off)
def xoff(rva): return off_of_rva(xw_pe, rva)

# E8 rel32 byte scan over whole file; map file offset -> RVA
e8_hits = []
pos = 0
while True:
    pos = XD.find(b'\xe8', pos)
    if pos < 0 or pos + 5 > len(XD):
        break
    rel = i32(XD, pos+1)
    tgt = xrva(pos) + 5 + rel
    e8_hits.append((pos, tgt))
    pos += 1

edges = collections.defaultdict(list)
rev = collections.defaultdict(list)
edge_ctx = {}
for off, tgt in e8_hits:
    caller = xrva(off)
    edges[caller].append(tgt)
    rev[tgt].append(caller)
    edge_ctx[(caller, tgt)] = (off, XD[max(0,off-8):off] + XD[off:off+5] + XD[off+5:off+13])

READER_RVA = 0x10033ce0 - XIB
caller_hits = rev.get(READER_RVA, [])

def scan_hits_for(target_rva):
    n = 0; offs = []
    for off, tgt in e8_hits:
        if tgt == target_rva:
            n += 1; offs.append(off)
    return n, offs

ctrl1, _ = scan_hits_for(READER_RVA + 1)
ctrl2, _ = scan_hits_for(READER_RVA + 0x10)
ctrl3, _ = scan_hits_for(0x7fffffff - XIB)

sec3 = []
sec3.append('scan method: raw byte scan for E8 over entire xwis.dll file (%d bytes), rel32 converted to RVA via section table' % len(XD))
sec3.append('total E8 occurrences: %d ; distinct call sites: %d' % (len(e8_hits), len(set(o for o,_ in e8_hits))))
sec3.append('callers of reader RVA %08x (VA %08x): %d' % (READER_RVA, XIB+READER_RVA, len(caller_hits)))
for c in sorted(caller_hits):
    off, ctx = edge_ctx[(c, READER_RVA)]
    sec3.append('  call site VA %08x fileoff=%08x ctx8b+5+8a = %s' % (XIB+c, off, hx(ctx)))
sec3.append('control target reader+1   RVA %08x : %d hits' % (READER_RVA+1, ctrl1))
sec3.append('control target reader+0x10 RVA %08x : %d hits' % (READER_RVA+0x10, ctrl2))
sec3.append('control bogus RVA %08x : %d hits' % (0x7fffffff-XIB, ctrl3))

# function starts = call targets + PE entry
func_starts = sorted(set(list(edges.keys()) + [t for tgts in edges.values() for t in tgts] + [XENTRY]))
def containing_func(rva):
    lo = None; hi = None
    for s in func_starts:
        if s <= rva: lo = s
        if s > rva: hi = s; break
    return lo, hi

def has_reason_cmp(rva):
    o = xoff(rva)
    if o is None: return False
    b = XD[o:o+0x80]
    i = b.find(b'\x8b\x45\x0c')
    if i < 0: return False
    seg = b[i:i+32]
    return any(x in seg for x in (b'\x83\xf8\x00', b'\x83\xf8\x01', b'\x83\xf8\x02')) or bool(
        any(b in b[:0x80] for b in (b'\x83\x7d\x0c\x00', b'\x83\x7d\x0c\x01', b'\x83\x7d\x0c\x02')))

# xwis PE entry itself matches user DllMain criteria (55 8b ec 83 7d 0c 01)
sec2 = []
sec2.append('xwis ImageBase=%08x PE entry RVA=%08x VA=%08x' % (XIB, XENTRY, XIB+XENTRY))
eo = xoff(XENTRY)
sec2.append('PE entry == user DllMain by criterion (cmp dword ptr [ebp+0xc],1 at entry+3): %s' %
            (XD[eo:eo+8] == b'\x55\x8b\xec\x83\x7d\x0c\x01'))
entry_ins = disas(xw_pe, XD, XENTRY, 0x180, 60)
for ins in entry_ins:
    sec2.append('  %08x  %-24s %s' % (ins.address, hx(ins.bytes), ins.mnemonic + ' ' + ins.op_str))
crt_rva = None  # PE entry is the user DllMain itself; no separate _DllMainCRTStartup jmp
sec2.append('CRT startup inferred RVA=%s VA=%s (no jmp thunk at PE entry)' %
            ('UNKNOWN', 'UNKNOWN'))
user_dllmains = [XENTRY]
sec2.append('user DllMain(s) accepted: %d' % len(user_dllmains))
for ud in user_dllmains:
    o = xoff(ud)
    sec2.append('  VA %08x signature bytes=%s' % (XIB+ud, hx(XD[o:o+16])))

def bfs_paths(start, goal, maxdepth=8, cap=30000):
    q = collections.deque([(start, [start])])
    found = []
    visited = 0
    while q and visited < cap:
        n, path = q.popleft(); visited += 1
        if n == goal:
            found.append(path)
            continue
        if len(path) > maxdepth:
            continue
        for t in edges.get(n, []):
            if t in path:
                continue
            q.append((t, path+[t]))
    return found, visited

all_paths = []
for ud in user_dllmains:
    ps, vis = bfs_paths(ud, READER_RVA)
    sec2.append('BFS from user DllMain VA %08x: visited %d states, paths to reader=%d' % (XIB+ud, vis, len(ps)))
    all_paths.extend(ps)

# prefer shortest path
all_paths.sort(key=lambda p: (len(p), p))
best = all_paths[0] if all_paths else None
sec2.append('shortest chain length (functions): %d' % (len(best) if best else 0))
if best:
    for idx, rva in enumerate(best):
        o = xoff(rva)
        first = XD[o:o+16] if o is not None else b''
        sec2.append('  [%d] VA %08x first16=%s' % (idx, XIB+rva, hx(first)))
        if idx+1 < len(best):
            nxt = best[idx+1]
            eo, ctx = edge_ctx[(rva, nxt)]
            sec2.append('       call@VA %08x e8=%s ctx=%s -> VA %08x' %
                        (XIB+eo, hx(XD[eo:eo+5]), hx(ctx), XIB+nxt))
else:
    sec2.append('NO STATIC PATH FOUND from any user DllMain to reader via E8 call graph')
    sec2.append('direct callers of reader: %s' % (' '.join('%08x' % (XIB+c) for c in sorted(caller_hits)) or 'NONE'))
    sec2.append('reachable set from user DllMain VA %08x size=%d' % (XIB+ud, vis))

# reader function internal calls, verify unique 0x10034131
flo, fhi = containing_func(READER_RVA)
reader_end = fhi if fhi else READER_RVA + 0x400
sec2.append('reader function range VA %08x .. %08x (next func start)' %
            (XIB+flo if flo else 0, XIB+fhi if fhi else 0))
rinternal = []
pos = xoff(READER_RVA)
endoff = xoff(reader_end) if reader_end else pos + 0x400
if pos is not None and endoff is not None:
    for ins in md.disasm(XD[pos:endoff], XIB+READER_RVA):
        if ins.mnemonic == 'call' and ins.op_str.startswith('0x'):
            try:
                t = int(ins.op_str, 16)
            except Exception:
                continue
            rinternal.append((ins.address, hx(ins.bytes), t))
sec2.append('reader internal E8 calls: %d' % len(rinternal))
for a, b, t in rinternal:
    sec2.append('  %08x %s -> %08x' % (a, b, t))
sec2.append('calls to 0x10034131 inside reader: %d' % sum(1 for _,_,t in rinternal if t == 0x10034131))

# exhaustive search for cmp dword ptr [reg+4], 0x00727444 encodings: 81 7x 04 imm32 / 81 7c 2x 04 imm32
sec4 = []
magic = b'\x44\x74\x72\x00'
cmp_hits = []
for modrm in range(0xc0, 0x100):
    pat = bytes([0x81, modrm, 0x04]) + magic
    pos = 0
    while True:
        pos = XD.find(pat, pos)
        if pos < 0: break
        cmp_hits.append((pos, pat)); pos += 1
    # 32-bit addressing with disp8 form for esp/ebp bases
    pat2 = bytes([0x81, 0x7c, modrm, 0x04]) + magic
    pos = 0
    while True:
        pos = XD.find(pat2, pos)
        if pos < 0: break
        cmp_hits.append((pos, pat2)); pos += 1
# also 3-byte form 83 /7 ib cannot encode 0x727444; skip by definition
cmp_hits.sort()
sec4.append('exhaustive pattern scan for 81 /7 [reg+4] imm32 0x00727444: %d hits' % len(cmp_hits))
for off, pat in cmp_hits:
    rva = xrva(off)
    lo, hi = containing_func(rva)
    sec4.append('  cmp VA %08x bytes=%s func=[%08x,%08x)' %
                (XIB+rva, hx(pat), XIB+lo if lo is not None else 0,
                 XIB+hi if hi is not None else 0))
    # verify disassembly
    for ins in md.disasm(XD[off:off+len(pat)+2], XIB+rva):
        sec4.append('    decoded: %s %s ; bytes=%s' % (ins.mnemonic, ins.op_str, hx(ins.bytes)))
        break

# ---------- ddraw trap ----------
sec6 = []
for rel, p, pe, dets in detour_files:
    if not rel.lower().endswith('ddraw.dll'):
        continue
    with open(p, 'rb') as f:
        rawall = f.read()
    for s in dets:
        name = s.Name.rstrip(b'\x00').decode('latin1')
        o = s.PointerToRawData
        b = rawall[o:o+s.SizeOfRawData]
        dws = [u32(b, i*4) for i in range(16)] if len(b) >= 0x40 else []
        cnt = 0; p2 = 0
        while True:
            p2 = b.find(b'\x44\x74\x72\x00', p2)
            if p2 < 0: break
            cnt += 1; p2 += 1
        sec6.append('%s %s VA=%08x vsize=%08x raw=%08x size=%08x' %
                    (rel, name, pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress,
                     s.Misc_VirtualSize, o, s.SizeOfRawData))
        sec6.append('  first16 dwords = %s' % hxA(dws))
        sec6.append('  magic 0x727444 occurrences in section raw bytes: %d' % cnt)

# ---------- conclusions ----------
q1 = ('Q1: %s' % ('xwis.dll 的 0x10033ce0 可静态上溯到本 DLL 用户 DllMain，链长 %d 级' % len(best)
                  if best else '未找到 xwis.dll 中 0x10033ce0 到用户 DllMain 的纯 E8 静态调用路径'))
q2_nonempty = [r for r in record_rows if r[7] is True]
q2 = ('Q2: %s' % ('ra2bench 内存在非空条目数组记录 %d 个' % len(q2_nonempty)
                  if q2_nonempty else 'ra2bench 内非空条目数组记录 0 个'))
sec0 = []
sec0.append('节 0 结论段')
sec0.append(q1)
sec0.append(q2)
sec0.append('支撑数字: PE=%d; 含 .detour* 节文件=%d; .detour* 节=%d; 其中 magic=0x727444 的记录=%d; dword2!=dword3 的记录=%d; xwis E8 总数=%d; reader 直接调用者=%d; reader+1/+0x10/bogus 反控命中=%d/%d/%d; magic cmp 命中=%d'
            % (len(pe_recs), len(set(r[0] for r in record_rows)), len(record_rows),
               sum(1 for r in record_rows if r[4] == 0x727444), len(q2_nonempty),
               len(e8_hits), len(caller_hits), ctrl1, ctrl2, ctrl3, len(cmp_hits)))
if best:
    sec0.append('Q1 链: ' + ' -> '.join('%08x' % (XIB+r) for r in best))

out = []
out.append('\n'.join(sec0))
out.append('')
out.append('节 1 PE 枚举与节表')
out.append('\n'.join(enum_lines))
out.append('\n'.join(sec_lines) if sec_lines else 'NO .detour* sections found')
out.append('')
out.append('节 2 xwis 调用链（逐级地址 + 字节）')
out.append('\n'.join(sec2))
out.append('')
out.append('节 3 E8 字节法调用者集合与三个反控')
out.append('\n'.join(sec3))
out.append('')
out.append('节 4 两处 cmp 字节')
out.append('\n'.join(sec4))
out.append('')
out.append('节 5 记录头对照表（逐文件 dword2 / dword3）')
out.append('file | section | record VA | dword0 | magic(dword1) | dword2 | dword3 | nonempty')
for r in record_rows:
    out.append('%s | %s | %08x | %08x | %08x | %08x | %08x | %s' %
               (r[0], r[1], r[2], r[3], r[4], r[5], r[6], str(r[7])))
out.append('')
out.append('节 6 ddraw 陷阱核实')
out.append('\n'.join(sec6) if sec6 else 'ddraw.dll not found or no .detour* sections')
out.append('')
out.append('节 7 无法判定与仍缺证据')
out.append('7.1 仅统计 E8 rel32 直接调用；FF /2 间接调用、虚表跳转未在字节法覆盖内。')
out.append('7.2 记录头 dword2/dword3 按卡面定义为条目数组起止偏移；若其基准非节起始 VA，则条目样本解释需复核。')
out.append('7.3 若 Q1 未闭合，可能因为用户 DllMain 经函数指针或跨节 thunk 调用读取器，静态字节法无法覆盖。')
out.append('')
out.append('SHA256(xwis.dll)=' + hashlib.sha256(XD).hexdigest())
out.append('SHA256(ddraw.dll)=' + hashlib.sha256(open(os.path.join(BENCH,'ddraw.dll'),'rb').read()).hexdigest())

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(out) + '\n')
print('WROTE', OUT)
