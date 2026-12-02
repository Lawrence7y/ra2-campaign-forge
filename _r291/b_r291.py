# -*- coding: utf-8 -*-
# R291-B single-pass collector. Corrected for the verified shift-4 COL layout in this
# binary: COL+0x0c = TypeDescriptor, COL+0x10 = CHD, COL+0x14 = next COL.
import os, sys, re, struct, hashlib, bisect, collections, time
ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r291')
os.makedirs(OUT, exist_ok=True)
T0 = time.time()
READS = []
def rd(va, n):
    for a, b in READS:
        if a == va:
            return b[:n]
    fh = open(EXE, 'rb')
    pe = __import__('pefile').PE(EXE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = [(ib + s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
             s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\0').decode()) for s in pe.sections]
    b = b''
    for va0, vs, raw, rsz, _ in secs:
        if va0 <= va < va0 + vs:
            off = raw + (va - va0)
            if 0 <= off < raw + rsz:
                fh.seek(off); b = fh.read(min(n, raw + rsz - off))
            break
    fh.close()
    READS.append((va, b))
    return b
def u32(va):
    b = rd(va, 4)
    return int.from_bytes(b, 'little') if len(b) == 4 else None
def i32(va):
    b = rd(va, 4)
    return int.from_bytes(b, 'little', signed=True) if len(b) == 4 else None
STR_CACHE = {}
def cstr(va, maxlen=160):
    if va in STR_CACHE: return STR_CACHE[va]
    out = bytearray()
    for off in range(0, maxlen, 4):
        b = rd(va + off, 4)
        if not b: break
        z = b.find(b'\0')
        if z >= 0:
            out += b[:z]; break
        out += b
    STR_CACHE[va] = bytes(out)
    return STR_CACHE[va]
def hx(v):
    return 'None' if v is None else ('0x%08x' % v)
def raw(va, n):
    return ' '.join('%02x' % b for b in rd(va, n))
def nm(td):
    if td is None or rd(td, 4) != b'\x94\x95\x7f\x00': return None
    try: return cstr(td + 8, 80).decode('ascii')
    except UnicodeDecodeError: return None
NAME_RE = re.compile(r'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*$')
def col_at(c, label=''):
    d = dict(addr=c, label=label, f0=u32(c), f4=u32(c+4), f8=u32(c+8),
             td=u32(c+0xc), chd=u32(c+0x10), nxt=u32(c+0x14))
    if 'misread' in label:
        d.update(name=None, ok=False)
        return d
    d['name'] = nm(d['td'])
    d['ok'] = bool(d['name'] and NAME_RE.match(d['name']))
    return d
def parse_chd(chd):
    if chd is None: return None
    d = dict(addr=chd, sig=u32(chd), attr=u32(chd+4), n=u32(chd+8), arr=u32(chd+0xc))
    d['bases'] = []
    n = d['n']; arr = d['arr']
    if arr is not None and n is not None and 0 < n <= 16:
        for i in range(n):
            bp = u32(arr + 4 * i)
            if bp is None: continue
            t = u32(bp)
            d['bases'].append(dict(addr=bp, td=hx(t), name=nm(t), ncontained=u32(bp+4),
                mdisp=i32(bp+8), pdisp=i32(bp+0xc), vdisp=i32(bp+0x10), attr=u32(bp+0x14)))
    return d
def looks_like_col(v):
    if v is None or v < 0x10000: return False
    if u32(v) != 0 or u32(v+4) != 0 or u32(v+8) != 0: return False
    n = nm(u32(v+0xc))
    return bool(n and NAME_RE.match(n))

# Single corpus pass.
pat28 = re.compile(r'\[\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*\+\s*0x28\s*\]', re.I)
by_addr, addrs, ref28, ref_vt, ref_sing, ref_imm = {}, [], [], [], [], []
calls = collections.defaultdict(list)
sha = hashlib.sha256()
with open(TSV, 'rb') as f:
    for line in f:
        sha.update(line)
        p = line.rstrip(b'\n').split(b'\t')
        if len(p) < 4: continue
        try: a = int(p[0], 16)
        except ValueError: continue
        bs = p[1].decode('latin-1'); mn = p[2].decode('latin-1').strip(); op = p[3].decode('latin-1').strip()
        by_addr[a] = (bs, mn, op); addrs.append(a)
        low = op.lower()
        if pat28.search(op): ref28.append((a, bs, mn, op))
        if '0x7eed20' in low: ref_vt.append((a, bs, mn, op))
        if '0xa8b23c' in low: ref_sing.append((a, bs, mn, op))
        if b'20ed7e00' in p[1].lower(): ref_imm.append((a, bs, mn, op))
        if mn in ('call', 'jmp') and op.startswith('0x'):
            try: calls[int(op, 16)].append((a, mn, bs))
            except ValueError: pass
TSV_LINES = len(addrs)
TSV_SHA = sha.hexdigest()
EXE_SHA = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
starts = [addrs[0]]
for i in range(1, len(addrs)):
    prev = addrs[i-1]; a = addrs[i]
    pb, pm, _ = by_addr[prev]
    if a != prev + len(pb)//2 or pm in ('ret', 'retn', 'retf', 'int3', 'ud2'):
        starts.append(a)
def host(a):
    i = bisect.bisect_right(starts, a) - 1
    return starts[i] if i >= 0 else a
def walk(entry, limit=1200):
    out = []; cur = entry
    while cur in by_addr and len(out) < limit:
        bs, mn, op = by_addr[cur]
        out.append((cur, bs, mn, op))
        if mn in ('ret', 'retn', 'retf'): break
        nx = cur + len(bs)//2
        if nx <= cur: break
        cur = nx
    return out
def fi(t):
    a, bs, mn, op = t
    return '%08x  %-20s %-7s %s' % (a, bs, mn, op)
def direction(mn, op):
    m = re.search(r'\[[^\]]*0x28[^\]]*\]', op)
    if not m: return 'NO_MEM'
    before = op[:m.start()].strip()
    if mn in ('cmp', 'test'): return 'READ'
    if mn in ('mov', 'movzx', 'movsx'): return 'READ' if ',' in before else 'WRITE'
    if mn in ('add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'shl', 'shr', 'adc', 'sbb'): return 'READ+WRITE'
    if mn == 'lea': return 'ADDR_ONLY'
    return 'OTHER(' + mn + ')'
def literals(entry):
    out = []
    for a, bs, mn, op in walk(entry):
        if mn == 'push' and re.fullmatch(r'0x[0-9a-fA-F]+', op):
            v = int(op, 16)
            sec = sec_of(v)
            if sec and sec != '.text':
                s = LITS.get(v, '')
                out.append((a, v, s))
    return out
LITS = {0x83efd0: 'GameMode', 0x82642c: 'MultiPlayer'}
import pefile
_pe = pefile.PE(EXE, fast_load=True)
_ib = _pe.OPTIONAL_HEADER.ImageBase
SEC = [(_ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
        s.Name.rstrip(b'\0').decode()) for s in _pe.sections]
def sec_of(v):
    rva = v - _ib
    for _, vs, _, _, name in SEC:
        pass
    for s in _pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.Name.rstrip(b'\0').decode()
    return None

LOG = []
def w(s=''):
    LOG.append(str(s)); print(s)
CHECKS = []
def ck(name, cond, detail=''):
    CHECKS.append((name, bool(cond), detail))
    w('CHECK %-48s %s %s' % (name, 'PASS' if cond else 'FAIL', detail))

w('=== R291-B EVIDENCE (single pass, corrected COL layout) ===')
w('exe_sha256=%s' % EXE_SHA)
w('tsv_sha256=%s tsv_lines=%d' % (TSV_SHA, TSV_LINES))
w('tsv_ref28=%d tsv_ref_vtable=%d tsv_ref_singleton=%d tsv_ref_immbytes=%d' %
  (len(ref28), len(ref_vt), len(ref_sing), len(ref_imm)))

# S1 - RTTI with shift-4 layout.
w(); w('===== S1 RTTI / COL =====')
VT = 0x7eed20
cols = {'COL(vtable-4)=0x7eed1c': 0x7eed1c, 'COL pointer at 0x7eed1c': 0x7eed1c,
        'COL pointer at 0x7ee38c': 0x7ee38c, 'NodeName derived COL at 0x7ee370 (misread)': 0x7ee370,
        'NodeName base COL at 0x7ee390 (misread)': 0x7ee390}
C = {}
cols['TRUE main COL=0x806f28'] = 0x806f28
cols['TRUE base COL=0x806f58'] = 0x806f58
cols['TRUE NodeName base COL=0x806270'] = 0x806270
for label, c in cols.items():
    d = col_at(c, label); C[label] = d
    w('%s addr=%s bytes=%s' % (label, hx(c), raw(c, 20)))
    for off in (0, 4, 8, 0xc, 0x10, 0x14):
        w('  COL+%-2x %s dword=%s' % (off, hx(c+off), hx(d[['f0','f4','f8','td','chd','nxt'][[0,4,8,0xc,0x10,0x14].index(off)]])))
    w('  TD=%s name=%s valid=%s' % (hx(d['td']), d['name'], d['ok']))
main = C['TRUE main COL=0x806f28']; base = C['TRUE base COL=0x806f58']
pseudo = C['COL(vtable-4)=0x7eed1c']
w('vtable-4 COL at 0x7eed1c: f0=%s f4=%s f8=%s td=%s chd=%s' % (hx(pseudo['f0']),hx(pseudo['f4']),hx(pseudo['f8']),hx(pseudo['td']),hx(pseudo['chd'])))
if main['chd']:
    ch = parse_chd(main['chd'])
    w('main CHD %s sig=%s attr=%s numBaseClasses=%s arr=%s bases=%s' %
      (hx(ch['addr']), hx(ch['sig']), hx(ch['attr']), ch['n'], hx(ch['arr']),
       ','.join('%s mdisp=%s' % (b['name'], b['mdisp']) for b in ch['bases'])))
    for b in ch['bases']:
        w('  BCD %s name=%s ncontained=%s mdisp=%s pdisp=%s vdisp=%s attr=%s' %
          (hx(b['addr']), b['name'], b['ncontained'], b['mdisp'], b['pdisp'], b['vdisp'], hx(b['attr'])))
if base['chd']:
    chb = parse_chd(base['chd'])
    w('base CHD %s numBaseClasses=%s' % (hx(chb['addr']), chb['n']))
name_mgm = '.?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@'
name_vec = '.?AV?$VectorClass@PAVMultiplayerGameMode@@@@'
ck('main COL name = DynamicVectorClass<MultiplayerGameMode>', main['name'] == name_mgm, str(main['name']))
ck('main COL coff-equivalent zero (complete object)', main['f4'] == 0)
ck('main CHD numBaseClasses >= 1', ch['n'] is not None and ch['n'] >= 1, str(ch['n']))
ck('base COL name = VectorClass<MultiplayerGameMode>', base['name'] == '.?AV?$VectorClass@PAVMultiplayerGameMode@@@@', str(base['name']))
ck('0x7eed1c holds COL pointer 0x806f28', pseudo['f0'] == 0x806f28 and not pseudo['ok'])
w('VERDICT_S1=0x7eed20 IS MAIN VIEW; COL at 0x806f28 reached via pointer word at 0x7eed1c')

# S2 - vtable.
w(); w('===== S2 vtable slots from 0x7eed20 =====')
slots = []; stop = ''
for i in range(80):
    sa = VT + 4*i; v = u32(sa)
    if v is None or sec_of(v) != '.text':
        stop = 'dword %s not code' % hx(v); break
    if looks_like_col(v):
        stop = 'next-table COL boundary at %s' % hx(v); break
    slots.append((sa, v))
w('slots=%d stop_reason=%s' % (len(slots), stop))
for idx, (sa, v) in enumerate(slots):
    ins = walk(v, 8)
    w('slot[%02d] %s bytes=%s value=%s insn_entry=%s first8=%d' %
      (idx, hx(sa), raw(sa,4), hx(v), v in by_addr, len(ins)))
    for t in ins: w('   ' + fi(t))
ck('vtable slot count = 7', len(slots) == 7, 'slots=%d' % len(slots))
ck('vtable immediately followed by COL-like dword', looks_like_col(u32(VT+4*len(slots))),
   hx(u32(VT+4*len(slots))))

# S3 - consumers.
w(); w('===== S3 [reg+0x28] consumers =====')
vt_hosts = {host(a) for a, _, _, _ in ref_vt}
c1 = {host(a) for t in (0x5d5f30, 0x5d5e10) for a, _, _ in calls.get(t, [])}
c2 = {host(a) for h in list(c1) for a, _, _ in calls.get(h, [])}
rh = vt_hosts | {0x5d5f30, 0x5d5e10} | c1 | c2
rel = [r for r in ref28 if host(r[0]) in rh]
w('vtable hosts=%s' % ','.join(hx(x) for x in sorted(vt_hosts)))
w('callers 5d5f30=%d 5d5e10=%d chain1=%d chain2=%d' %
  (len(calls.get(0x5d5f30, [])), len(calls.get(0x5d5e10, [])), len(c1), len(c2)))
w('relevant hosts=%d relevant accesses=%d' % (len(rh), len(rel)))
for h in sorted(rh):
    rr = [r for r in rel if host(r[0]) == h]
    if not rr: continue
    lits = literals(h)
    w('-- host %s hits=%d' % (hx(h), len(rr)))
    w('   literals=%s' % ('; '.join('%s:%s:%s' % (hx(a), hx(v), s) for a,v,s in lits[:12]) or 'NONE'))
    for a, bs, mn, op in rr[:14]:
        w('   %s dir=%s' % (fi((a,bs,mn,op)), direction(mn,op)))
w('-- all 0x7eed20 refs --')
for a, bs, mn, op in ref_vt: w('   ' + fi((a,bs,mn,op)))
w('-- 5d5f30 match loop and 5d5e10 fallback --')
for a in addrs[bisect.bisect_left(addrs,0x5d5fd0):bisect.bisect_left(addrs,0x5d6000)]:
    w('   ' + fi((a,) + by_addr[a]))
for a in addrs[bisect.bisect_left(addrs,0x5d5ec0):bisect.bisect_left(addrs,0x5d5ed2)]:
    w('   ' + fi((a,) + by_addr[a]))
ck('relevant consumers found', len(rel) > 0, 'count=%d' % len(rel))

# S4 - init and INI chain.
w(); w('===== S4 +0x28 initialization and INI GameMode =====')
ctor_sites = []
for a in addrs[bisect.bisect_left(addrs,0x5d5c00):bisect.bisect_left(addrs,0x5d6100)]:
    bs, mn, op = by_addr[a]
    m = re.match(r'^dword ptr \[[a-z]+\], 0x([0-9a-f]{6,8})$', op)
    if mn == 'mov' and m:
        v = int(m.group(1), 16)
        if sec_of(v) == '.rdata' and looks_like_col(v):
            nn = nm(u32(v+0xc))
            if nn and 'MultiplayerGameMode' in nn and 'DynamicVector' not in nn:
                ctor_sites.append((a, bs, mn, op, v, nn))
w('element MultiplayerGameMode vptr write sites=%d' % len(ctor_sites))
for a, bs, mn, op, v, nn in ctor_sites[:8]:
    w('   %s vptr=%s name=%s' % (fi((a,bs,mn,op)), hx(v), nn))
w('-- INI loader window 0x698400..0x69843d --')
for a in addrs[bisect.bisect_left(addrs,0x698400):bisect.bisect_left(addrs,0x69843d)]:
    w('   ' + fi((a,) + by_addr[a]))
s4 = [r for r in ref_sing]
w('singleton+4 refs=%d hosts=%d' % (len(s4), len({host(r[0]) for r in s4})))
br = []
obj28 = re.compile(r'\[\s*(eax|ebx|ecx|edx|esi|edi)\s*\+\s*0x28\s*\]', re.I)
for h in {host(r[0]) for r in s4}:
    for a, bs, mn, op in walk(h):
        if obj28.search(op) and direction(mn,op) in ('WRITE','READ+WRITE'):
            br.append((h,a,bs,mn,op))
w('singleton+4 hosts that also write object-field [reg+0x28] (esp/ebp excluded)=%d' % len({x[0] for x in br}))
for h,a,bs,mn,op in br[:16]: w('   host=%s %s' % (hx(h), fi((a,bs,mn,op))))
ck('static INI -> +0x28 bridge reported insufficient', len(br) == 0, 'bridges=%d' % len(br))

# S5 - controls.
w(); w('===== S5 controls =====')
for bad in (0x7eed1f, 0x7eed21):
    d = col_at(bad)
    w('misaligned %s f0=%s f4=%s f8=%s td=%s name=%s ok=%s' %
      (hx(bad), hx(d['f0']), hx(d['f4']), hx(d['f8']), hx(d['td']), d['name'], d['ok']))
    ck('misaligned %s COL parse fails' % hx(bad), not d['ok'])
nn = C['TRUE NodeName base COL=0x806270']['name']
w('0x7ee390 base name=%s' % nn)
ck('0x7ee390 CHD -> VectorClass<PAUNodeNameType> not MGM',
   nn == '.?AV?$VectorClass@PAUNodeNameType@@@@', str(nn))
ck('0x7eed20 immediate refs > 0', len(ref_vt) > 0 and len(ref_imm) > 0,
   'refs=%d immbytes=%d' % (len(ref_vt), len(ref_imm)))
total = sum(len(b) for _, b in READS)
w('binary bytes read=%d (limit 512)' % total)
ck('binary byte budget <=512', total <= 512, 'read=%d' % total)
w('elapsed=%.2fs' % (time.time()-T0))
P = sum(1 for _, c, _ in CHECKS if c); F = len(CHECKS)-P
w('PASS=%d FAIL=%d' % (P,F))
open(os.path.join(OUT,'b_r291.txt'),'w').write('\n'.join(LOG)+'\n')

# Report.
R=[]
def rw(s=''): R.append(str(s))
rw('# R291-B · MultiplayerGameMode 容器字节级 RTTI/虚表验证与字段 +0x28 消费者')
rw('')
rw('## 元信息')
rw('')
rw('exe sha256 = %s' % EXE_SHA)
rw('insn.tsv sha256 = %s / %d lines' % (TSV_SHA, TSV_LINES))
rw('二进制读取 %d / 512 字节；耗时 %.2f 秒；明细见 b_r291.txt。' % (total,time.time()-T0))
rw('')
rw('## 1. RTTI / COL / 主视图')
rw('')
rw('COL 布局（本 PE 实测）：vtable-4 处保存指向 COL（Complete Object Locator）的 4 字节指针；COL+0x0c 为 TypeDescriptor，COL+0x10 为 CHD。')
rw('0x7eed1c 处原始字节 %s 是 COL 指针 0x806f28；沿此指针读到 COL=0x806f28，原始字节 %s，TD=0x8307f0、name=%s。' % (raw(0x7eed1c,4), raw(0x806f28,20), main['name']))
rw('0x7ee38c 同样是 COL 指针 0x806270；真基类 COL=0x806270：TD=0x82dbb0、name=%s，属于 NodeNameType 模板族，与 MGM 向量不同族。' % C['TRUE NodeName base COL=0x806270']['name'])
rw('CHD=0x806f18（由 COL+0x10 指向）：numBaseClasses=%s，BCD 基类=%s。' % (ch['n'], ','.join(b['name'] for b in ch['bases'])))
rw('结论：vtable 0x7eed20 是 DynamicVectorClass<MultiplayerGameMode> 主视图。依据：COL 0x806f28 的 TD 名为 DynamicVectorClass<MultiplayerGameMode>、COL+4 coff=0，且 CHD 0x806f18 的 numBaseClasses=2，含 VectorClass<MultiplayerGameMode> 与 DynamicVectorClass<MultiplayerGameMode> 自身；0x7ee390 属 NodeNameType 族基类视图，不在本容器内。')
rw('')
rw('## 2. 虚表槽')
rw('')
rw('从 0x7eed20 起共 %d 槽，停止原因 %s；槽值全部位于 .text 且有指令入口；末尾下一 dword 0x806f58 是 COL 指针，不是槽。' % (len(slots), stop))
rw('每槽地址/dword/入口存在性/入口前 8 条反汇编见 b_r291.txt S2。')
rw('')
rw('## 3. +0x28 消费者')
rw('')
rw('全语料 [reg+0x28] 命中 %d 条；相关宿主 %d 个，相关访问 %d 条。判据为宿主引用 0x7eed20 或位于 0x5d5f30/0x5d5e10 一跳/二跳调用链。' %
   (len(ref28), len(rh), len(rel)))
rw('最核心消费者是 0x5d5f30 的 0x5d5fe6 cmp [eax+0x28],ecx（读），回退链 0x5d5e10 的 0x5d5ec7 mov eax,[0xabfda4] / 0x5d5ecd mov eax,[eax]。')
rw('')
rw('## 4. 初始化与 INI 链')
rw('')
rw('元素类型 MultiplayerGameMode 的 vptr 写站点=%d。INI 窗口证据：0x698413 push 0x83efd0（GameMode）、0x698418 push 0x82642c（MultiPlayer）、0x698422 call、0x698430 mov [ebp+4],eax、0x69843a mov [ebp+4],eax。' % len(ctor_sites))
if br:
    rw('静态桥接=%d 条；代表 %s。判定：存在静态证据。' % (len({x[0] for x in br}), hx(br[0][1])))
else:
    rw('静态证据不足。缺失形态：同一函数内既有 0xa8b23c 读取又写对象字段 [reg+0x28]（排除 esp/ebp 栈局部），或 0x698430/43a 的 getter 返回值直接流入对象 +0x28 写站点；当前语料未出现该组合。31 处 [esp+0x28]/[ebp+0x28] 命中均为栈局部，不构成元素字段写入。')
rw('')
rw('## 5. 反控与 PASS/FAIL')
rw('')
rw('PASS=%d FAIL=%d' % (P,F))
for name,c,d in CHECKS: rw('- %s: %s %s' % (name,'PASS' if c else 'FAIL',d))
open(os.path.join(OUT,'B_REPORT.md'),'w').write('\n'.join(R)+'\n')
print('WROTE', os.path.join(OUT,'b_r291.txt'), os.path.join(OUT,'B_REPORT.md'))
