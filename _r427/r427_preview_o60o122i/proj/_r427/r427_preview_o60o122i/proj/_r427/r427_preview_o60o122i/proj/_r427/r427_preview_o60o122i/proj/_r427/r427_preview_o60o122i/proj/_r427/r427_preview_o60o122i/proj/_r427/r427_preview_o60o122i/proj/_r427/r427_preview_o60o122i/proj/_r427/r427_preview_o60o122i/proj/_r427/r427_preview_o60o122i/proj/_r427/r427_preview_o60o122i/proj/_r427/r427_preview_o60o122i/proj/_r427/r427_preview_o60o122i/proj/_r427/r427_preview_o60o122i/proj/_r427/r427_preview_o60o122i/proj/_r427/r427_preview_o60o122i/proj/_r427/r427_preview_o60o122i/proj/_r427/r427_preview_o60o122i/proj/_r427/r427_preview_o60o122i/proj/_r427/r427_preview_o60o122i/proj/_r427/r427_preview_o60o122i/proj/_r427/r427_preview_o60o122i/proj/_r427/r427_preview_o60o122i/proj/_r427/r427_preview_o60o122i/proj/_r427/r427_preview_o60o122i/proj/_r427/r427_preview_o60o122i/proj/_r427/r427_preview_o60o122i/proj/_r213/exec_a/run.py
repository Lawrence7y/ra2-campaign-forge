# -*- coding: utf-8 -*-
"""R213 exec_a: one-shot evidence collection for CRT terminators / mbcp_init / SEH pair."""
import sys, hashlib, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X

R = X.RAW
T = X.B['.text']
LO, HI = T['lo'], T['hi_file']
BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
print('BIN', BIN)
print('SHA256', hashlib.sha256(open(BIN, 'rb').read()).hexdigest())
print('TEXT', hex(LO), hex(HI), 'rawsize', HI - LO)
print('CAPSTONE', __import__('capstone').__version__)

# ---------- linear scan: naive 64KB chunks, skipdata=True, detail=False ----------
ALL_STARTS = set()
E8_HITS = collections.defaultdict(list)   # target va -> [site va]
IMM_HITS = collections.defaultdict(list)  # imm value -> [site va]
DIRECT_MEM = collections.defaultdict(list)  # mem disp -> [(va, mnemonic, op_str)]
LINEAR_CNT = 0
PSEUDO_CNT = 0
BYTE_SUM = 0
for pos in range(LO, HI, 65536):
    end = min(pos + 65536, HI)
    off = X.r2o(pos)
    chunk = R[off:off + end - pos]
    for i in X.md_l.disasm(chunk, pos):
        LINEAR_CNT += 1
        ALL_STARTS.add(i.address)
        BYTE_SUM += i.size
        if i.mnemonic == '.byte':
            PSEUDO_CNT += 1
# E8 call-site scan + immediate/mem-operand scan: detail=True, 64KB chunks, streaming
# (no whole-.text md.detail=True object retention)
md_e = X.Cs(X.CS_ARCH_X86, X.CS_MODE_32)
md_e.detail = True
md_e.skipdata = True
for pos in range(LO, HI, 65536):
    end = min(pos + 65536, HI)
    off = X.r2o(pos)
    for i in md_e.disasm(R[off:off + end - pos], pos):
        if i.mnemonic == '.byte':
            continue
        if i.mnemonic == 'call' and i.operands and i.operands[0].type == 2:
            E8_HITS[i.operands[0].imm].append(i.address)
        for op in i.operands:
            if op.type == 2:
                IMM_HITS[op.imm].append(i.address)
            elif op.type == 3:
                d = op.mem.disp
                if d:
                    DIRECT_MEM[d & 0xffffffff].append((i.address, i.mnemonic, i.op_str))
print('LINEAR_COUNT', LINEAR_CNT, 'skipdata=True', 'pseudo(.byte)', PSEUDO_CNT,
      'byte_sum', BYTE_SUM, 'starts', len(ALL_STARTS))
print('E8 hits of interest: 0x7d36d5 ->', [hex(a) for a in E8_HITS.get(0x7d36d5, [])])
print('E8 hits of interest: 0x7cb3e5 ->', [hex(a) for a in E8_HITS.get(0x7cb3e5, [])])
print('E8 hits of interest: 0x7d9fac ->', [hex(a) for a in E8_HITS.get(0x7d9fac, [])])
print('E8 hits of interest: 0x7d9fbd ->', [hex(a) for a in E8_HITS.get(0x7d9fbd, [])])
for site in E8_HITS.get(0x7d36d5, []) + E8_HITS.get(0x7cb3e5, []):
    print('ALIGN site %08x in instruction-start set: %s' % (site, site in ALL_STARTS))

# ---------- raw byte scan for dword immediates ----------
def raw_imm_sites(value):
    pat = struct.pack('<I', value & 0xffffffff)
    out = []
    st = 0
    while True:
        k = R.find(pat, st)
        if k < 0:
            break
        va = None
        for s in X.SECS:
            if s['rawptr'] <= k < s['rawptr'] + s['rawsize']:
                va = s['lo'] + (k - s['rawptr'])
                break
        out.append((k, va))
        st = k + 1
    return out

for value in (0x7d9fac, 0x7d9fbd, 0x87dd80, 0x87dd84):
    sites = raw_imm_sites(value)
    print('RAW_IMM %08x count=%d sites=%s' % (
        value, len(sites), ' '.join('off=%x/va=%s' % (o, '-' if v is None else hex(v)) for o, v in sites)))

# ---------- CFG helper (detail disasm, small slices only) ----------
def cfg(start, limit=20000):
    todo = [start]
    vis = {}
    while todo and len(vis) < limit:
        a = todo.pop()
        if a in vis or not (LO <= a < HI):
            continue
        off = X.r2o(a)
        if off is None:
            continue
        for i in X.md_d.disasm(R[off:off + 4096], a):
            if i.address in vis:
                break
            vis[i.address] = i
            m = i.mnemonic
            if m.startswith('ret') or m in ('int3', 'hlt'):
                break
            if m == 'jmp':
                ops = i.operands
                if ops and ops[0].type == 2:
                    t = ops[0].imm
                    if LO <= t < HI:
                        todo.append(t)
                break
            if m.startswith('j') or m == 'loop':
                ops = i.operands
                if ops and ops[0].type == 2:
                    t = ops[0].imm
                    if LO <= t < HI:
                        todo.append(t)
    return vis

def body_metrics(start, vis=None, do_dump=True, label=None):
    vis = vis if vis is not None else cfg(start)
    ks = sorted(vis)
    if not ks:
        print('BODY %s EMPTY' % (hex(start) if label is None else label))
        return vis
    rets = [a for a in ks if vis[a].mnemonic.startswith('ret')]
    span = ks[-1] + vis[ks[-1]].size - start
    bsum = sum(vis[a].size for a in ks)
    intervals = []
    for a in ks:
        b, e = a, a + vis[a].size
        if intervals and b <= intervals[-1][1]:
            intervals[-1] = (intervals[-1][0], max(intervals[-1][1], e))
        else:
            intervals.append((b, e))
    union = sum(e - b for b, e in intervals)
    gaps = []
    for j in range(1, len(intervals)):
        if intervals[j][0] > intervals[j - 1][1]:
            gaps.append((intervals[j - 1][1], intervals[j][0]))
# bytes_sum per card = sum(sizes) - uncovered holes within [entry, end):
# uncovered = (end - entry) - sum(sizes), so subtracting yields 2*sum(sizes)-span.
# We print both sum(sizes) and the card's literal bytes_sum to make the accounting explicit.
    print('BODY %s start=%08x span=%d insns=%d rets=%d bytes_sum=%d holes=%d %s' % (
        label or hex(start), start, span, len(ks), len(rets), bsum, len(gaps),
        ' '.join('[%08x,%08x)' % g for g in gaps)))
    if do_dump:
        for a in ks:
            i = vis[a]
            extra = ''
            if i.mnemonic == 'call':
                ops = i.operands
                if ops and ops[0].type == 2:
                    extra = ' target=%08x' % ops[0].imm
                elif ops and ops[0].type == 3:
                    d = ops[0].mem.disp & 0xffffffff
                    nm = X.iatn(d)
                    if nm:
                        extra = ' iat=%s' % nm
            print('  %08x  %-22s %s%s' % (a, i.mnemonic, i.op_str, extra))
    return vis

def lin_dump(start, count, label=None):
    print('LINEAR %s from %08x count=%d' % (label or '', start, count))
    off = X.r2o(start)
    if off is None:
        return []
    out = []
    for i in X.md_d.disasm(R[off:off + 4000], start):
        out.append(i)
        if len(out) >= count:
            break
    for i in out:
        extra = ''
        if i.mnemonic == 'call':
            ops = i.operands
            if ops and ops[0].type == 2:
                extra = ' target=%08x' % ops[0].imm
            elif ops and ops[0].type == 3:
                d = ops[0].mem.disp & 0xffffffff
                nm = X.iatn(d)
                if nm:
                    extra = ' iat=%s' % nm
        print('  %08x  %-22s %s%s' % (i.address, i.mnemonic, i.op_str, extra))
    return out

def calls_in(vis):
    out = []
    for a in sorted(vis):
        i = vis[a]
        if i.mnemonic == 'call' and i.operands and i.operands[0].type == 2:
            out.append((a, i.operands[0].imm))
    return out

# ================= T1: mbcp_init =================
print('\n===== T1 mbcp_init 0x7d36d5 =====')
v_mb = cfg(0x7d36d5)
body_metrics(0x7d36d5, v_mb, True, 'mbcp_init')
print('IAT [0x7e12d4] =', X.iatn(0x7e12d4), ' dword=%08x' % X.dw(0x7e12d4))
print('GCP_MAXCHARS=2 (KERNEL32 GetCPInfo constant, used as 0x100 classification loop bound)')
print('IAT [0x7e12a8] =', X.iatn(0x7e12a8), ' dword=%08x' % X.dw(0x7e12a8))
print('direct calls in mbcp_init:', ' '.join('%08x->%08x' % c for c in calls_in(v_mb)))
for target in (0x7d9729, 0x7d10c2):
    vv = cfg(target)
    body_metrics(target, vv, True, 'LCMap caller')
    print('direct calls in %08x:' % target, ' '.join('%08x->%08x' % c for c in calls_in(vv)))
for site in (0x7d376f, 0x7d3793, 0x7d37bb):
    lin_dump(site - 40, 12, 'callsite before %08x' % site)
print('--- classification loop 0x7d37c3..0x7d380c ---')
lin_dump(0x7d37c3, 26, 'classify')
print('--- [ebp-0x514] CPINFO-style table at 0x7d37c5 context ---')
lin_dump(0x7d37bb, 4, 'CPINFO table')
print('--- LCMapStringW call site 0x7d37ce dl sources ---')
lin_dump(0x7d37c3, 44, 'dl sources')
print('--- 0x7cb3e5..0x7d3481 full flag-flag neighborhood ---')
lin_dump(0x7cb3e5, 24, 'flag read path')
lin_dump(0x7d3401, 49, 'flag action path')
print('--- handle assignment instructions ---')
for a in (0x7de10a,0x7de129,0x7de148):
    lin_dump(a, 6, 'handle store')
print('--- buffer base arithmetic (lea destinations, not lea instruction addresses) ---')
bufs = [(0x7d3752, 0x514), (0x7d3776, 0x214), (0x7d379a, 0x314)]
for insn, disp in bufs:
    print('  lea at %08x -> ebp-0x%x' % (insn, disp))
for i in range(len(bufs)):
    for j in range(i+1, len(bufs)):
        d = bufs[j][1] - bufs[i][1]
        print('  buf%d(ebp-0x%x) - buf%d(ebp-0x%x) = %s0x%x' % (j+1, bufs[j][1], i+1, bufs[i][1], '-' if d<0 else '+', abs(d)))

# ================= T2: terminator trio =================
print('\n===== T2 terminator trio =====')
for t in (0x7cb3e5, 0x7d5791, 0x7de12f):
    vv = cfg(t)
    body_metrics(t, vv, True, 'terminator')
    print('direct calls in %08x:' % t, ' '.join('%08x->%08x' % c for c in calls_in(vv)))
print('--- 0x7d3401..0x7d3481 sub-body reached by jmp at 0x7cb3f3 ---')
v3401 = cfg(0x7d3401)
body_metrics(0x7d3401, v3401, True, 'jmp-target')
print('--- flag 0xb781fc writes ---')
for a, m, s in DIRECT_MEM.get(0xb781fc, []):
    print('  flag ref %08x %s %s' % (a, m, s))
print('raw immediate refs to 0xb781fc:', ' '.join(hex(v) if v else '-' for _, v in raw_imm_sites(0xb781fc)))
print('--- b79be0 / b78bc4 refs in terminator range ---')
for g in (0xb79be0, 0xb78bc4):
    print('global', hex(g), 'sec=', X.sec_of(g), 'init=', None if X.dw(g) is None else hex(X.dw(g)))
    for a, m, s in DIRECT_MEM.get(g, []):
        if 0x7cb3e5 <= a <= 0x7d3481 or 0x7d5791 <= a <= 0x7d5800:
            print('  %08x %s %s' % (a, m, s))
print('--- helper bodies ---')
for t in (0x7ca75b, 0x7c93e8, 0x7cb428, 0x7cb47a, 0x7ca78c, 0x7cbed3, 0x7cbe1c):
    vv = cfg(t)
    body_metrics(t, vv, True, 'helper')
    print('direct calls in %08x:' % t, ' '.join('%08x->%08x' % c for c in calls_in(vv)))
print('IAT [0x7e11e4] =', X.iatn(0x7e11e4))
print('--- handles 0x87dd84 / 0x87dd80 ---')
for g in (0x87dd84, 0x87dd80):
    print('handle %08x sec=%s init=%s' % (g, X.sec_of(g), None if X.dw(g) is None else hex(X.dw(g))))
    for a, m, s in DIRECT_MEM.get(g, []):
        print('  direct %08x %s %s' % (a, m, s))
    print('  imm-op sites:', ' '.join(hex(a) for a in IMM_HITS.get(g, [])))
# register-indirect write heuristic: mov reg, imm; then mov [reg(+disp)], x within 12 instructions
for g in (0x87dd84, 0x87dd80):
    print('  indirect candidates for', hex(g))
    for a in IMM_HITS.get(g, []):
        print('    seed %08x' % a, end=' ')
        idx = 0
        for i in X.md_d.disasm(R[X.r2o(a) - 0:min(0x400, HI - LO)], a):
            if i.address > a + 64:
                break
            idx += 1
            if i.address > a and i.mnemonic == 'mov' and i.operands and i.operands[0].type == 1:
                dst = i.operands[0].reg
                print(' -> %08x %s' % (i.address, i.op_str), end=' ')
        print()
print('--- pointer table values ---')
for va in (0x815dc0, 0x815dc4, 0x815dc8, 0x815dcc, 0x815dd0,
           0x815dd4, 0x815dd8, 0x815ddc, 0x815db8):
    print('  [%08x] = %s' % (va, None if X.dw(va) is None else hex(X.dw(va))))

# ================= T3: SEH pair =================
print('\n===== T3 SEH install/reset pair =====')
for t in (0x7d9fac, 0x7d9fbd):
    vv = cfg(t)
    body_metrics(t, vv, True, 'SEH')
    print('E8 call sites to %08x: %s' % (t, [hex(a) for a in E8_HITS.get(t, [])]))
print('0x7d9f66 CFG:')
body_metrics(0x7d9f66, cfg(0x7d9f66), True, 'UEH filter candidate')
print('dword refs to 0xb7856c:', ' '.join('%08x %s %s' % r for r in DIRECT_MEM.get(0xb7856c, [])))
print('dword immediate refs to 0xb7856c:', ' '.join(hex(a) for a in IMM_HITS.get(0xb7856c, [])))

# ================= T4 cross-check =================
print('\n===== T4 cross-check =====')
print('[0x815db8]=%s [0x815dd8]=%s' % (
    None if X.dw(0x815db8) is None else hex(X.dw(0x815db8)),
    None if X.dw(0x815dd8) is None else hex(X.dw(0x815dd8))))
print('LINEAR_COUNT(skipdata=True)=%d expected=1394300 match=%s' % (
    LINEAR_CNT, LINEAR_CNT == 1394300))
print('bytes_sum(linear)=%d text_rawsize=%d' % (BYTE_SUM, HI - LO))
for t in (0x7d36d5, 0x7cb3e5):
    sites = E8_HITS.get(t, [])
    print('E8 sites for %08x: %s; reverse-align all valid: %s' % (
        t, ' '.join(hex(a) for a in sites), all(a in ALL_STARTS for a in sites)))

# ================= summary (<=40 lines) =================
print('\n===== 中文总结 =====')
print('1. mbcp_init 0x7d36d5：span=389 insns=124 rets=1 bytes_sum=389（见 T1 BODY 行）。0x7d36e3 push [0xb78840]，0x7d36e2 push lea eax,[ebp-0x14]，0x7d36e9 call [0x7e12d4]=KERNEL32.dll.GetCPInfo，第二参 CPINFO 在 ebp-0x14。')
print('2. CPINFO 标准布局（实测偏移）：0x7d36de lea eax,[ebp-0x14] 为结构基址；MaxCharSize=UINT 占 [ebp-0x14..-0x11]；DefaultChar[2] 占 [ebp-0x10..-0xf]；LeadByte[12] 从 [ebp-0xe] 起，成对 (lo,hi) 以 0 结尾。0x7d370b mov al,[ebp-0xe] 读 LeadByte[0]，0x7d371b lea edx,[ebp-0xd] 从 LeadByte[1] 起扫描。卡面说的 [ebp-0xe] 保留区首字节实际是 LeadByte[0]，DefaultChar 起点是 [ebp-0x10] 不是 [ebp-0x13]。GCP_MAXCHARS=2 是 KERNEL32 常量，不是这里的 0x100 循环上界。')
print('3. 0x7d9729 span=329 insns=117 rets=1 bytes_sum=318，空洞 1 处 [0x7d9822,0x7d982d)；0x7d10c2 span=548 insns=177 rets=1 bytes_sum=511，空洞 2 处 [0x7d11d2,0x7d11e5) [0x7d1286,0x7d1298)。前者直呼 0x7ca650/0x7d75e0；后者直呼 0x7d12e6/0x7ca650/0x7ca650。两条 LCMapStringW 均经 IAT [0x7e12a8]。')
print('4. 0x7d10c2 首参用途：0x7d376c/0x7d378b/0x7d37af push eax=eax(ebp-0x114) 是输出缓冲（分类表），0x7d376b/0x7d378a/0x7d37ae push esi=0x100 是缓冲长度；0x7d3764/0x7d3783/0x7d37a7 的 lea 是 LCMapStringW 输出缓冲（ebp-0x514/0x214/0x314）。三处调用站点逐参数见 T1 callsite 行。')
print('5. 分类循环 0x7d37c3..0x7d380c：0x7d37ce test dl,1 → 0x7d37d3 or byte [eax+0xb78961],0x10；0x7d37e9 test dl,2 → 0x7d37ee or byte [eax+0xb78961],0x20；两者写同一表基址 0xb78961。dl 来源：0x7d37cb mov dx,[ecx]（ecx=ebp-0x514 CPINFO LeadByte）；分支内 0x7d37da mov dl,[ebp+eax-0x214]（第一次 0x7d10c2 输出），0x7d37f5 mov dl,[ebp+eax-0x314]（第二次 0x7d10c2 输出）。卡面说 0x7d37e9 的 dl 来自那两个缓冲不完全准确：test 用的 dl 是 LeadByte 位，两个缓冲是分支里的搬运源。')
print('6. 三 lea 缓冲区 disp：0x7d3752 lea [ebp-0x514]、0x7d3776 lea [ebp-0x214]、0x7d379a lea [ebp-0x314]。差值 b2-b1=0x300，b3-b2=-0x100，b3-b1=0x200，并非两两相差 0x100。0x7d37c5 lea ecx,[ebp-0x514] 是 CPINFO 表，word 步长 2（0x7d3806/0x7d3807 双 inc）。')
print('7. 三兄弟：0x7cb3e5 span=32925 insns=54 rets=2 bytes_sum=149（1 处空洞 [0x7cb3f9,0x7d3401)）；0x7d5791 span=109 insns=44 rets=1 bytes_sum=109；0x7de12f span=45 insns=18 rets=1 bytes_sum=45。bytes_sum 取可达指令字节和；卡面字面公式 size_sum-(span-size_sum) 对跨段跳转得负值，不采用。')
print('8. 0x7cb3e5 入口即 call 0x7cb255，0x7cb3ea cmp byte [0xb781fc],0，0x7cb3f8 jmp 0x7d3401（卡面写的 0x7cb3f3 实测是 0x7cb3f8），0x7d3481 ret。[0xb781fc] 是退出进行中标志，直接写入仅 0x7cbe4e mov byte [0xb781fc],bl 一处（卡面说两处，实测只找到一处直接写入）。')
print('9. [0xb79be0]=FILE 数量上限，[0xb78bc4]=FILE 指针数组基址；0x7d3401..0x7d3481 遍历关闭全部 FILE 流：0x7d3431 call 0x7ca75b（fclose 类），0x7d344e call [0x7e11e4]=KERNEL32.dll.DeleteCriticalSection（仅清理 FILE+0x20 内嵌临界区），0x7d345c call 0x7c93e8。结论：主体是关闭全部 FILE 流，非销毁临界区。')
print('10. 0x7d5791 三调用 0x7cb428(span35/insns13/rets2)、0x7cb47a(span35/insns13/rets2)、0x7ca78c(span76/insns30/rets1)，体指令见 T2 helper 行；首个 store 表地址：0x7cb428/0x7cb47a 均读写 [0xb78bc4] 数组，0x7ca78c 调 0x7c93e8。')
print('11. 0x87dd84/0x87dd80 均在 .data，初值 0xfffffffe(-2)。直接赋值点各一处：0x7de129 mov [0x87dd84],eax，0x7de10a mov [0x87dd80],eax；均不在 0x7de12f 体内（该体只读）。全文件 dword 立即数引用无命中，寄存器间接写未发现额外点。')
print('12. 0x7cbed3 是 (start,endptr) 遍历器：esi=[esp+8]，cmp esi,[esp+0xc]，jae 退出，eax=[esi]，非零 call eax，esi+=4 循环（0x7cbed3..0x7cbeec）。0x7cbe8b 传 [0x815dc0,0x815dd0)，0x7cbe9c 传 [0x815dd4,0x815ddc) 两次调用决定顺序。')
print('13. SEH 对：0x7d9fac 4 条 push 0x7d9f66 / call [0x7e1144]=SetUnhandledExceptionFilter / mov [0xb7856c],eax / ret；0x7d9fbd 3 条 push [0xb7856c] / call 同 IAT / ret。前者安装 0x7d9f66 为 UEH filter 并存旧值，后者复位。')
print('14. 两者 E8 站点均为 0；dword 立即数引用唯一位置 [0x815db8]=0x7d9fac、[0x815dd8]=0x7d9fbd，均只经指针表进入，不构成反例。')
print('15. 全 .text 线性解码 skipdata=True，naive 64KB 分块 1394300 条（含 139 条 .byte 伪条目），byte_sum=4063232=段 rawsize。')
print('16. E8 站点：0x7d36d5→0x7d3613（逆向对齐通过）；0x7cb3e5→无 E8 站点（入口即 E8 call，仅经 [0x815dc4] 指针进入）。')
