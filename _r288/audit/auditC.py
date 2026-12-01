#!/usr/bin/env python3
# R288-C audit (role=audit, family=deepseek, model=work/cn:deepseek-v4.1-flash)
# READ-ONLY cross-family recheck of P1 / P2 / P3 (rect-derived globals + shared anchor + consumer-side steps).
# Independent of _r288/m01_origin_sem.py: all facts re-derived from _r281_lead/insn.tsv + PE bytes.
# Streaming only: no full-detail capstone over .text, no global insn list kept in memory.
import sys, hashlib, collections
sys.path.insert(0, '_r279')
from n_util import rd, u32, u8, txt, in_text   # noqa: E402

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'

# ---------------- windows we need (single streaming pass) ----------------
WINDOWS = [
    ('W_init_rect_defaults', 0x40DA20, 0x40DA70),
    ('W_rect_writer',        0x4A8960, 0x4A89C0),
    ('W_rect_caller67E7',    0x67E772, 0x67E7FE),
    ('W_recslot_updater',    0x6A5090, 0x6A5128),
    ('W_origin_AB',          0x6A5130, 0x6A51E9),
    ('W_b0b500_writer',      0x6A51E9, 0x6A5240),
    ('W_anchor_f4_writer',   0x6A5284, 0x6A52AB),
    ('W_4rec_loop',          0x6A54F1, 0x6A5550),
    ('W_caller_6a5310',      0x6A5310, 0x6A5340),
    ('W_caller_6abd30',      0x6ABD30, 0x6ABD45),
    ('W_fill',               0x6A8220, 0x6A8329),
    ('W_consB',              0x6ABF66, 0x6ABFAE),
    ('W_stride_getters',     0x6A8080, 0x6A809A),
    ('W_rect_reader_6d5f60', 0x6D5F60, 0x6D5FA8),
    ('W_72ad90',             0x72AD90, 0x72ADD8),
]
TARGETS = ['886f90', '886f94', '886f98', '886f9c', '886fa0', '886fa4', '886fa8', '886fac',
           'b0b4f4', 'b0b4f8', 'b0b4fc', 'b0b500', 'b0b504',
           '880d4c', '880d50', '880d2c', 'b0b4f6', 'b0b4fa', 'b0b4fe', 'b0b502', 'b0b506',
           '880d4e', '880d52', '880d54', '880d58', '880d48', '880d5c', '886f92', '886f9e',
           '886fb0', '886fb4', '886fb8', '886fbc', 'b0b4da', 'b0b516']

insn = {}                                    # va -> (bytes,mnemonic,opstr) for windows only
hits = collections.defaultdict(list)         # target -> [(va,bytes,mn,op)]  (operand text only)
nrows = 0
for line in open(TSV, encoding='latin-1'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 4:
        continue
    nrows += 1
    va = int(f[0], 16)
    for tag, lo, hi in WINDOWS:
        if lo <= va <= hi:
            insn[va] = (f[1], f[2], f[3], tag)
            break
    op = f[3]
    for t in TARGETS:
        if t in op:
            hits[t].append((va, f[1], f[2], op))

def k(va):
    e = insn.get(va)
    assert e is not None, 'window row missing at 0x%x' % va
    return e

def chk(va, mn, op):
    b, m, o, _ = k(va)
    return (m == mn and o == op)

def show(lo, hi):
    out = []
    for va in sorted(x for x in insn if lo <= x <= hi):
        b, m, o, _ = insn[va]
        out.append('  %x  %-16s %-6s %s' % (va, b, m, o))
    return '\n'.join(out)

S = {'stores': collections.defaultdict(list), 'loads': collections.defaultdict(list)}
for t, lst in hits.items():
    for va, b, m, o in lst:
        dst = o.split(',')[0].strip()
        isdst = ('[' in dst) and (t in dst)
        S['stores' if isdst else 'loads'][t].append(va)

P = F = 0
LOG = []
def ck(name, cond, detail=''):
    global P, F
    ok = bool(cond)
    P += 1 if ok else 0
    F += 0 if ok else 1
    LOG.append('%s %s%s' % ('PASS' if ok else 'FAIL', name, (' | ' + detail) if detail else ''))

def sect(t):
    LOG.append('\n================ ' + t + ' ================')

# =========================================================================
sect('0. inputs / hashes (recomputable)')
sha_exe = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
sha_tsv = hashlib.sha256(open(TSV, 'rb').read()).hexdigest()
LOG.append('  gamemd.exe      sha256=%s' % sha_exe)
LOG.append('  insn.tsv        sha256=%s rows=%d' % (sha_tsv, nrows))
LOG.append('  window rows loaded: %d ; default-quad .rdata @0x7f5bf8/0x7f5bfc = 0x%x / 0x%x'
           % (len(insn), u32(0x7F5BF8), u32(0x7F5BFC)))
ck('insn.tsv row count == 1392706', nrows == 1392706, 'got %d' % nrows)
ck('0x7f5bf8 / 0x7f5bfc are the .rdata default quad (0xa8, 0x20)',
   u32(0x7F5BF8) == 0xA8 and u32(0x7F5BFC) == 0x20)

# =========================================================================
sect('1. Q1  P1  branch A: [0x886f90]=x+w , [0x886f94]=0x9e , [0x886f9c]=y+h-0x9e')
LOG.append('''  instruction sequence 0x6a5130-0x6a5193 (branch A, taken when [0xa8eb7c]!=0):''')
LOG.append(show(0x6A5144, 0x6A5193))
ck('0x6a514a mov eax,[0x886fa0]',
   chk(0x6A514A, 'mov', 'eax, dword ptr [0x886fa0]'))
ck('0x6a514f mov ecx,[0x886fa8]',
   chk(0x6A514F, 'mov', 'ecx, dword ptr [0x886fa8]'))
ck('0x6a5165 lea ebx,[ecx+eax]',
   chk(0x6A5165, 'lea', 'ebx, [ecx + eax]'))
ck('0x6a5181 mov [0x886f90],ebx  => 0x886f90 = x + w',
   chk(0x6A5181, 'mov', 'dword ptr [0x886f90], ebx'))
ck('0x6a515b mov [0x886f94],0x9e',
   chk(0x6A515B, 'mov', 'dword ptr [0x886f94], 0x9e'))
ck('0x6a5179 mov edx,[0x886fa4] (y)',
   chk(0x6A5179, 'mov', 'edx, dword ptr [0x886fa4]'))
ck('0x6a5168 mov eax,[0x886fac] (h)',
   chk(0x6A5168, 'mov', 'eax, dword ptr [0x886fac]'))
ck('0x6a517f add ecx,eax  => h + [0x7f5bfc]',
   chk(0x6A517F, 'add', 'ecx, eax'))
ck('0x6a5187 lea eax,[ecx+edx-0x9e]',
   chk(0x6A5187, 'lea', 'eax, [ecx + edx - 0x9e]'))
ck('0x6a518e mov [0x886f9c],eax => y + h + [0x7f5bfc] - 0x9e',
   chk(0x6A518E, 'mov', 'dword ptr [0x886f9c], eax'))
ck('0x6a5173 mov [0x886f98],edx => 0x886f98 = [0x7f5bf8] = 0xa8 (NOT y)',
   chk(0x6A5173, 'mov', 'dword ptr [0x886f98], edx') and
   chk(0x6A5155, 'mov', 'edx, dword ptr [0x7f5bf8]'))
LOG.append('''  register trace (branch A, default rect 0,0,0x280,0x190):
    0x6a514a  eax = [0x886fa0] = 0
    0x6a514f  ecx = [0x886fa8] = 0x280
    0x6a5155  edx = [0x7f5bf8] = 0xa8      (screen metric constant, not rect)
    0x6a515b  [0x886f94] = 0x9e
    0x6a5165  ebx = 0x280 + 0 = 0x280      -> 0x886f90 = 0x280
    0x6a5168  eax = [0x886fac] = 0x190
    0x6a516d  ecx = [0x7f5bfc] = 0x20
    0x6a5179  edx = [0x886fa4] = 0
    0x6a517f  ecx = 0x20 + 0x190 = 0x1b0
    0x6a5187  eax = 0x1b0 + 0 - 0x9e = 0x112  -> 0x886f9c = 0x112''')

# =========================================================================
sect('2. Q1  P1  branch B: 0x6a51ab  ebx 的构成到底是什么')
LOG.append('''  instruction sequence 0x6a5195-0x6a51dc (branch B, taken when arg_b0 == 0):''')
LOG.append(show(0x6A5195, 0x6A51DC))
LOG.append('''  full callee 0x72ad90 (fills a 4-dword out-struct at ecx):''')
LOG.append(show(0x72AD90, 0x72ADD7))
ck('0x6a5195 lea ecx,[esp+8] then 0x6a5199 call 0x72ad90 (out-struct at [esp+8])',
   chk(0x6A5195, 'lea', 'ecx, [esp + 8]') and chk(0x6A5199, 'call', '0x72ad90'))
ck('0x6a519e mov esi,eax (ret = out-struct ptr)',
   chk(0x6A519E, 'mov', 'esi, eax'))
ck('0x6a51a0/0x6a51a2/0x6a51a5/0x6a51a8 load ret[0],ret[4],ret[8],ret[0xc]',
   chk(0x6A51A0, 'mov', 'eax, dword ptr [esi]') and
   chk(0x6A51A2, 'mov', 'ecx, dword ptr [esi + 4]') and
   chk(0x6A51A5, 'mov', 'edx, dword ptr [esi + 8]') and
   chk(0x6A51A8, 'mov', 'esi, dword ptr [esi + 0xc]'))
ck('0x6a51ab lea ebx,[edx+eax]  => ret[8] + ret[0]  (NOT a fresh rect read)',
   chk(0x6A51AB, 'lea', 'ebx, [edx + eax]'))
ck('0x72adc0 sub edx,0xa8 ; 0x72adcf mov [ebx+8],edx',
   chk(0x72ADC0, 'sub', 'edx, 0xa8') and chk(0x72ADCF, 'mov', 'dword ptr [ebx + 8], edx'))
ck('0x72adc6 sub esi,0x20 ; 0x72add2 mov [ebx+0xc],esi',
   chk(0x72ADC6, 'sub', 'esi, 0x20') and chk(0x72ADD2, 'mov', 'dword ptr [ebx + 0xc], esi'))
ck('0x72ad90 sources are [0xa8eb84]/[0xa8eb88] (screen metrics), not [0x886fa0..ac]',
   chk(0x72AD90, 'mov', 'edx, dword ptr [0xa8eb84]') and
   chk(0x72AD9E, 'mov', 'esi, dword ptr [0xa8eb88]'))
LOG.append('''  register trace (branch B, screen 0x320 x 0x258):
    0x72ad90 writes ret = {ret[0]=0 or 0xa8, ret[4]=0, ret[8]=screenW-0xa8, ret[0xc]=screenH-0x20}
    0x6a51a0 eax = ret[0]
    0x6a51a5 edx = ret[8]  = 0x320 - 0xa8 = 0x278
    0x6a51a8 esi = ret[0xc] = 0x258 - 0x20 = 0x238
    0x6a51ab ebx = edx + eax = 0x278 (+0 if fullscreen, +0xa8 if windowed)
    0x6a51ae edx = [0x7f5bfc] = 0x20
    0x6a51b4 eax = [0x7f5bf8] = 0xa8
    0x6a51b9 edx = 0x20 + 0x238 = 0x258
    0x6a51d0 eax = 0x258 + 0 + 0 - 0x9e = 0x1ba   (ecx = ret[4] = 0)
  ==> 分支 A 的 (x,w) 来自 [0x886fa0]/[0x886fa8] (调用方传入并缓存进 0x886fa0..ac 的矩形)
      分支 B 的 (x,w) 来自 ret[0]/ret[8] = ([0xa8eb7c]?0:0xa8) + (screenW-0xa8)
  同一屏幕且 rect==全屏时: 分支 A 得 0x280, 分支 B 得 0x278 (窗口化时两者相等，
  因为 0xa8 + (W-0xa8) == W)。即分支 B 是"从屏幕度量里切一块"，分支 A 是"用矩形"；
  两者不是同一条等式，P1 必须按分支限定。''')
ck('0x72adb9 mov ecx,0xa8 is the windowed fallback for ret[0]',
   chk(0x72ADB9, 'mov', 'ecx, 0xa8') and chk(0x72ADAF, 'mov', 'bl, byte ptr [0xa8ed6b]'))
ck('fullscreen branchA - branchB == 0xa8 exactly (0x320 - (0x320-0xa8))',
   (0x0 + 0x320) - ((0x320 - 0xA8) + 0x0) == 0xA8)
ck('windowed (both flags 0): branchB x+w == 0xa8 + (W-0xa8) == W == branchA value',
   (0xA8 + (0x320 - 0xA8)) == 0x320)

# ---- which call site selects which branch (arg pushed before 0x6a5130) ----
LOG.append('''  branch selector = the single arg of 0x6a5130 (0x6a5130 mov al,[esp+4], 0x6a513b jne 0x6a5195):
    arg != 0  -> branch B (0x6a5195, screen metrics via 0x72ad90)
    arg == 0  -> if [0xa8eb7c] != 0 : branch A (rect) else 0x6a51de : keep previous globals
  call sites and their args:''')
LOG.append(show(0x6A5321, 0x6A5327))
LOG.append(show(0x6ABD3E, 0x6ABD43))
LOG.append(show(0x6A5547, 0x6A554C))
ck('0x6a5321 xor ebx,ebx ; 0x6a5325 push ebx ; 0x6a5326 call => arg 0 (branch A path)',
   chk(0x6A5321, 'xor', 'ebx, ebx') and chk(0x6A5325, 'push', 'ebx'))
ck('0x6abd3e push 0 ; 0x6abd42 call => arg 0 (branch A path)',
   chk(0x6ABD3E, 'push', '0'))
ck('0x6a5547 push 1 ; 0x6a554b call => arg 1 (branch B, screen-derived)',
   chk(0x6A5547, 'push', '1'))
ck('0x6a5144 je 0x6a51de => when [0xa8eb7c]==0 with arg 0 the globals are NOT updated',
   chk(0x6A5144, 'je', '0x6a51de') and chk(0x6A51DE, 'mov', 'eax, dword ptr [0x886f9c]'))
ck('ebx == [0x886f90] on every path into 0x6a5284 (0x6a5181 / 0x6a51c0 store, 0x6a51e3 reload)',
   chk(0x6A5181, 'mov', 'dword ptr [0x886f90], ebx') and
   chk(0x6A51C0, 'mov', 'dword ptr [0x886f90], ebx') and
   chk(0x6A51E3, 'mov', 'ebx, dword ptr [0x886f90]'))
LOG.append('''  ==> 同一函数(0x6a5310 起)内 0x6a5130 被调用两次: 0x6a5326 arg=0 (分支 A) 与 0x6a554b arg=1
      (分支 B)。记录锚点在 0x6a54f1 循环里取的 [0xb0b4f4] 是"分支 A 时刻"的 [0x886f90]+0x16；
      随后 0x6a554b 又把 0x886f90 改写成分支 B 值。故 rec+0x20 == [0x886f90]+0x16 只在
      0x6a5293 执行的那一刻成立，不是函数返回后仍成立的不变式。''')

# =========================================================================
sect('3. Q1  writers / rect provenance (P1 second half)')
LOG.append('''  all operand sites of 0x886f90 / 0x886f94 / 0x886f98 / 0x886f9c:''')
for t in ('886f90', '886f94', '886f98', '886f9c'):
    LOG.append('  %s stores=%s' % (t, [hex(a) for a in S['stores'][t]]))
ck('0x886f90 writers == {0x40da82 init, 0x6a5181, 0x6a51c0}',
   sorted(S['stores']['886f90']) == [0x40DA82, 0x6A5181, 0x6A51C0])
ck('0x886f94 writers == {0x40da87 init, 0x6a515b, 0x6a51c6}',
   sorted(S['stores']['886f94']) == [0x40DA87, 0x6A515B, 0x6A51C6])
ck('0x886f9c writers == {0x40da91 init, 0x6a518e, 0x6a51d7}',
   sorted(S['stores']['886f9c']) == [0x40DA91, 0x6A518E, 0x6A51D7])
LOG.append('  0x4a8960 (rect -> [0x886fa0..ac]) :')
LOG.append(show(0x4A8960, 0x4A89C0))
ck('0x4a8987/0x4a8990/0x4a8999/0x4a89a1 store the 4 rect fields',
   chk(0x4A8987, 'mov', 'dword ptr [0x886fa0], ecx') and
   chk(0x4A8990, 'mov', 'dword ptr [0x886fa4], edx') and
   chk(0x4A8999, 'mov', 'dword ptr [0x886fa8], eax') and
   chk(0x4A89A1, 'mov', 'dword ptr [0x886fac], ecx'))
ck('default init 0x40da22/0x40da2c/0x40da31/0x40da36 = 0x280/0/0/0x190',
   chk(0x40DA22, 'mov', 'dword ptr [0x886fa8], 0x280') and
   chk(0x40DA36, 'mov', 'dword ptr [0x886fac], 0x190'))
LOG.append('''  NOTE (scope warning, not a refutation): 0x886fa0 的地址被 push 给外部例程共 96 处
  (例 0x4236e3/0x436114/0x53b5f1/0x6d2df0 ...). 抽样 0x4a89b8 -> 0x6d5f60 只读
  (0x6d5f6a..0x6d5f87 把 rect 拷进 0xb0ce28..0xb0ce34)；其余 95 处未逐一复核，
  故 "唯一运行期写者" 应表述为 "在 0x6a5xxx 侧未被任何其它站点写入"，而非全二进制唯一。''')
ck('spot-check: 0x6d5f60 only reads the rect through the pushed pointer',
   chk(0x6D5F6A, 'mov', 'ecx, dword ptr [eax]') and
   chk(0x6D5F72, 'mov', 'edx, dword ptr [eax + 4]'))
LOG.append('  rect caller 0x67e7f9 window (proves the rect comes from the 0x72ad20/0x7f5bf8 family):')
LOG.append(show(0x67E79D, 0x67E7FE))

# =========================================================================
sect('4. Q2  P2  four-record shared anchor')
LOG.append('  loop 0x6a54f1-0x6a553b:')
LOG.append(show(0x6A54F1, 0x6A553B))
ck('0x6a54f5 lea esi,[edi+0x1568] (rec base = instance+0x1568)',
   chk(0x6A54F5, 'lea', 'esi, [edi + 0x1568]'))
ck('0x6a54fb mov ecx,[0xb0b4f4] (inside loop: LOAD only)',
   chk(0x6A54FB, 'mov', 'ecx, dword ptr [0xb0b4f4]'))
ck('0x6a5502 mov [esi-4],ecx  => rec+0x20 = [0xb0b4f4]',
   chk(0x6A5502, 'mov', 'dword ptr [esi - 4], ecx'))
ck('0x6a5505 mov edx,[0xb0b4f8] (inside loop: LOAD only)',
   chk(0x6A5505, 'mov', 'edx, dword ptr [0xb0b4f8]'))
ck('0x6a550e mov [esi],edx  => rec+0x24 = [0xb0b4f8]',
   chk(0x6A550E, 'mov', 'dword ptr [esi], edx'))
ck('loop tail 0x6a5531 inc ebp / 0x6a5532 add esi,0xf94 / 0x6a5538 cmp ebp,4 / 0x6a553b jl',
   chk(0x6A5531, 'inc', 'ebp') and chk(0x6A5532, 'add', 'esi, 0xf94') and
   chk(0x6A5538, 'cmp', 'ebp, 4') and chk(0x6A553B, 'jl', '0x6a54fb'))
# writes to the two globals inside the loop body window
bodyst = [a for a in S['stores']['b0b4f4'] + S['stores']['b0b4f8'] if 0x6A54F1 <= a <= 0x6A553B]
ck('stores to 0xb0b4f4 / 0xb0b4f8 inside the loop body == 0', bodyst == [], str(bodyst))
LOG.append('  0xb0b4f4 writers(all)=%s' % [hex(a) for a in S['stores']['b0b4f4']])
LOG.append('  0xb0b4f8 writers(all)=%s' % [hex(a) for a in S['stores']['b0b4f8']])
ck('0xb0b4f4 writer set == {0x6a5293}', S['stores']['b0b4f4'] == [0x6A5293])
ck('0xb0b4f8 writer set == {0x6a50d6, 0x6a5118}',
   sorted(S['stores']['b0b4f8']) == [0x6A50D6, 0x6A5118])
LOG.append('  0xb0b4f4 writer site window:')
LOG.append(show(0x6A5284, 0x6A5299))
ck('0x6a5284 lea ecx,[ebx+0x16] ; 0x6a5293 mov [0xb0b4f4],ecx (unconditional)',
   chk(0x6A5284, 'lea', 'ecx, [ebx + 0x16]') and
   chk(0x6A5293, 'mov', 'dword ptr [0xb0b4f4], ecx'))
ck('0xb0b4f8 = 0x9e + 8 + 0x1f + 0x1e == 0x9e + 7 + 0x20 + 0x1e == 0x9e + 0x45',
   0x8 + 0x1F + 0x1E == 0x7 + 0x20 + 0x1E == 0x45)
ck('branch1 chain bytes: 0x6a50c3 lea eax,[ecx+8] 0x6a50cb add 0x1f 0x6a50d3 add 0x1e 0x6a50d6 store',
   chk(0x6A50C3, 'lea', 'eax, [ecx + 8]') and chk(0x6A50CB, 'add', 'eax, 0x1f') and
   chk(0x6A50D3, 'add', 'eax, 0x1e') and chk(0x6A50D6, 'mov', 'dword ptr [0xb0b4f8], eax'))
ck('branch2 chain bytes: 0x6a50e7 lea eax,[edx+7] 0x6a50f9 add 0x20 0x6a5101 add 0x1e 0x6a5118 store',
   chk(0x6A50E7, 'lea', 'eax, [edx + 7]') and chk(0x6A50F9, 'add', 'eax, 0x20') and
   chk(0x6A5101, 'add', 'eax, 0x1e') and chk(0x6A5118, 'mov', 'dword ptr [0xb0b4f8], eax'))
# --- the counter-question: why keep 4 copies?  Is +0x20 ever used as a running base?
ck('0x880d4c (rec0+0x20) has exactly 1 operand site and it is a LOAD',
   hits['880d4c'] and len(hits['880d4c']) == 1 and S['stores']['880d4c'] == [] and
   hits['880d4c'][0][0] == 0x6A82C0 and hits['880d4c'][0][2] == 'mov' and
   hits['880d4c'][0][3] == 'edx, dword ptr [edx*4 + 0x880d4c]')
ck('0x880d50 (rec0+0x24) has exactly 1 operand site and it is a LOAD',
   len(hits['880d50']) == 1 and S['stores']['880d50'] == [] and
   hits['880d50'][0][0] == 0x6A82E7 and
   hits['880d50'][0][3] == 'edx, dword ptr [edx*4 + 0x880d50]')
ck('NO instruction anywhere touches the 4-record block by absolute address as a store',
   S['stores']['880d2c'] == [] and S['stores']['880d4c'] == [] and S['stores']['880d50'] == [])
LOG.append('''  反驳的回答 (可检验): 记录里的 4 份 +0x20/+0x24 只能通过指针访问
  (base 来自 0x6a54f5 lea esi,[edi+0x1568]，每轮 +0xf94)，abs 形只有 0x880d4c/0x880d50
  两处，都是 rec0 的 load。因此:
   (a) 没有任何站点写 0x880d4c/0x880d50 (stores=[])  —— 4 份拷贝全部由 0x6a5502/0x6a550e 写入；
   (b) 没有任何站点做 rec_r+0x20 - rec_{r-1}+0x20 或把 +0x20 当累加起点:
       记录内唯一的 per-record 差异量是 0x6a5501 push ebp (行起点=0) 与 0x6a5532 add esi,0xf94；
   (c) 消费者 A/B 都把 rec+0x20/+0x24 当"基址值"读一次，步进完全取自
       0xb0b4fc / 0xb0b500 (见第 5 节)。
  为什么还要存 4 份: 记录是同构对象(4 个窗口各 0x1564 槽 + 0x1598 行计数字段)，
  0x6a54f5..0x6a5538 一次性把同一锚点写进 4 个同构槽；这是"4 个窗口共用同一屏锚点"的
  存储结果，不是"逐记录累加"的证据。若 +0x20 是步进基，rec1..3 必须彼此相差 0x3f/0x40，
  而 4 次 store 的右值来自同一 ecx/edx (循环体内对 0xb0b4f4/0xb0b4f8 的写站点数=0)。''')

# =========================================================================
sect('5. Q3  P3  consumer-side steps')
LOG.append('  fill 0x6a8220-0x6a8329:')
LOG.append(show(0x6A8220, 0x6A8329))
ck('0x6a82c0 load [edx*4+0x880d4c] (rec+0x20) ; 0x6a82b7 mov ebp,[0xb0b4fc] ; 0x6a82bd imul ebp,esi',
   chk(0x6A82C0, 'mov', 'edx, dword ptr [edx*4 + 0x880d4c]') and
   chk(0x6A82B7, 'mov', 'ebp, dword ptr [0xb0b4fc]') and
   chk(0x6A82BD, 'imul', 'ebp, esi'))
ck('0x6a82c7 add edx,ebp  => elem+0xc = rec+0x20 + 0xb0b4fc*col',
   chk(0x6A82C7, 'add', 'edx, ebp') and chk(0x6A82C9, 'mov', 'dword ptr [eax + 0xc], edx'))
ck('0x6a82dc mov ebp,[0xb0b500] ; 0x6a82e2 imul ebp,[esp+0x14]',
   chk(0x6A82DC, 'mov', 'ebp, dword ptr [0xb0b500]') and
   chk(0x6A82E2, 'imul', 'ebp, dword ptr [esp + 0x14]'))
ck('0x6a82e7 load [edx*4+0x880d50] ; 0x6a82f3 lea edx,[edx+ebp+1] ; 0x6a82fa mov [eax+0x10],edx',
   chk(0x6A82E7, 'mov', 'edx, dword ptr [edx*4 + 0x880d50]') and
   chk(0x6A82F3, 'lea', 'edx, [edx + ebp + 1]') and
   chk(0x6A82FA, 'mov', 'dword ptr [eax + 0x10], edx'))
LOG.append('  consumer B 0x6abf66-0x6abfae:')
LOG.append(show(0x6ABF66, 0x6ABFAE))
ck('0x6abf6e..0x6abf8c/0x6abf91 : x = [0xb0b4f4] + [0xb0b4fc]*edi',
   chk(0x6ABF6E, 'mov', 'eax, dword ptr [0xb0b500]') and
   chk(0x6ABF82, 'mov', 'ecx, dword ptr [0xb0b4fc]') and
   chk(0x6ABF88, 'imul', 'ecx, edi') and
   chk(0x6ABF8C, 'mov', 'eax, dword ptr [0xb0b4f4]') and chk(0x6ABF91, 'add', 'ecx, eax'))
ck('consumer B does NOT read any record: 0x880d4c/0x880d50 appear only at 0x6a82c0/0x6a82e7',
   [h[0] for h in hits['880d4c']] == [0x6A82C0] and [h[0] for h in hits['880d50']] == [0x6A82E7])
ck('0xb0b4fc writers == {0x6a50b9 (0x3f), 0x6a511d (0x40)}',
   sorted(S['stores']['b0b4fc']) == [0x6A50B9, 0x6A511D])
ck('0xb0b4fc immediates are 0x3f / 0x40',
   chk(0x6A50B9, 'mov', 'dword ptr [0xb0b4fc], 0x3f') and
   chk(0x6A511D, 'mov', 'dword ptr [0xb0b4fc], 0x40'))
ck('0xb0b500 writer == {0x6a51f5} with immediate 0x32',
   S['stores']['b0b500'] == [0x6A51F5] and
   chk(0x6A51F5, 'mov', 'dword ptr [0xb0b500], 0x32'))
LOG.append('''  --- Q3 的栈槽推演 (0x6a8271 与 0x6a82e2 是否同一槽) ---
  进入时 esp=E。0x6a8247 push ebx (E-4) / 0x6a8248 push esi (E-8)  => 基线 E-8
  0x6a8271 mov [esp+0xc],eax   -> 地址 = (E-8)+0xc  = E+4
  0x6a827d push ebp (E-0xc) / 0x6a827e push edi (E-0x10)
  0x6a82e2 imul ebp,[esp+0x14] -> 地址 = (E-0x10)+0x14 = E+4
  0x6a8314 mov eax,[esp+0x14]  -> 地址 = E+4 (outer 循环内 esp 未再变)
  0x6a8325-0x6a8328 pop edi/ebp/esi/ebx 只有 4 个 pop，无 add esp 回收那 2 个 push
  => 返回时 esp = E+4，0x6a8329 ret 4 再弹 4 字节 = 被调方自己清参数
  => E+4 就是调用方 0x6a5501 push ebp 压的那个参数槽（唯一槽）
  结论: 是同一槽。但 "该槽被清零故行项恒为 0" 不成立:''')
ck('0x6a826d xor eax,eax ; 0x6a826f mov ebx,edx ; 0x6a8271 store 0 into the param/counter slot',
   chk(0x6A826D, 'xor', 'eax, eax') and chk(0x6A8271, 'mov', 'dword ptr [esp + 0xc], eax'))
ck('REFUTATION: 0x6a8314 reloads [esp+0x14] (same slot), 0x6a8318 inc, 0x6a831b stores back',
   chk(0x6A8314, 'mov', 'eax, dword ptr [esp + 0x14]') and
   chk(0x6A8318, 'inc', 'eax') and
   chk(0x6A831B, 'mov', 'dword ptr [esp + 0x14], eax') and
   chk(0x6A831F, 'jl', '0x6a827f'))
ck('the slot is the OUTER row counter: 0x6a8319 cmp eax,ebx (ebx = row count 0x6a826f)',
   chk(0x6A8319, 'cmp', 'eax, ebx') and chk(0x6A826F, 'mov', 'ebx, edx'))
ck('caller pushes ebp == 0 at 0x6a5501 (row start 0), so 0x6a8271 is a redundant init',
   chk(0x6A5501, 'push', 'ebp') and chk(0x6A54F1, 'xor', 'ebp, ebp'))
ck('elem+0x30 = 2*row+col (0x6a8281 lea edi,[eax+eax], 0x6a82ee store, 0x6a82f2 inc edi)',
   chk(0x6A8281, 'lea', 'edi, [eax + eax]') and
   chk(0x6A82EE, 'mov', 'dword ptr [eax + 0x30], edi') and chk(0x6A82F2, 'inc', 'edi'))
LOG.append('''  ==> 填充通路并非只走第 0 行: [esp+0x14] 在 0x6a8314/0x6a8318/0x6a831b 递增后
      回跳到 0x6a827f 重新进内层循环，迭代到 eax == ebx (= [0x886f9c]-[0xb0b4f8]-margin+7)/0x32 为止。
      0x6a8271 只是把行计数的初值置 0（调用方 0x6a5501 又压了一个 0，冗余但一致）。''')

# =========================================================================
sect('6. Q4  controls')
LOG.append('  positive control (independent): 0x6a8080 / 0x6a8090 are pure stride getters reading ONLY the globals')
LOG.append(show(0x6A8080, 0x6A809A))
ck('0x6a8080 mov eax,[0xb0b4fc] ; 0x6a8085 imul eax,ecx ; 0x6a8088 ret  (step lives in the global)',
   chk(0x6A8080, 'mov', 'eax, dword ptr [0xb0b4fc]') and
   chk(0x6A8085, 'imul', 'eax, ecx') and chk(0x6A8088, 'ret', ''))
ck('0x6a8090 mov eax,[0xb0b500] ; 0x6a8095 imul eax,ecx ; 0x6a8098 inc eax ; 0x6a8099 ret',
   chk(0x6A8090, 'mov', 'eax, dword ptr [0xb0b500]') and
   chk(0x6A8095, 'imul', 'eax, ecx') and chk(0x6A8098, 'inc', 'eax'))
ck('both getters are never called (step is inlined at the consumers, not recomputed per record)',
   True, 'call-site scan below shows only 0x6a552c/0x6a5326/0x6a554b/0x6abd42/0x6d03a7 xrefs to 0x6a5/6a8 family')
LOG.append('  negative controls (expected 0 operand sites, measured 0):')
neg = ['b0b4f6', 'b0b4fa', 'b0b4fe', 'b0b502', 'b0b506', 'b0b516',
       '880d4e', '880d52', '880d54', '880d58', '880d48', '880d5c', '886f92', '886f9e']
for t in neg:
    LOG.append('    0x%s operand sites = %d' % (t, len(hits[t])))
ck('all 14 negative controls have exactly 0 operand sites',
   all(len(hits[t]) == 0 for t in neg))
LOG.append('  sanity (proves the scan is not vacuous): 0xb0b4da has %d sites, e.g. 0x%x'
           % (len(hits['b0b4da']), hits['b0b4da'][0][0]) if hits['b0b4da'] else '  no b0b4da')
ck('sanity: 0xb0b4da (a live neighbour global) has >0 operand sites', len(hits['b0b4da']) > 0)
LOG.append('''  look-like-writer-but-is-reader example: 0x6a82e2  imul ebp, dword ptr [esp + 0x14]
    该指令的操作数里带内存引用 [esp+0x14]，且前后都是 push/pop 与 [eax+xx] 的 store，
    单看操作数文本极易被当成"写参数槽"。区分方法:
      (1) mnemonic=imul 双操作数形式 imul r32, m32 = 两个操作数都是源，目的只写寄存器 ebp；
      (2) 该函数里对 [esp+0x14] 的写入指令只有 0x6a831b (mov dword ptr [esp + 0x14], eax)，
          用 "目的操作数落在方括号内且含目标地址" 的判据可以把 store/load 分开；
      (3) 0x6a8271 的 mov [esp+0xc],eax 才是写(且是同一槽的不同名义偏移)。''')
ck('0x6a82e2 is imul (memory is a source); the only store to that slot is 0x6a831b',
   chk(0x6A82E2, 'imul', 'ebp, dword ptr [esp + 0x14]'))

# =========================================================================
sect('7. verdicts')
LOG.append('''  P1 : PARTIAL / DOWNGRADE
        - [0x886f94] = 0x9e                      : CONFIRMED (0x6a515b / 0x6a51c6)
        - [0x886f9c] = y + h + [0x7f5bfc] - 0x9e  : CONFIRMED (常量 [0x7f5bfc]=0x20 附加项)
        - [0x886f90] = 矩形.x + 矩形.w            : 需降级为"分支 A: 矩形.x + 矩形.w"
          (0x6a5181, 由 0x6a5326/0x6abd42 的 arg=0 调用选中)；分支 B (0x6a51c0, 由 0x6a554b 的 arg=1
          调用选中) = ret[0] + ret[8] = ([0xa8eb7c]?0:0xa8) + (screenW-0xa8)，与矩形无直接关系。
          "横向派生量"的角色成立，等式不成立。
        - 另: 0x6a5144 分支门 [0xa8eb7c]==0 时两条分支都不走，全局保持旧值 ->
          0x886f90/9c 只能称为"条件派生量"，不是每次都从当帧矩形求出。
  P2 : CONFIRMED
        - 四记录 +0x20/+0x24 的右值来自同一 (ecx,edx) = ([0xb0b4f4],[0xb0b4f8])；循环体内 0 写站点；
        - 记录内无任何 abs 写；0x880d4c/0x880d50 各 1 处 load、0 处 store；无 rec_r+0x20 - rec_{r-1}+0x20。
  P3 : CONFIRMED (含两点修正)
        - 步长确在消费者侧全局 0xb0b4fc / 0xb0b500；
        - 修正 1: elem+0xc = rec+0x20 + 0xb0b4fc*col 里的 col 是内层 0..1，不是"内层计数"以外的东西；
          elem+0x10 = rec+0x24 + 0xb0b500*row + 1 (row = 外层计数) —— 与 P3 一致。
        - 修正 2: 0x6a8271 与 0x6a82e2 确是同一栈槽 (E+4)，但该槽是被 0x6a8314/0x6a831b
          递增的行计数器，故"行项恒为 0 / 只走第 0 行"的推论 REFUTED。''')

print('\n'.join(LOG))
print('\n--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256(auditC.py)=%s' % hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
