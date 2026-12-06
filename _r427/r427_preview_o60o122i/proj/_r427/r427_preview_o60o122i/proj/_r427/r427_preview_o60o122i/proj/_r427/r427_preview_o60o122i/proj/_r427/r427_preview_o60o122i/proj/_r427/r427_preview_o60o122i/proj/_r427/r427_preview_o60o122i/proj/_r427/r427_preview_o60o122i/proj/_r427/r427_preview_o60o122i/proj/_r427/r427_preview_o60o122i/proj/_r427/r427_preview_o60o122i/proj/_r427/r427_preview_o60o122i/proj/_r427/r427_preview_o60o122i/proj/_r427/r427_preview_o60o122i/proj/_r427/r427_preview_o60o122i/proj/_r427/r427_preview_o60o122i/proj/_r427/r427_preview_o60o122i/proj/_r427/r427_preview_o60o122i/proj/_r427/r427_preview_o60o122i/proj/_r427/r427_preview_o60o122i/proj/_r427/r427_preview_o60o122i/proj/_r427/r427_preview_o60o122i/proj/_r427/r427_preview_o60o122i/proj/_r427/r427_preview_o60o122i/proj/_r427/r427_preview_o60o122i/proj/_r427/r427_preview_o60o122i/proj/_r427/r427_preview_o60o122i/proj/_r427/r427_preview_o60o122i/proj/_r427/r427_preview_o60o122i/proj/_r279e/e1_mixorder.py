#!/usr/bin/env python3
# R279-B-MIXORDER: static evidence collection for MIX load order / MixFileClass.
# Bounded windows only. No dynamic execution of gamemd.exe.
import sys, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
import n_util as n

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
LO, HI = 0x530460, 0x5312a0          # true function boundaries (confirmed below)
CTOR = 0x5b3c20

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4:
            try:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
            except ValueError:
                pass
rows.sort()
by_addr = {a: (b, m, o) for a, b, m, o in rows}
idx = {a: i for i, (a, _, _, _) in enumerate(rows)}

def insns(va, size):
    # every call site stays <= 0x400 bytes; detail=False is enough here
    return n.txt(va, min(size, 0x400))

def s(va):
    b = n.rd(va, 96)
    return '' if b is None else b.split(b'\0', 1)[0].decode('latin1')

def banner(t):
    print('\n===== %s =====' % t)

# ---------------------------------------------------------------- 1. boundary
banner('1 BOUNDARY 0x530460')
blk = insns(0x530460, 0x400)
blk += insns(0x530860, 0x400)
blk += insns(0x530c60, 0x400)
blk += insns(0x531000, 0x400)
body = [(a, b, m, o) for a, b, m, o in blk if LO <= a < HI]
rets = [(a, b) for a, b, m, o in body if m.startswith('ret')]
print('entry_bytes', by_addr[LO][0], 'first', by_addr[LO][1], by_addr[LO][2])
print('frame_sub', 'sub esp, 0x198' if by_addr[LO][2] == 'esp, 0x198' else '?')
print('ret_count', len(rets))
for a, b in rets:
    print('  ret %08x bytes=%s' % (a, b))
print('next_function_entry 0x5312a0 bytes=%s insn=%s %s' %
      (by_addr[0x5312a0][0], by_addr[0x5312a0][1], by_addr[0x5312a0][2]))
gap = n.rd(0x53129b, 5)
print('gap_before_next', gap.hex() if gap else None, '(all 90 nop)')
print('body_insn_count(tsv window 0x530460..0x5312a0)',
      sum(1 for a in by_addr if LO <= a < HI))

# ---------------------------------------------------------------- 2/3. MIX pushes
banner('2/3 MIX PUSH POINTS AND RETURN CHECKS')
# real name literals only: format strings %s / %02d excluded, helper names excluded
NAME_VAS = [0x826838, 0x82682c, 0x826820, 0x826814, 0x826804, 0x8267f8,
            0x8267ec, 0x8267dc, 0x8267d0, 0x8267c0, 0x8267b4, 0x8267a8,
            0x81c2ec, 0x81c2c4, 0x81c284, 0x81c24c]
BB_STARTS = {
    0x3046a: 0x530460, 0x304c3: 0x5304b0, 0x304dc: 0x5304dc,
    0x30522: 0x53050f, 0x30562: 0x53054f, 0x305a2: 0x53058f,
    0x305de: 0x5305cb, 0x305f7: 0x5305f7, 0x30644: 0x530631,
    0x3065d: 0x53065d, 0x30680: 0x530680, 0x306cd: 0x5306c9,
    0x306e6: 0x5306e6, 0x30709: 0x530709, 0x30756: 0x530742,
    0x3076f: 0x53076f, 0x30a36: 0x530a2e, 0x30ace: 0x530ab4,
    0x30b76: 0x530b76, 0x30bcd: 0x530bba, 0x30be6: 0x530be6,
    0x30c09: 0x530c09, 0x30c64: 0x530c4d,
}
push_rows = [(a, b, m, o) for a, b, m, o in body
             if m == 'push' and o.startswith('0x')]
print('all_push_imm_in_body', len(push_rows))
for a, b, m, o in push_rows:
    v = int(o, 16)
    if 0x7e1000 <= v <= 0xb96000:
        txt = s(v)
        if len(txt) <= 32 and txt and all(32 <= ord(c) < 127 for c in txt):
            print('  push_imm %08x %s str=%r' % (a, o, txt))

CHECKERS = ('test', 'cmp')
JCC = re.compile(r'^j(?!mp)')
check_count = 0
not_check_count = 0
print('\nname_push_order:')
for va in NAME_VAS:
    hits = [(a, b, m, o) for a, b, m, o in push_rows if o == '0x%x' % va]
    for a, b, m, o in hits:
        i = idx.get(a)
        win = rows[i:i + 13] if i is not None else []
        ev = []
        for aa, bb, mm, oo in win:
            if mm in CHECKERS or JCC.match(mm):
                ev.append('%08x %s %s' % (aa, mm, oo))
        print('  %-18s push=%08x bb=%08x window12=%s' %
              (s(va), a, BB_STARTS.get(a & 0xfffff, a), ' | '.join(ev)))
        # classify: gate events before the push are feature-toggle gates;
        # events after the push are post-construction consumption checks.
        after = []
        for aa, bb, mm, oo in win:
            if aa > a and (mm in CHECKERS or JCC.match(mm)):
                after.append('%08x %s %s' % (aa, mm, oo))
        if after:
            not_check_count += 0
            check_count += 1
            print('      POST_PUSH_CHECK: %s' % ' | '.join(after))
        else:
            not_check_count += 1
            print('      NO_POST_PUSH_CHECK (depends on earlier feature gate or '
                  'global sentinel)')
print('window12_post_push_check_count', check_count)
print('window12_no_post_push_check_count', not_check_count)

class Segment:
    def __init__(self, tag, first, feat_push, feat_check, output, ctor, assign,
                 fail, global_check=None):
        self.tag, self.first, self.feat_push, self.feat_check = tag, first, feat_push, feat_check
        self.output, self.ctor, self.assign, self.fail = output, ctor, assign, fail
        self.global_check = global_check

SEGMENTS = [
    Segment('CONQMD.MIX', 0x530460, 0x53046a, '0x5304ac test bl,bl / 0x5304ae je 0x5304dc',
            '0x5304c3 CONQMD.MIX', '0x5304ca 5b3c20', '0x5304cf [0x884e38]=eax',
            '0x5304d6 [0x884e38]=ebp (only if toggle on and alloc failed)'),
    Segment('CONQMD.MIX', 0x5304dc, 0x5304dc, None,
            '0x5304dc " CONQMD.MIX" -> 4a4ac0', None, '0x5304ee cmp [0x884e38],ebp',
            '0x5304f2..0x5304fe early return al=0 (hard dependency: CONQMD must load)'),
    Segment('GENERMD.MIX', 0x5304ff, 0x53050f, None,
            '0x530522 GENERMD.MIX', '0x530529 5b3c20', '0x530535 [0x884e18]=eax',
            '0x530530 xor eax,eax; 0x53053a call 5b43f0 (old-object teardown)'),
    Segment('GENERIC.MIX', 0x53053f, 0x53054f, None,
            '0x530562 GENERIC.MIX', '0x530569 5b3c20', '0x530575 [0x884e14]=eax',
            '0x530570 xor eax,eax; 0x53057a call 5b43f0'),
    Segment('ISOGENMD.MIX', 0x53057f, 0x53058f, None,
            '0x5305a2 ISOGENMD.MIX', '0x5305a9 5b3c20', '0x5305ae [0x884e28]=eax',
            '0x5305b5 [0x884e28]=ebp; 0x5305bb next segment'),
    Segment('ISOGEN.MIX', 0x5305bb, 0x5305cb, None,
            '0x5305de ISOGEN.MIX', '0x5305e5 5b3c20', '0x5305ea [0x884e24]=eax',
            '0x5305f1 [0x884e24]=ebp; 0x5305f7 next segment'),
    Segment('CONQUER.MIX', 0x5305f7, 0x5305f7, '0x53062d test bl,bl / 0x53062f je 0x53065d',
            '0x530644 CONQUER.MIX', '0x53064b 5b3c20', '0x530650 [0x884e3c]=eax',
            '0x530657 [0x884e3c]=ebp; 0x53065d next segment'),
    Segment('CONQUER.MIX', 0x53065d, 0x53065d, None,
            '0x53065d " CONQUER.MIX" -> 4a4ac0', None, '0x530667 cmp [0x884e3c],ebp',
            '0x530673..0x53067f early return al=0 (hard dependency)'),
    Segment('CAMEOMD.MIX', 0x530680, 0x530680, '0x5306b6 test bl,bl / 0x5306b8 je 0x5306e6',
            '0x5306cd CAMEOMD.MIX', '0x5306d4 5b3c20', '0x5306d9 [0x884e40]=eax',
            '0x5306e0 [0x884e40]=ebp; 0x5306e6 next segment'),
    Segment('CAMEOMD.MIX', 0x5306e6, 0x5306e6, None,
            '0x5306e6 " CAMEOMD.MIX" -> 4a4ac0', None, '0x5306f0 cmp [0x884e40],ebp',
            '0x5306fc..0x530708 early return al=0 (hard dependency)'),
    Segment('CAMEO.MIX', 0x530709, 0x530709, '0x53073f test bl,bl / 0x530741 je 0x53076f',
            '0x530756 CAMEO.MIX', '0x53075d 5b3c20', '0x530762 [0x884e44]=eax',
            '0x530769 [0x884e44]=ebp; 0x53076f next segment'),
    Segment('CAMEO.MIX', 0x53076f, 0x53076f, None,
            '0x53076f " CAMEO.MIX" -> 4a4ac0', None, '0x530779 cmp [0x884e44],ebp',
            '0x530785..0x530791 early return al=0 (hard dependency)'),
    Segment('MAPSMD%02d.MIX', 0x530a2e, 0x530a36, None,
            '0x81c2ec -> 7c8ef4 -> 4739f0 -> [edx+0x14]', '0x530aa2 5b3c20',
            '0x530aa7 [0x884e60]=eax',
            '0x530aae [0x884e60]=ebp; skip append'),
    Segment('MAPS%02d.MIX', 0x530ab4, 0x530ace, None,
            '0x81c2c4 -> 7c8ef4 -> 4739f0 -> [edx+0x14]', '0x530b3a 5b3c20',
            '0x530b3f [0x884e64]=eax',
            '0x530b46 [0x884e64]=ebp; skip append'),
    Segment('MULTIMD.MIX', 0x530b76, 0x530b76, '0x530bb6 test bl,bl / 0x530bb8 je 0x530be6',
            '0x530bcd MULTIMD.MIX', '0x530bd4 5b3c20', '0x530bd9 [0x884dd8]=eax',
            '0x530be0 [0x884dd8]=ebp'),
    Segment('MULTIMD.MIX', 0x530be6, 0x530be6, None,
            '0x530be6 " MULTIMD.MIX" -> 4a4ac0', None, '0x530bf8 cmp [0x884dd8],ebp',
            '0x530bfc..0x530c08 early return al=0 (hard dependency)'),
    Segment('THEMEMD.MIX', 0x530c09, 0x530c09, '0x530c3f test bl,bl / 0x530c41 je 0x530c77',
            '0x530c64 THEMEMD.MIX', '0x530c6b 5b3c20', None, '0x530c77 skip'),
]
print('segment_count', len(SEGMENTS))
for g in SEGMENTS:
    print('  %-18s entry=%08x feature_gate=%s output=%s ctor=%s assign=%s fail=%s' %
          (g.tag, g.first, g.feat_check or 'none', g.output, g.ctor or 'none',
           g.assign, g.fail))
print('hard_early_return_segments',
      [g.tag for g in SEGMENTS if 'early return' in g.fail])
print('shared_stack_object_4739f0_calls',
      ['%08x' % a for a, b, m, o in body if m == 'call' and o == '0x4739f0'])
print('shared_global_sentinels',
      sorted(set(re.findall(r'\[(0x88[0-9a-f]{4})\]',
                            ' '.join(o for _, _, _, o in body)))))

# ---------------------------------------------------------------- 4. calls
banner('4 CALLS IN 0x530460')
ind = [(a, o) for a, b, m, o in body if m == 'call' and o.startswith('dword ptr')]
print('call_[reg+disp]:')
for a, o in ind:
    print('  %08x %s' % (a, o))
direct = sorted(set(int(o, 16) for a, b, m, o in body
                    if m == 'call' and o.startswith('0x')))
print('direct_call_targets(%d):' % len(direct))
for v in direct:
    print('  %08x' % v)

# ---------------------------------------------------------------- 5. ctor writes
banner('5 MIXFILECLASS CTOR 0x5b3c20 WRITES')
cbody = insns(CTOR, 0x1dc + 0x20)
defs = {}
for a, b, m, o in cbody:
    mm = re.match(r'^(\w+), (e\w+)$', o)
    if mm and m in ('mov', 'lea', 'xor'):
        defs[mm.group(2)] = a
writes = []
for a, b, m, o in cbody:
    if not (m.startswith('mov') and o.startswith(('dword ptr [esi', 'byte ptr [esi'))):
        continue
    dst, src = [x.strip() for x in o.split(',', 1)]
    dm = re.match(r'(?:dword|byte) ptr \[esi(?: \+ (0x[0-9a-f]+))?\]$', dst)
    if not dm:
        continue
    disp = dm.group(1) or '0x0'
    if src.startswith('0x'):
        origin = 'imm ' + src
    else:
        rg = re.match(r'^(?:e?[a-z]{2,3})$', src)
        origin = ('%08x' % defs[src]) if rg and src in defs else src
    writes.append((a, disp, b, src, origin))
print('disp  insn_addr  bytes  src  last_def')
for a, disp, b, src, origin in writes:
    print('  %-6s %08x %-16s %-12s %s' % (disp, a, b, src, origin))
print('ctor_first_ret', '0x5b3e88 c2 08 00 (ret 8)')
print('call_0x7d5408', ['%08x' % a for a, b, m, o in cbody
                        if m == 'call' and o == '0x7d5408'])

# ---------------------------------------------------------------- 6. consumers
banner('6 EXTERNAL CONSUMERS OF +0x14/+0x18/+0x1c')
sites = [a for a, b, m, o in rows if m == 'call' and o == '0x%x' % CTOR]
print('call_sites_total', len(sites))
found = collections.defaultdict(list)
for st in sites:
    i = idx.get(st)
    if i is None:
        continue
    win = rows[i + 1:i + 41]      # 40 instructions after the call
    for a, b, m, o in win:
        for off in ('0x14', '0x18', '0x1c'):
            if re.search(r'\[[a-z]{3} \+ ' + off + r'\]', o):
                found[off].append((st, a, m, o))
for off in ('0x14', '0x18', '0x1c'):
    print('offset +%s hits=%d' % (off, len(found[off])))
    for st, a, m, o in found[off]:
        print('   site %08x -> %08x %s %s' % (st, a, m, o))
print('STRICT_CONSUMERS: only [reg+disp] where reg in {eax,ebx,ecx,edx,esi,edi,ebp}')
strict_hits = 0
for st in sites:
    i = idx.get(st)
    if i is None:
        continue
    for a, b, m, o in rows[i + 1:i + 41]:
        if re.search(r'\[(?:eax|ebx|ecx|edx|esi|edi|ebp) \+ 0x(?:14|18|1c)\]', o):
            print('   strict site %08x -> %08x %s %s' % (st, a, m, o))
            strict_hits += 1
print('strict_count', strict_hits, '=> external consumers statically not found'
      if strict_hits == 0 else '')
print('ctor_own_final_writes:')
for a, disp, b, src, origin in writes:
    if disp in ('0x14', '0x18', '0x1c'):
        print('   +%s %08x %s src=%s def=%s' % (disp, a, b, src, origin))

# ---------------------------------------------------------------- 7. controls
banner('7 POSITIVE AND NEGATIVE CONTROLS')
first = by_addr[LO]
print('POS first_is_sub_esp_198', first[1] == 'sub' and first[2] == 'esp, 0x198',
      first[0], first[1], first[2])
required = [('[esi + 4]', '0x5b3c31'), ('[esi + 8]', '0x5b3c34'),
            ('[esi + 0xc]', '0x5b3c37'), ('byte ptr [esi + 0x10]', '0x5b3c3a'),
            ('byte ptr [esi + 0x11]', '0x5b3c3d'), ('byte ptr [esi + 0x12]', '0x5b3c40'),
            ('[esi + 0x14]', '0x5b3c43'), ('[esi + 0x18]', '0x5b3c46'),
            ('[esi + 0x1c]', '0x5b3c49')]
for op, addr in required:
    a = int(addr, 16)
    print('POS ctor_write %-24s %s %s %s' %
          (op, addr, by_addr[a][1], by_addr[a][2]))
print('POS ctor_calls_0x7d5408',
      any(m == 'call' and o == '0x7d5408' for a, b, m, o in cbody))
print('NEG 0x53049f bytes/mnemonic', by_addr[0x53049f])
print('NEG 0x5304a0 bytes/mnemonic', by_addr.get(0x5304a0, ('not in tsv', '', '')))
print('NEG 0x53049f raw', n.rd(0x53049f, 5).hex())
cross = [(a, o) for a, b, m, o in rows if m == 'call' and
         (o.endswith('0x530460') or o.endswith('0x5301a0'))]
print('NEG cross_calls_530460_5301a0', cross)
