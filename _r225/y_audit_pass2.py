#!/usr/bin/env python3
# R225-AUDIT pass2: E1 classification, +0x784/+0x788 sibling slots, ecx provenance, 0x6660e1 context
import hashlib, re, struct, sys
from collections import deque
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PATH, 'rb').read()
assert hashlib.sha256(raw).hexdigest() == EXP
pe = pefile.PE(PATH, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TXT_VA, TXT_OFF, TXT_SZ = 0x401000, 0x1000, 0x3e0000
tx = raw[TXT_OFF:TXT_OFF+TXT_SZ]
md = Cs(CS_ARCH_X86, CS_MODE_32)
def sp(s): return s.replace(' ', '')
OUT = []
def P(s=''): OUT.append(s)

R108 = re.compile(r'\+0x108(?![\da-f])')
R784 = re.compile(r'\+0x784(?![\da-f])')
R788 = re.compile(r'\+0x788(?![\da-f])')
FORM = re.compile(r'^(mov|movzx|movsx|lea|test|cmp|and|or)\b')

# ---------- pass over .text ----------
ref108 = []; s784 = []; s788 = []; calls77x = []
watch = {}
WATCH = [(0x666080, 0x666120), (0x7be6a0, 0x7be740)]
def watched(a): return any(lo <= a < hi for lo, hi in WATCH)
coverage = {}
n = len(tx); CH = 0x10000
for base in range(0, n, CH):
    chunk = tx[base:base+CH]; cbase = TXT_VA+base; end = cbase+len(chunk)
    buf = deque(maxlen=20); cap = None; caprem = 0; a = cbase
    while a < end:
        rel = a-cbase; got = False
        for (addr, size, mnem, ops) in md.disasm_lite(chunk[rel:], a):
            got = True
            o = sp(ops); e = (addr, size, mnem, o)
            if watched(addr): watch[addr] = e
            hit = False
            if R108.search(o):
                cap = {'at': addr, 'mn': mnem, 'op': o, 'prev': list(buf)[-6:], 'after': []}
                ref108.append(cap); caprem = 12; hit = True
            for pat, lst, nm in ((R784, s784, '784'), (R788, s788, '788')):
                if pat.search(o):
                    lst.append({'at': addr, 'mn': mnem, 'op': o, 'tag': nm,
                                'write': '[' in o.split(',')[0]})
                    hit = True
            if mnem in ('call', 'jmp') and ('+0x784' in o or '+0x788' in o):
                calls77x.append((addr, mnem, o))
            if not hit and cap is not None:
                cap['after'].append(e); caprem -= 1
                if caprem <= 0: cap = None
            buf.append(e); a = addr + size
        if not got or a < end:
            if a < end: a += 1

P('=== E1 classification: all [+0x108] reference sites in .text ===')
P('total sites = %d' % len(ref108))
CLU = lambda a: 0x7bd000 <= a < 0x7c4000
def kind(op):
    lhs = op.split(',')[0]
    if 'byteptr' in lhs: return 'byte-write' if '[' in lhs else '?'
    if 'dwordptr' in lhs: return 'dword-write'
    if 'wordptr' in lhs: return 'word-write'
    if '[' in lhs and lhs.startswith('lea'): return 'lea'
    if '[' in lhs: return 'other'
    return 'read-from-mem-on-rhs'
def classify(r):
    lhs, _, rhs = r['op'].partition(',')
    dest_is_mem = '[' in lhs and '+0x108' in lhs
    lhs_has = '+0x108' in lhs
    if r['mn'] == 'lea': return 'lea'
    if lhs_has and 'byteptr' in lhs: return 'store-byte'
    if lhs_has and 'dwordptr' in lhs: return 'store-dword'
    if lhs_has and 'wordptr' in lhs: return 'store-word'
    if lhs_has: return 'store-other'
    if 'byteptr' in rhs: return 'load-byte'
    if 'wordptr' in rhs: return 'load-word'
    if 'dwordptr' in rhs: return 'load-dword'
    return 'other'
from collections import Counter
cnt = Counter(); cnti = Counter()
for r in ref108:
    k = classify(r); cnt[k] += 1
    if CLU(r['at']): cnti[k] += 1
P('  by form, ALL .text      : %s' % dict(cnt))
P('  by form, inside cluster : %s' % dict(cnti))
P('  sites outside 0x7bd000-0x7c4000 = %d' % sum(1 for r in ref108 if not CLU(r['at'])))
P('  -- load-byte sites (form "mov reg, byte ptr [reg+0x108]"): listing')
lb = sorted([r for r in ref108 if classify(r) == 'load-byte'], key=lambda x: x['at'])
P('     count = %d ; bases = %s' % (len(lb), dict(Counter(re.search(r'\[(\w+)\+0x108', r['op']).group(1) for r in lb if re.search(r'\[(\w+)\+0x108', r['op'])))))
for r in lb:
    inslot = CLU(r['at'])
    cmpvals = [(hex(q[0]), q[2], q[3]) for q in r['after'] if q[2] in ('cmp', 'test', 'sub', 'and')]
    P('    *0x%08x %-6s %-28s %s  tests=%s' % (r['at'], r['mn'], r['op'],
      'IN ' if inslot else 'OUT', cmpvals[:4]))
P('  -- load-dword sites count = %d, in-cluster = %d'
  % (cnt['load-dword'], cnti['load-dword']))
P('  -- store sites count = %d'
  % (cnt['store-byte']+cnt['store-dword']+cnt['store-word']+cnt['store-other']))
for r in sorted([x for x in ref108 if classify(x).startswith('store')], key=lambda x: x['at']):
    P('    STORE *0x%08x %-6s %s' % (r['at'], r['mn'], r['op']))
P('  -- lea sites = %d : %s' % (cnt['lea'], [hex(r['at']) for r in ref108 if classify(r) == 'lea']))
P('  -- sites outside cluster, all:')
for r in sorted([x for x in ref108 if not CLU(x['at'])], key=lambda x: x['at']):
    P('    OUT *0x%08x %-6s %-32s [%s]' % (r['at'], r['mn'], r['op'], classify(r)))

P('')
P('=== sibling slots +0x784 / +0x788 ===')
def tagof(r): return r['tag']
w784 = [r for r in s784 if r['mn'] not in ('call', 'jmp')]
w788 = [r for r in s788 if r['mn'] not in ('call', 'jmp')]
P('  +0x784 memory-operand sites total=%d ; +0x788 total=%d' % (len(s784), len(s788)))
P('  +0x784 writes:')
for r in sorted(w784, key=lambda x: x['at']): P('    0x%08x %-6s %s' % (r['at'], r['mn'], r['op']))
P('  +0x788 writes:')
for r in sorted(w788, key=lambda x: x['at']): P('    0x%08x %-6s %s' % (r['at'], r['mn'], r['op']))
P('  indirect call/jmp through +0x784/+0x788 = %d %s' % (len(calls77x), calls77x if calls77x else ''))

P('')
P('=== 0x6660e1 context: which class writes obj+0x77c/+0x780 dynamically ===')
prev = None
for a in sorted(watch):
    if not (0x666080 <= a < 0x666120): continue
    sz, mn, o = watch[a][0], watch[a][2], watch[a][3]
    gap = '' if prev is None or a == prev else '   <gap %d>' % (a-prev)
    P('  0x%08x %-7s %s%s' % (a, mn, o, gap)); prev = a+sz

P('')
P('=== ecx provenance at 0x7be713 (sub ecx,0x402) ===')
P('  0x7be670 push esi / 0x7be671 mov esi,ecx  -> ecx = this at entry')
for a in sorted(watch):
    if not (0x7be6a0 <= a < 0x7be740): continue
    sz, mn, o = watch[a][0], watch[a][2], watch[a][3]
    P('  0x%08x %-7s %s' % (a, mn, o))
P('  -> last main-reg writes to ecx before 0x7be713:')

print('\n'.join(OUT))
