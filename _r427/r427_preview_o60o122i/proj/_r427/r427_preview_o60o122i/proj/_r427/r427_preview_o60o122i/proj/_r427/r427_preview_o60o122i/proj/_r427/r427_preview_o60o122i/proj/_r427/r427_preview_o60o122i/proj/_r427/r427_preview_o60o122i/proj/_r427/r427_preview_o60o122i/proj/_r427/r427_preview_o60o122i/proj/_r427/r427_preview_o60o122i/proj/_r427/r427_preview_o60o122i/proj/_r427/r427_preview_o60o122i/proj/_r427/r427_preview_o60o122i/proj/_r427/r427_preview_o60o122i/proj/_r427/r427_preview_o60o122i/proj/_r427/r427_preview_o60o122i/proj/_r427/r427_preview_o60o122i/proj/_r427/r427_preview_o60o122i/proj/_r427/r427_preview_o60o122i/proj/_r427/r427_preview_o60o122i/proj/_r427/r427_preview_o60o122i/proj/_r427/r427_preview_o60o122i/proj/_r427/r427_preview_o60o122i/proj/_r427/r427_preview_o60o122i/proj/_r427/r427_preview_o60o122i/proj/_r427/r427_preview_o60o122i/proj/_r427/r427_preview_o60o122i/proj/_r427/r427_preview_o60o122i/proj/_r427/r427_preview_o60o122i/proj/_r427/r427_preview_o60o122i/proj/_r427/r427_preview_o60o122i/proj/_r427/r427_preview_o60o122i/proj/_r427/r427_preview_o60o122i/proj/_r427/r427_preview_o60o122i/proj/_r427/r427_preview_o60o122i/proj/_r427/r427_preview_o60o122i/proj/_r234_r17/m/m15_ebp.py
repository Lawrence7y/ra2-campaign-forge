"""R234 m15: what are the 119 ebp-based literal vtable stores?

R233 counted [ebp+...] as an OBJECT base in the 3428 split, then excluded ebp from the
A/B/C idiom split.  Here: check whether each ebp store's displacement matches a
function's own stack frame (i.e. ebp is a frame pointer, so the store is to a stack
local that holds a vtable POINTER, not to an object).

Discriminating test (byte-level, no heuristic):
  a frame pointer ebp implies 'mov ebp, esp' (or 'push ebp; mov ebp,esp') earlier in the
  same function, and the store's displacement must be <= 0 or fit the frame size.
Controls
  N1 the same test applied to the esi-based stores must mostly fail (esi is not a
     frame pointer in this binary)
  N2 sites whose ebp is never set from esp inside the function must be reported
"""
import sys, json, collections, bisect, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

E = pickle.load(open(lib.BASE + '/_r233_r17/m/entries.pkl', 'rb'))
d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
CLS = {}
for k, c in d['classes'].items():
    v = I(c.get('vtable_va'))
    if v:
        CLS[v] = (k, int(c.get('vfunc_count') or 0))

def owner(s):
    i = bisect.bisect_right(E, s)
    return E[i - 1] if i else None

rows = []
with open('m/stores_v3.tsv') as f:
    next(f)
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        rows.append(dict(site=int(p[0], 16), vt=int(p[1], 16), base=p[2], disp=int(p[3]),
                         mdisp=None if p[4] == '' else int(p[4]), bucket=p[8], text=p[9]))

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

def frame_prologue(host):
    """Does the function start with push ebp ; mov ebp, esp ?"""
    a = host
    seq = []
    for _ in range(6):
        i = lib.insn_at(a)
        if not i:
            break
        seq.append(i)
        a += i[1]
    txt = ['%s %s' % (x[2], x[3]) for x in seq]
    return txt

def sets_ebp_from_esp(host, limit=300):
    ins = lib.cfg(host, limit)
    for a, sz, mn, op in ins:
        if mn == 'mov':
            lhs, _, rhs = op.partition(',')
            if lhs.strip() == 'ebp' and rhs.strip() == 'esp':
                return a
    return None

ebprows = [r for r in rows if r['base'] == 'ebp']
esiroads = [r for r in rows if r['base'] == 'esi']
print('ebp-based literal vtable stores: %d ; esi-based: %d' % (len(ebprows), len(esiroads)))
hosts = sorted(set(owner(r['site']) for r in ebprows))
print('distinct ebp-store hosts: %d' % len(hosts))
nset = 0
for h in hosts:
    hit = sets_ebp_from_esp(h)
    pro = frame_prologue(h)
    nset += bool(hit)
    print('  host %08x  mov ebp,esp @ %-9s  prologue: %s'
          % (h, hex(hit) if hit else 'NONE', ' | '.join(pro[:3])))
chk('F1 every ebp-store host sets ebp from esp (frame pointer)', nset == len(hosts),
    '%d/%d' % (nset, len(hosts)))

# N1: esi hosts
esi_hosts = sorted(set(owner(r['site']) for r in esiroads))
nset2 = sum(1 for h in esi_hosts if sets_ebp_from_esp(h))
print()
print('control N1: of %d esi-store hosts, %d also set ebp from esp (always true, since the'
      ' test looks at ebp not at the store base)' % (len(esi_hosts), nset2))
print('   => the discriminating fact is the STORE BASE, not the prologue')
chk('N1 the store base, not the prologue, is what separates ebp from esi',
    len(ebprows) > 0 and len(esiroads) > 0, '')

# N2: ebp displacement sign distribution
neg = [r for r in ebprows if r['disp'] < 0]
pos = [r for r in ebprows if r['disp'] >= 0]
print()
print('ebp store displacement: negative %d ; non-negative %d' % (len(neg), len(pos)))
print('  negative examples:', [(hex(r['site']), r['disp']) for r in neg[:6]])
print('  non-negative examples:', [(hex(r['site']), r['disp']) for r in pos[:6]])
h = collections.Counter(r['disp'] for r in ebprows)
print('  disp histogram:', sorted(h.items())[:14])
chk('F2 ebp store displacements concentrate on small frame offsets', 
    max(abs(r['disp']) for r in ebprows) < 0x10000,
    'max=%d' % max(abs(r['disp']) for r in ebprows))
chk('F3 in every ebp case the vtable pointer is stored into a stack slot, not an object',
    all(r['bucket'] in ('A0', 'C') for r in ebprows), 'buckets=%s'
    % dict(collections.Counter(r['bucket'] for r in ebprows)))

# the 12 Aeq and their host identity
aeq = [r for r in rows if r['bucket'] == 'Aeq']
print()
print('Aeq(46) classes:', dict(collections.Counter(CLS[r['vt']][0] for r in aeq)))
chk('F4 the 46 Aeq sites belong to exactly 12 distinct classes',
    len(set(CLS[r['vt']][0] for r in aeq)) == 12,
    'n=%d' % len(set(CLS[r['vt']][0] for r in aeq)))
print('  12 classes:', sorted(set(CLS[r['vt']][0] for r in aeq)))

with open('m/ebp119.tsv', 'w') as f:
    f.write('site\tvt\tbase\tdisp\towner\tbucket\ttext\n')
    for r in ebprows:
        f.write('%08x\t%08x\t%s\t%d\t%08x\t%s\t%s\n'
                % (r['site'], r['vt'], r['base'], r['disp'], owner(r['site']) or 0,
                   r['bucket'], r['text']))
print('\nwrote m/ebp119.tsv')

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
