"""R234 m0 (exploratory): rebuild the A/B/C idiom split of R233 and dump the B (46) set
with its host function, all literal vtable stores inside the host, and E8 callers."""
import sys, json, collections, bisect, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}
E = pickle.load(open(lib.BASE + '/_r233_r17/m/entries.pkl', 'rb'))

def split(inner):
    if inner.startswith('0x'):
        return inner, None, 'ABS'
    if '*' in inner:
        return None, None, 'IDX'
    if '+' in inner:
        b, dp = inner.split('+')
        return b.strip(), int(dp.strip(), 16), 'DISP'
    return inner.strip(), 0, 'DEREG'

def col_of(v):
    col = lib.dword(v - 4)
    return dict(col=col, mdisp=lib.dword(col + 4) if col else None,
                td=lib.dword(col + 0xc) if col else None)

def owner(s):
    i = bisect.bisect_right(E, s)
    return E[i - 1] if i else None

sites = []
for a, sz, mn, op in lib.stream_sites(lib.TEXT_VA0, lib.TEXT_VA1):
    if mn != 'mov':
        continue
    lhs, _, rhs = op.partition(',')
    lhs, rhs = lhs.strip(), rhs.strip()
    if not lhs.startswith('dword ptr [') or not rhs.startswith('0x'):
        continue
    try:
        v = int(rhs, 16)
    except ValueError:
        continue
    if v not in VT:
        continue
    b, dp, k = split(lhs[len('dword ptr ['):].rstrip(']'))
    sites.append((a, v, b, dp, k, lhs))
print('literal symbol-vtable stores:', len(sites))
cnt = collections.Counter(s[4] for s in sites)
print('kinds', dict(cnt))

nonesp = [s for s in sites if s[2] != 'esp']
print('non-esp sites:', len(nonesp))
AB = collections.Counter()
B = []
C = []
for s in nonesp:
    a, v, b, dp, k, lhs = s
    ci = col_of(v)
    md = ci['mdisp']
    disp = 0 if k in ('DEREG',) else (dp if k == 'DISP' else None)
    if disp is None:
        AB['ABS/IDX'] += 1
        continue
    if disp == 0 and md == 0:
        AB['A0'] += 1
    elif disp == md:
        AB['A'] += 1
    elif disp == 0 and md != 0:
        B.append(s)
    elif disp != 0 and md == 0:
        C.append(s)
    else:
        AB['other'] += 1
print('split:', dict(AB), 'B=', len(B), 'C=', len(C))
print()
print('== B set (disp==0, mdisp!=0) ==')
for s in sorted(B):
    a, v, b, dp, k, lhs = s
    ci = col_of(v)
    print('%08x  vt=%08x  %-28s mdisp=%-6s td=%08x  owner=%08x  cls=%s' %
          (a, v, lhs, ci['mdisp'], ci['td'] or 0, owner(a), VT[v][0][:34]))
print()
hosts = sorted(set(owner(s[0]) for s in B))
print('distinct B hosts:', len(hosts))
for h in hosts:
    st = [s for s in B if owner(s[0]) == h]
    print('  host %08x  Bsites=%d' % (h, len(st)))
