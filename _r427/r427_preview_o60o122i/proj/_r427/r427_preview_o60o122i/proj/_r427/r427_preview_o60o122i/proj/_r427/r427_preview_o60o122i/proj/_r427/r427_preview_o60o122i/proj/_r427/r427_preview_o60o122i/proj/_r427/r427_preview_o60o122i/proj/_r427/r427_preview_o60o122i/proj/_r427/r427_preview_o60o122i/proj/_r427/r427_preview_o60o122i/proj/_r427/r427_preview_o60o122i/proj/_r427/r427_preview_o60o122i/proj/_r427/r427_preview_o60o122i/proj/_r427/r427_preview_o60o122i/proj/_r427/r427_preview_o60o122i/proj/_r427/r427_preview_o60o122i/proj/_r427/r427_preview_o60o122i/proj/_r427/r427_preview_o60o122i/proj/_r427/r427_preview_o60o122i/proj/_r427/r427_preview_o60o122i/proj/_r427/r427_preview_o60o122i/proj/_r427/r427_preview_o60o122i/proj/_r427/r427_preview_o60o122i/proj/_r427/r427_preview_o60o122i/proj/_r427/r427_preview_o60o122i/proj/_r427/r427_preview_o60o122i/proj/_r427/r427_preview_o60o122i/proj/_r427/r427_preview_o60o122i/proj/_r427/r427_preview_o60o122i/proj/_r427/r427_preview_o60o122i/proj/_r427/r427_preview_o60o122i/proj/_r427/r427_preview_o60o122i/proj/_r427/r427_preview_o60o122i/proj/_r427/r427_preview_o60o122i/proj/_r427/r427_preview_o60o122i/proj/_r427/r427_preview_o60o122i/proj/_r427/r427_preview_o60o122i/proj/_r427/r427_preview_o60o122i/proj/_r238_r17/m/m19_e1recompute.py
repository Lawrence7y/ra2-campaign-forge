"""R238 m19: rule-D recomputation of R238-E1's 15 claims (implementation kept independent:
COL/vtable reconstruction via literal-position scan, symbols read fresh).
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; VTS = g['VTS']; rd32 = g['rd32']; runlen = g['runlen']; CL = g['CL']
names = {c['td']: c['name'] for c in COLS.values()}
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
cls = sym['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
both = [k for k, v in cls.items() if v.get('vtable_va') and v.get('col_va')]
vto = [k for k, v in cls.items() if v.get('vtable_va') and not v.get('col_va')]
colo = [k for k, v in cls.items() if v.get('col_va') and not v.get('vtable_va')]
nei = sorted(k for k, v in cls.items() if not v.get('vtable_va') and not v.get('col_va'))
print('classes %d both %d vt_only %d col_only %d neither %d' % (len(cls), len(both), len(vto), len(colo), len(nei)))
e1_nei = ['?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL', '?$DynamicVectorClass@W4DiskID@@', '?$Node@PAUINIEntry@INIClass@@', '?$Node@PAVMixFileClass@@', 'BounceClass', 'CComObjectRootBase@ATL', 'CDownloadEventSink', 'DiskSwap', 'FlasherClass', 'IApplication', 'IChatEvent@WOL', 'IClassFactory', 'IConnectionPoint', 'IConnectionPointContainer', 'IDownloadEvent@WOL', 'IEnumConnectionPoints', 'IEnumConnections', 'IFlyControl', 'IGameMap', 'IHouse', 'ILinkStream', 'ILocomotion', 'INetUtilEvent@WOL', 'IPersist', 'IPersistStream', 'IPiggyback', 'IPublicHouse', 'IRTTITypeInfo', 'ISequentialStream', 'IStream', 'ISwizzle', 'IUnknown', 'IWOLBrowserEvent', 'StageClass']
ck('E1-1 988/954/0/0/34', len(cls) == 988 and len(both) == 954 and not vto and not colo and len(nei) == 34, '%d/%d/%d/%d/%d' % (len(cls), len(both), len(vto), len(colo), len(nei)))
ck('E1-1b neither list identical to E1', nei == sorted(e1_nei), '%d vs %d' % (len(nei), len(e1_nei)))
rh = collections.Counter()
for k in both:
    rh[runlen(hv(cls[k]['vtable_va']))] += 1
top = rh.most_common(12)
print('E1-2 runlen histogram top12:', top)
e1_top = [(7, 412), (5, 158), (3, 82), (9, 60), (1, 40), (24, 26), (2, 14), (27, 13), (50, 13), (4, 12), (122, 10), (10, 9)]
ck('E1-2 top12 identical', top == e1_top, str(top[:4]))
loco = sorted([k for k in both if k.endswith('LocomotionClass') and not k.startswith('?$')])
p0 = set(); i0 = set()
for k in loco:
    td = hv(cls[k]['type_descriptor_va'])
    L = sorted(CL[td])
    p0.add(rd32([x for x in L if x[0] == 0][0][3]))
    i0.add(rd32([x for x in L if x[0] == 4][0][3]))
print('E1-5 primary slot0 set %d ; ILo slot0 set %d' % (len(p0), len(i0)))
ck('E1-5 12 loco / 7+7 slot0', len(loco) == 12 and len(p0) == 7 and len(i0) == 7, '%d %d %d' % (len(loco), len(p0), len(i0)))
# store sites: recompute via literal position + instruction length check (same method as m15, different loop)
import capstone, bisect
md1 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md1.detail = True
segr = sorted((raw, raw + rs, base - raw) for n, sva, vs, raw, rs, base in lib.SECS if rs)
_s = [x[0] for x in segr]
def off2va(off):
    i = bisect.bisect_right(_s, off) - 1
    if i < 0:
        return None
    a, b, d = segr[i]
    return off + d if a <= off < b else None
def stores(vt):
    pat = vt.to_bytes(4, 'little'); out = []; i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        va = off2va(i); i += 1
        if va is None or lib.sec_of(va) != '.text':
            continue
        for back in range(1, 9):
            try:
                ins = next(md1.disasm(lib.bytes_at(va - back, 16), va - back, 1))
            except StopIteration:
                continue
            if ins.size == back + 4 and ins.mnemonic.startswith('mov') and len(ins.operands) == 2:
                o0, o1 = ins.operands
                if o0.type == capstone.x86.X86_OP_MEM and o1.type == capstone.x86.X86_OP_IMM and (o1.imm & 0xffffffff) == vt:
                    out.append(ins.address)
                    break
    return out
ok6 = 0; gaps = collections.Counter()
for k in loco:
    td = hv(cls[k]['type_descriptor_va'])
    L = sorted(CL[td])
    pv = [x for x in L if x[0] == 0][0][3]; iv = [x for x in L if x[0] == 4][0][3]
    sp = stores(pv); si = stores(iv)
    for a in sp:
        for b in si:
            if 0 < b - a <= 0x20:
                ok6 += 1; gaps[b - a] += 1; break
        else:
            continue
        break
print('E1-6 double-store site count %d/12, instruction gap histogram %s' % (ok6, dict(gaps)))
ck('E1-6 12/12 stores, gap in {6,9}', ok6 == 12 and set(gaps) <= {6, 9}, str(dict(gaps)))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
