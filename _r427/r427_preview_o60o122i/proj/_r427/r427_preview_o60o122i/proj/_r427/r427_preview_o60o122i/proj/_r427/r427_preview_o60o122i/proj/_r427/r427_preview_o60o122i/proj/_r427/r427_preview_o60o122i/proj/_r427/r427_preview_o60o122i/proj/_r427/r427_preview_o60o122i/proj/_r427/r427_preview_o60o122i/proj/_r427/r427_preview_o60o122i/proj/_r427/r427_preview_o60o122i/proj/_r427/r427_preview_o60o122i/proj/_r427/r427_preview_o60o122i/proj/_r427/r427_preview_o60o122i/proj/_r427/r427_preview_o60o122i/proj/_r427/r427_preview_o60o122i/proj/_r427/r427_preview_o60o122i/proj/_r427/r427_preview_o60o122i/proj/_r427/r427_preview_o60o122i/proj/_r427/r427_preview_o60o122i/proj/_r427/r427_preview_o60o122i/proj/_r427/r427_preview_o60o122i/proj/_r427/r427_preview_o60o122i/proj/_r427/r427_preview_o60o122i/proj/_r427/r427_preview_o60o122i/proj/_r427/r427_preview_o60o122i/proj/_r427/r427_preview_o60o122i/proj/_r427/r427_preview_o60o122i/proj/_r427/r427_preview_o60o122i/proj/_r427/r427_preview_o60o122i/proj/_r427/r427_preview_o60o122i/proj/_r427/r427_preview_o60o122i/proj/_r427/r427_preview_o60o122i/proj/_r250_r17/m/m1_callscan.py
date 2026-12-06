"""R250 m1: code-side dispatch census.
Question: in the real method bodies of Spider-class vtables, do virtual dispatch sites
(call/jmp dword ptr [reg+K]) pair with object-field offsets D such that D equals an
interface mdisp from the CALLER's own BCA census?  If yes, BCA mdisp has an independent
code-side confirmation instead of only RTTI-internal consistency.
Discriminating observation: a site with D=0 and K hitting offset-0 vtable slot region
(primary) is consistent with vt==[obj+0]; a site with D=8 whose K is valid in the
interface-vtable runlen AND D is some class's mdisp corroborates.  If D values instead
cluster on non-interface struct fields (e.g. always 0x30..0x100 with K always 8) the
hypothesis fails.
Controls: (a) shuffle each class's mdisp values -> match rate must collapse;
(b) replace K by K+0x4000 -> runlen validity must collapse.
All disassembly via disasm_lite on <=4KB windows, no detail=True."""
import sys, collections, random, bisect, re
R='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R+'/_r244_r17/m')
from m1_common import *
import lib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail=False
DATA = lib.DATA
def rd_bytes(va,n):
    o = lib.va2off(va) if hasattr(lib,'va2off') else None
    return None

def auf(va,n=16):
    """read n bytes at VA"""
    for name,sva,vs,raw,rs,base in lib.SECS:
        if base <= va < base+max(vs,rs):
            o = (raw - base) + (va - base)
            return DATA[o:o+n]
    return b''

# ---- vtables per class with runlen
CLV = collections.defaultdict(list)
VTINFO = {}   # vtable va -> (td, off, runlen)
for c, vs in VTS.items():
    td = COLS[c]['td']; off = COLS[c]['mdisp']
    for v in vs:
        n=0
        while lib.sec_of(rd32(v+4*n))=='.text': n+=1
        CLV[td].append((off, v, n)); VTINFO[v]=(td,off,n)

# ---- layout closure: set of mdisp values reachable for a class (ancestors transitive)
anc = {}
def closure(td, seen=None):
    if td in anc: return anc[td]
    seen = seen or set(); out=set()
    for r in P[td]['recs']:
        out.add(r['mdisp'] or 0)
        pt = r['ptd']
        if pt and pt in P and pt not in seen:
            out |= closure(pt, seen|{td})
    anc[td]=out; return out

WIN=2048
TERM={'ret','retn','jmp','int3'}
rx_mem = re.compile(r'\[(e[a-d]x|e[sd]i|e[bp]x|e[sd]p|eax|ecx|edx|ebx|esi|edi|ebp|esp)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]')
def scan_method(va, budget=WIN):
    b = auf(va, budget)
    if not b: return []
    out=[]
    for ins in md.disasm_lite(b, va):
        a,sz,mn,op = ins
        if mn in ('call','jmp') and op.startswith('dword ptr ['):
            m = rx_mem.search(op)
            if m:
                K = int(m.group(2),0) if m.group(2) else 0
                out.append((a,mn,m.group(1),K))
        if mn=='ret' or mn=='int3': break
    return out

def analyze(td, label):
    L = CLV[td]
    sites=[]; nins=0; nmeth=0
    for off,v,n in L:
        for i in range(n):
            t = rd32(v+4*i)
            if not lib.sec_of(t)=='.text': continue
            nmeth+=1
            for (a,mn,reg,K) in scan_method(t):
                sites.append(dict(slot=(off,i), tgt=t, a=a, mn=mn, reg=reg, K=K))
    cl = closure(td)
    msd = collections.Counter(r['mdisp'] or 0 for r in P[td]['recs'])
    D = collections.Counter(s['K'] for s in sites)
    print('\n== %s td=%x  vtables=%d methods=%d dispatch_sites=%d' % (label, td, len(L), nmeth, len(sites)))
    print('   D(=K disp) top:', [(hex(k),v) for k,v in D.most_common(10)])
    inD = sum(1 for s in sites if s['K'] in cl)
    print('   D in own layout-closure: %d/%d' % (inD, len(sites)))
    print('   D aligned x4: %d/%d' % (sum(1 for s in sites if s['K']%4==0), len(sites)))
    return sites, cl

td_air = [td for td in P if nm(td)=='.?AVAircraftClass@@'][0]
td_tec = [td for td in P if nm(td)=='.?AVTechnoClass@@'][0]
s1,c1 = analyze(td_air,'Aircraft')
s2,c2 = analyze(td_tec,'Techno')
allD = collections.Counter()
for s,_ in ((s1,c1),(s2,c2)):
    for x in s: allD[x['K']]+=1
print('\nGLOBAL D histogram (top 12):', [(hex(k),v) for k,v in allD.most_common(12)])
print('distinct D', len(allD))
