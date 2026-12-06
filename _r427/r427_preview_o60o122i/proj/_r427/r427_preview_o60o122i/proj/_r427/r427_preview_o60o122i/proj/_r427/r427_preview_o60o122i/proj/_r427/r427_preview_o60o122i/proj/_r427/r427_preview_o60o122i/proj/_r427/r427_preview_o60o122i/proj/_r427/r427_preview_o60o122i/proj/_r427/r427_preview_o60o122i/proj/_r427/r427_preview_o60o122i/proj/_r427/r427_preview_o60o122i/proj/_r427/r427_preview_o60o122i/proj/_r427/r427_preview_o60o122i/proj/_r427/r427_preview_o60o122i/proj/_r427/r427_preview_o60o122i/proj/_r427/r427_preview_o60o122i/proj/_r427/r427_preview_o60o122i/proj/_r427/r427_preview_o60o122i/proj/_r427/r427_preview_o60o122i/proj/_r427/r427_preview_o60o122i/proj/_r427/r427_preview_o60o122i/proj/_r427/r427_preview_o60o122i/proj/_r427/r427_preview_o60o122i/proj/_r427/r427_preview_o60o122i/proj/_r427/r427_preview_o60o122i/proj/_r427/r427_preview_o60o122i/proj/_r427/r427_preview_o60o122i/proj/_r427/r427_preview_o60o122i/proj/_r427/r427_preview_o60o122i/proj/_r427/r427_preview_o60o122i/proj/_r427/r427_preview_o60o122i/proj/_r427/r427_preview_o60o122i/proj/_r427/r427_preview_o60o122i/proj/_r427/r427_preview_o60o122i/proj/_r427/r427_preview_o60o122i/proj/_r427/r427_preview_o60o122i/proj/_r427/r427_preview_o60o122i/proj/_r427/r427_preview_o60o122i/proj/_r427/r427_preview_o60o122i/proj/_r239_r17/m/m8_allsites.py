"""R239 m8: exact object size from the allocation literal at the ctor CALL SITE.
For a ctor entry E, find every E8 site whose target == E, then look back over up to 8
instructions for a push of an immediate followed by a call (the allocator) -> that imm is
the size requested. Report the imm and whether the allocator call sits between it and E.
Controls
  X1 for a ctor called only through a vtable (no direct E8) -> count as 'no direct call'
  X2 shuffle: require the push to be the nearest push before the allocator call
"""
import sys, bisect, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']
names={c['td']:c['name'] for c in COLS.values()}
md1=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md1.detail=True
EM=lib.EM_STARTS
def det(a):
    for ins in md1.disasm(lib.bytes_at(a,16),a,1): return ins
    return None
T0,T1=lib.TEXT_VA0,lib.TEXT_VSZ_END
print('text %08x..%08x' % (T0,T1))
# collect all direct call sites per target
calls=collections.defaultdict(list)
blob=lib.bytes_at(T0,T1-T0)
i=0
EMSET=set(EM)
while True:
    j=blob.find(b'\xe8',i)
    if j<0 or j+5>len(blob): break
    va=T0+j
    if va in EMSET:
        rel=int.from_bytes(blob[j+1:j+5],'little',signed=True)
        calls[va+5+rel].append(va)
    i=j+1
print('distinct E8 targets %d ; total sites %d' % (len(calls), sum(len(v) for v in calls.values())))
def callers_of(E):
    return calls.get(E,[])
def alloc_before(site, maxback=10):
    """walk back over instr starts from site; find (push imm, call) pair."""
    k=bisect.bisect_left(EM,site)
    hist=[]
    for a in reversed(EM[max(0,k-maxback):k]):
        d=det(a)
        if d is None: break
        hist.append(d)
    # hist[0] is nearest predecessor
    for idx,d in enumerate(hist):
        if d.mnemonic=='call':
            # find push imm before it
            for d2 in hist[idx+1:idx+4]:
                if d2.mnemonic=='push' and len(d2.operands)==1 and d2.operands[0].type==capstone.x86.X86_OP_IMM:
                    return d2.operands[0].imm & 0xffffffff, d.address, d2.address, idx+1
            return None, d.address, None, None
    return None, None, None, None
# pilot classes
for nm in ['.?AVTechnoClass@@','.?AVObjectClass@@','.?AVBuildingClass@@','.?AVAbstractClass@@','.?AVFileClass@@']:
    for td,L in CL.items():
        if names[td]!=nm: continue
        v=[x for x in L if x[0]==0]
        if not v: continue
        site=[s for s in range(0)] # noop
        # use m7-style store site to get ctor entry: reuse approach
        print('%-24s vt=%08x runlen=%d' % (nm, v[0][3], v[0][2]))
        break
# generic: report the biggest alloc literals seen across the binary, as sanity
sizes=collections.Counter()
found=0
for j in range(0, len(blob)-5):
    pass
print('done-pilot (no full scan yet)')
