"""R295 round13 lead independent recompute. Static only, no disassembly."""
import os, re, sys, hashlib, pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

class Checks:
    def __init__(self): self.p=0; self.f=[]
    def eq(self, got, exp, label):
        if got == exp: self.p += 1
        else: self.f.append('%s got=%r exp=%r' % (label, got, exp))
    def ok(self, cond, label):
        if cond: self.p += 1
        else: self.f.append(label)

def sha(path):
    h = hashlib.sha256()
    with open(path,'rb') as fh:
        for b in iter(lambda: fh.read(1<<20), b''): h.update(b)
    return h.hexdigest()

def main():
    c = Checks()
    pe = pefile.PE(EXE)
    data = open(EXE,'rb').read()
    IB = pe.OPTIONAL_HEADER.ImageBase
    SECS = []
    for sec in pe.sections:
        nm = sec.Name.rstrip(b'\0').decode('ascii','replace')
        va = IB + sec.VirtualAddress
        SECS.append((nm, va, va + sec.Misc_VirtualSize,
                     sec.PointerToRawData, sec.PointerToRawData + sec.SizeOfRawData))
    def section_of(va):
        for nm,v0,v1,p0,p1 in SECS:
            if v0 <= va < v1: return nm
        return 'NONE'
    def rd(va,n):
        for nm,v0,v1,p0,p1 in SECS:
            if v0 <= va < v1:
                o = p0 + (va-v0)
                if o >= p0 and o+n <= p1: return data[o:o+n]
        return None
    def dword(va):
        b = rd(va,4)
        return int.from_bytes(b,'little') if b is not None and len(b)==4 else None
    def cstr(va):
        b = rd(va+8,180)
        return b.split(b'\0')[0].decode('latin1','replace') if b is not None else ''

    tabs = []
    for va in range(0x7ee800, 0x7eec00, 4):
        slots = [dword(va+4*i) for i in range(7)]
        if not all(x is not None and 0x401000 <= x < 0x7e1000 for x in slots): continue
        col = dword(va-4)
        sig = dword(col) if col is not None else None
        cdoff = dword(col+8) if col is not None else None
        ptd = dword(col+12) if col is not None else None
        pchd = dword(col+16) if col is not None else None
        chdsig = dword(pchd) if pchd is not None else None
        name = cstr(ptd) if ptd is not None else ''
        ok = (section_of(col) in ('.rdata','.data') and sig == 0 and cdoff == 0
              and section_of(ptd) in ('.rdata','.data')
              and name.startswith(('.?AV','.?AU')) and name.endswith('@@')
              and section_of(pchd) == '.rdata' and chdsig == 0)
        if ok: tabs.append({'va':va,'slots':slots,'col':col,'name':name,'ptd':ptd,'pchd':pchd})
    c.eq(len(tabs), 23, 'valid_tables')

    targets = {t['va']: t for t in tabs}
    imm = re.compile(r'^0x([0-9a-f]+)$')
    ins = []
    with open(TSV, encoding='utf-8', errors='replace') as fh:
        for ln in fh:
            p = ln.rstrip('\n').split('\t')
            if len(p) < 4: continue
            try: a = int(p[0],16)
            except ValueError: continue
            ins.append((a,p[1],p[2],p[3].strip()))
    c.eq(len(ins), 1392706, 'corpus_lines')
    writes = []
    for a,bs,mn,op in ins:
        if ',' not in op: continue
        lhs, rhs = op.rsplit(',',1)
        rhs = rhs.strip()
        if not imm.match(rhs): continue
        v = int(rhs,16)
        if v in targets and 'ptr [' in lhs:
            writes.append((a,v,bs,mn,op))
    c.eq(len(writes), 89, 'write_count')
    c.eq(len(set(w[1] for w in writes)), 23, 'tables_with_writes')

    # ret-bounded bodies: first opcode after previous ret through next ret
    rets=[r[0] for r in ins if r[2].startswith('ret')]
    import bisect
    def enclosing(site):
        i=bisect.bisect_right(rets,site)-1
        s=rets[i]+1 if i>=0 else 0x401000
        e=rets[bisect.bisect_left(rets,site)]
        return s,e
    bodies={}
    for w in writes:
        s,e=enclosing(w[0]); bodies.setdefault((s,e),set()).add(w[1])
    c.eq(len(bodies), 55, 'write_bodies')
    ctor={k:v for k,v in bodies.items() if len(v)>=3}
    c.eq(len(ctor), 4, 'constructor_like_bodies')
    covered=set().union(*ctor.values())
    c.eq(len(covered), 12, 'ctor_covered_tables')
    canon=[w for w in writes if 0x5cf8d7 <= w[0] <= 0x5cf98e]
    c.eq(len(canon), 3, 'canon_writes')
    c.ok((0x5cf8d5,0x5d006c) in ctor, 'canon_body_ctor')

    # cross-family shared callee body write count <=2
    shared = [0x7b4620,0x7b46f0,0x7b6760,0x7c8b3d]
    for t in shared:
        s,e=enclosing(t)
        ws=[w for w in writes if s<=w[0]<=e]
        c.ok(len(set(w[1] for w in ws))<3, 'shared_callee_%x' % t)

    slotfns={0x5d05f0,0x5d0660,0x5d06c0,0x5d07e0,0x5d07f0,0x5d0ae0,0x5d0d40,0x5d1460}
    idx={r[0]:i for i,r in enumerate(ins)}
    hits=[]
    for (s,e) in ctor:
        if s not in idx or e not in idx: continue
        for a,bs,mn,op in ins[idx[s]:idx[e]+1]:
            m=imm.search(op)
            if mn in ('call','jmp') and m and int(m.group(1),16) in slotfns:
                hits.append((a,mn,op))
    c.eq(len(hits), 0, 'ctor_to_slot_calls')
    pos=[r for r in ins if r[0]==0x5d0626]
    c.ok(bool(pos) and pos[0][1].startswith('e8') and imm.search(pos[0][3]) and int(imm.search(pos[0][3]).group(1),16)==0x7c8b3d, 'pos_control')
    fake=0x7eeb00; col=dword(fake-4); ptd=dword(col+12) if col else None
    c.ok(not (ptd and section_of(ptd) in ('.rdata','.data') and cstr(ptd).startswith('.?AV')), 'neg_control')

    # artifact sha equality with subagent reported values
    artifacts={
        'a/evidence_a.py':'034732c3259310b6938ea4aa10f59c4f55390e0cd3478cf1ea909ac05e524c97',
        'a/result_a.txt':'3dacfc352b8a516a88e3ad59a086e91721ef884035a24cdc66a4d6801a2b71cb',
        'a/SUMMARY_A.md':'0a6b3ec1d3a989f9f8fa0c9bb0c3551bd36182cc6c0bc149e85fa7b6c68829e1',
        'b/evidence_b.py':'1a62395aec6662f5662d6184a442545547841e4aa070547d41e6629abe8309cd',
        'b/result_b.txt':'03e1fb96628b5e0de343dca3ef80967d30465c9fac0eb3f9f4ac16d49eb81e5f',
        'b/SUMMARY_B.md':'ca0f47291bb5e725128772d9bc3ae9d0f6bfd237ac90af2f01dd4c66df097749',
    }
    for rel, expected in artifacts.items():
        p=os.path.join(ROOT,'_r295','round13',rel)
        c.eq(sha(p), expected, 'sha_'+rel)

    print('[lead_recompute] %d PASS / %d FAIL' % (c.p, len(c.f)))
    for f in c.f: print('FAIL', f)
    print('TABLES', len(tabs))
    print('WRITES', len(writes))
    print('BODIES', len(bodies), 'CTOR', len(ctor), 'COVERED', len(covered))
    print('CANON_WRITES', len(canon))
    print('DONE')

if __name__ == '__main__':
    main()
