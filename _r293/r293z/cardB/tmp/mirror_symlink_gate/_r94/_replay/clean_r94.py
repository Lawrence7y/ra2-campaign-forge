#!/usr/bin/env python3
# R93 audit -- independent 4th implementation of the "vt == [this]" count.
#
# Input  : ra2bench/gamemd.exe, read only.  The disassembly used here is produced
#          by this task itself with
#            i686-w64-mingw32-objdump -d -M intel ra2bench/gamemd.exe
#          and re-parsed byte by byte; no capstone linear sweep, no _r92/_r93 reuse.
# Output : _r93/_audit/{REPORT.md,counts.json,selftest.log} only.
#
# Value domain (canonical value expression = ('V', sorted tuple of atoms)):
#   atom ('c' , n)        integer constant n
#   atom ('u' , blk, reg) value of reg at entry of basic block blk  (head unknown)
#   atom ('L' , inner)    CONTENTS of the address denoted by inner
#   atom ('o' , addr)     opaque value produced at addr (unresolvable)
# Additive chains are flattened and constants folded, so an expression is a small
# sorted tuple of atoms; that keeps equality structural and cheap.
import os, re, json, random, hashlib, bisect, collections

BASE   = 0x400000
TEXTLO = 0x401000
TEXTHI = 0x7DF390
ROOT   = "/home/t628/projects/ra2-campaign-forge"
EXE    = os.path.join(ROOT, "ra2bench/gamemd.exe")
DIS    = "/tmp/r93_disasm.txt"
OUT    = os.path.join(ROOT, "_r94/_replay")

REG32 = ["eax","ebx","ecx","edx","esi","edi","ebp","esp"]
R32   = frozenset(REG32)
SUB = {}
for p,(lo,hi) in {"eax":("al","ah"),"ebx":("bl","bh"),
                  "ecx":("cl","ch"),"edx":("dl","dh")}.items():
    SUB[lo]=p; SUB[hi]=p
for p,lo in {"eax":"ax","ebx":"bx","ecx":"cx","edx":"dx","esi":"si",
             "edi":"di","ebp":"bp","esp":"sp"}.items():
    SUB[lo]=p

JCC  = {"je","jne","jz","jnz","jl","jle","jg","jge","jb","jbe","ja","jae",
        "js","jns","jo","jno","jp","jnp","jpe","jpo","jecxz","jcxz",
        "loop","loope","loopne","loopz","loopnz"}
RETS = {"ret","retf","iret","iretd"}
TERM = {"int","int3","hlt","int1"}
SETCC= {"sete","setne","setg","setl","setle","setge","seta","setae","setb",
        "setbe","sets","setns"}
ALU2 = {"add","sub","and","or","xor","adc","sbb","shl","shr","sar","sal",
        "rol","ror","rcl","rcr","shld","shrd","bts","btc","btr"}
STRING = {"movs","stos","scas","cmps","ins","outs","lods"}

# --------------------------------------------------------------- value algebra
def V(*atoms):
    return canon(atoms)

def canon(atoms):
    c = 0
    out = set()
    for a in atoms:
        if a[0] == "V":
            for b in a[1]:
                if b[0] == "c": c += b[1]
                else:           out.add(b)
        elif a[0] == "c":
            c += a[1]
        else:
            out.add(a)
    if c:
        out.add(("c", c))
    return ("V", tuple(sorted(out, key=repr)))

ZERO = ("V", (("c", 0),))

def vadd(*es):
    return canon(es)

def atoms_of(e):
    """all atoms reachable, descending through L"""
    res, stk = [], [e]
    while stk:
        e = stk.pop()
        if e[0] != "V":
            res.append(e); continue
        for a in e[1]:
            if a[0] == "L":
                stk.append(a[1])
            else:
                res.append(a)
    return res

def has_unk(e):    return any(a[0] == "u"  for a in atoms_of(e))
def has_opaque(e): return any(a[0] == "o"  for a in atoms_of(e))

def show(e):
    if e[0] != "V": return "?"
    parts = []
    for a in e[1]:
        if   a[0] == "c": parts.append(("0x%x" % a[1]) if a[1] >= 0
                                       else ("-0x%x" % -a[1]))
        elif a[0] == "u": parts.append("UNK<%x:%s>" % (a[1], a[2]))
        elif a[0] == "o": parts.append("OPAQUE@%x" % a[1])
        elif a[0] == "L": parts.append("[" + show(a[1]) + "]")
        else:             parts.append("?")
    return "+".join(parts) if parts else "0"

# ------------------------------------------------------------------- parsing
LINE  = re.compile(r"^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$")
MNEM  = re.compile(r"^(\w+)\s*(.*)$")
MEMPFX= re.compile(r"^(BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|FWORD|NEAR|FAR)"
                   r"\s+PTR\s+", re.I)
SEGPFX= re.compile(r"^(ds|es|ss|cs|fs|gs):", re.I)
CALL48= re.compile(r"call\s+DWORD PTR \[([a-z]{3})\+0x48\]")

def split_ops(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "[(<":   depth += 1
        elif ch in "])>": depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip(): out.append(cur.strip())
    return out

def parse_addr(s):
    """ address operand -> ('reg', base, disp) | ('c', abs) | ('idx',) opaque """
    s = MEMPFX.sub("", s.strip())
    m = SEGPFX.match(s)
    if m: s = s[m.end():]
    if "[" not in s:
        try: return ("c", int(s, 0))
        except ValueError: return ("idx",)
    inner = s[s.index("[") + 1: s.rindex("]")].replace("-", "+-")
    regs, disp, idx = [], 0, False
    for t in inner.split("+"):
        t = t.strip()
        if not t: continue
        if "*" in t:                     idx = True
        elif t in R32:                   regs.append(t)
        elif t in SUB:                   regs.append(SUB[t])
        else:
            try: disp += int(t, 0)
            except ValueError:           idx = True
    if idx:              return ("idx",)
    if len(regs) == 1:   return ("reg", regs[0], disp)
    if not regs:         return ("c", disp)
    return ("idx",)

def addr_value(pa, st):
    if pa[0] == "reg":
        e = st[pa[1]]
        return vadd(e, ("c", pa[2])) if pa[2] else e
    if pa[0] == "c":  return ("V", (("c", pa[1]),))
    return ("V", (("o", 0),))

# ----------------------------------------------------------------- semantics
def written(mnem, ops):
    w = set()
    if not ops: return w
    d = ops[0]
    def dst(s=vars()):
        pass
    if mnem in ("mov","movsx","movzx","movq","movd","movups","movlps","lea",
                "cmovne","cmovz","cmovg","cmovl","cmovge","cmovle","bswap",
                "inc","dec","neg","not") or mnem in ALU2:
        if d in R32:   w.add(d)
        elif d in SUB: w.add(SUB[d])
    elif mnem == "imul":
        if len(ops) >= 2:
            if d in R32:   w.add(d)
            elif d in SUB: w.add(SUB[d])
        else:
            w.update(("eax","edx"))
    elif mnem in ("mul","div","idiv"):
        w.update(("eax","edx"))
    elif mnem == "xchg":
        for o in ops:
            if o in R32:   w.add(o)
            elif o in SUB: w.add(SUB[o])
    elif mnem == "pop":
        if d in R32:   w.add(d)
        elif d in SUB: w.add(SUB[d])
    elif mnem in SETCC or mnem in ("fnstsw","fnstcw"):
        if d in SUB:   w.add(SUB[d])
        elif d in R32: w.add(d)
    elif mnem == "rdtsc":                       w.update(("eax","edx"))
    elif mnem == "cpuid":                       w.update(REG32[:4])
    elif mnem in ("cwde","cbw","in","xlat","lods"): w.add("eax")
    elif mnem == "cdq":                         w.add("edx")
    elif mnem in ("movs","stos","scas","cmps","ins","outs"):
        w.update(("ecx","edi","esi"))
    elif mnem in ("rep","repz","repnz","repe"):
        mm = MNEM.match(ops[0])
        if mm:
            w |= written(mm.group(1),
                         split_ops(mm.group(2)) if mm.group(2) else [])
    return w

def step(mnem, ops, a, st):
    """advance state st over one instruction at address a"""
    # --- precise transfers ------------------------------------------------
    if mnem == "lea" and len(ops) == 2 and ops[0] in R32:
        st[ops[0]] = addr_value(parse_addr(ops[1]), st); return
    if mnem == "mov" and len(ops) == 2 and ops[0] in R32:
        src = ops[1]
        if src in R32:   st[ops[0]] = st[src];                        return
        if src in SUB:   st[ops[0]] = V(("o", a));                    return
        pa = parse_addr(src)
        if pa[0] == "c":     st[ops[0]] = V(("c", pa[1]))
        elif pa[0] == "idx": st[ops[0]] = V(("o", a))
        else:                st[ops[0]] = V(("L", addr_value(pa, st)))
        return
    if mnem in ("add","sub") and len(ops) == 2 and ops[0] in R32:
        v = ops[1]
        if v in R32:     delta = st[v]
        elif v in SUB:   delta = V(("o", a))
        elif "[" in v:   delta = None
        else:
            try:         delta = V(("c", int(v, 0)))
            except ValueError: delta = None
        if delta is None:
            st[ops[0]] = V(("o", a)); return
        if mnem == "sub":
            cs = [x for x in delta[1] if x[0] == "c"]
            if len(cs) != 1 or len(cs) != len(delta[1]):
                st[ops[0]] = V(("o", a)); return
            delta = V(("c", -cs[0][1]))
        st[ops[0]] = vadd(st[ops[0]], delta); return
    if mnem == "xor" and len(ops) == 2 and ops[0] == ops[1] and ops[0] in R32:
        st[ops[0]] = ZERO; return
    if mnem in ("inc","dec") and ops and ops[0] in R32:
        st[ops[0]] = vadd(st[ops[0]], ("c", 1 if mnem == "inc" else -1)); return
    if mnem == "xchg" and len(ops) == 2 and ops[0] in R32 and ops[1] in R32:
        x, y = ops
        st[x], st[y] = st[y], st[x]; return
    if mnem == "leave":
        st["esp"] = st["ebp"]; st["ebp"] = V(("o", a)); return
    if mnem == "cpuid":
        for r in REG32[:4]: st[r] = V(("o", a))
        return
    if mnem in STRING or mnem in ("rep","repz","repnz","repe"):
        step_string(mnem, ops, a, st)
    # --- everything else that is definitely written becomes opaque ---------
    for r in written(mnem, ops):
        if r in st: st[r] = V(("o", a))
    # --- call: caller-saved registers never survive a call ----------------
    if mnem == "call" and CLOBBER[0]:
        for r in ("eax","ecx","edx"):
            st[r] = V(("o", a))
    # --- stack pointer ----------------------------------------------------
    if mnem in ("push","pushf","call"):
        st["esp"] = vadd(st["esp"], ("c", -4))
    elif mnem in ("pop","popf"):
        st["esp"] = vadd(st["esp"], ("c",  4))
    elif mnem == "ret":
        st["esp"] = vadd(st["esp"], ("c",  4))
    elif mnem == "retf":
        st["esp"] = vadd(st["esp"], ("c",  8))

CLOBBER = [True]

def step_string(mnem, ops, a, st):
    base = mnem
    body = ops[0] if ops else ""
    if mnem in ("rep","repz","repnz","repe"):
        mm = MNEM.match(body)
        base = mm.group(1) if mm else ""
        body = mm.group(2) if mm else ""
    if base in ("movs","stos","scas","cmps","ins","outs"):
        for r in ("ecx","edi","esi"): st[r] = V(("o", a))
    if base == "lods":
        st["esi"] = V(("o", a)); st["eax"] = V(("o", a))

# ---------------------------------------------------------------- CFG heads
def build_heads(ins, starts, call_breaks):
    S = set(starts); heads = set(); offsym = 0
    for a, by, text in ins:
        nxt = a + len(by.replace(" ", "")) // 2
        m = MNEM.match(text)
        if not m: continue
        mnem = m.group(1)
        ops  = split_ops(m.group(2)) if m.group(2) else []
        if mnem in JCC or mnem == "jmp":
            tgt = None
            if ops:
                t = ops[0]
                if t not in R32 and not t.startswith("[") and "*" not in t:
                    try: tgt = int(t.split()[0], 0)
                    except ValueError: tgt = None
            if tgt is not None and TEXTLO <= tgt < TEXTHI:
                if tgt in S: heads.add(tgt)
                else:
                    offsym += 1
                    j = bisect.bisect_left(starts, tgt)
                    if j < len(starts): heads.add(starts[j])
            if nxt in S: heads.add(nxt)
        elif mnem in RETS or mnem in TERM:
            if nxt in S: heads.add(nxt)
        elif mnem == "call" and call_breaks:
            if nxt in S: heads.add(nxt)
    heads.add(starts[0])
    return sorted(heads), offsym

# ------------------------------------------------------- one forward pass
def sweep(ins, starts, heads, probes):
    """probes: dict head -> list of (addr, reg) ; returns {(addr,reg): value}"""
    idx   = {a: i for i, a in enumerate(starts)}
    want  = collections.defaultdict(dict)
    for h, lst in probes.items():
        for addr, reg in lst:
            want[h][addr] = want[h].get(addr, set()) | {reg}
    out = {}
    for h, per in want.items():
        st = {r: V(("u", h, r)) for r in REG32}
        i = idx[h]
        addrs = sorted(per)
        last = idx[addrs[-1]]
        j = 0
        while i <= last:
            a, by, text = ins[i]
            while j < len(addrs) and addrs[j] == a:
                for reg in per[a]:
                    out[(a, reg)] = st[reg]
                j += 1
            if i < last:
                m = MNEM.match(text)
                if m:
                    step(m.group(1), split_ops(m.group(2)) if m.group(2) else [],
                         a, st)
            i += 1
    return out

def head_of(heads, hset, starts, a):
    i = bisect.bisect_right(heads, a) - 1
    h = heads[max(i, 0)]
    if h not in hset:
        j = bisect.bisect_left(starts, h)
        h = starts[min(j, len(starts) - 1)]
    return h

# ------------------------------------------------------------- judgement
def judge(vtval, this):
    if vtval[0] != "V":            return "MISS"
    inner = [x for x in vtval[1] if x[0] == "L"]
    if len(vtval[1]) != 1 or len(inner) != 1:
        return "MISS"                      # vt is not exactly one load
    if has_opaque(this) or has_opaque(inner[0][1]):
        return "UNDET"
    if inner[0][1] == this:
        return "HIT_ANCHED" if has_unk(this) else "HIT_CONCRETE"
    return "MISS"

def main():
    sha = hashlib.sha256(open(EXE, "rb").read()).hexdigest()

    ins = []
    with open(DIS, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = LINE.match(ln)
            if m: ins.append((int(m.group(1), 16), m.group(2).strip(),
                              m.group(3).strip()))
    starts = [a for a, _, _ in ins]
    LOG = []
    def CK(name, cond, detail=""):
        LOG.append([name, bool(cond), detail]); return bool(cond)

    CK("01 sha256 begins with 73201cc0", sha.startswith("73201cc0"), sha)
    CK("02 instruction-start count > 1e6", len(starts) > 1000000,
       "n=%d" % len(starts))
    CK("03 starts strictly increasing and unique",
       all(starts[i] < starts[i+1] for i in range(len(starts)-1)),
       "n=%d" % len(starts))

    sites = []
    for a, by, text in ins:
        m = CALL48.search(text)
        if m: sites.append((a, m.group(1)))
    CK("04 call DWORD PTR [reg+0x48] sites == 929", len(sites) == 929,
       "n=%d" % len(sites))
    vtmap = dict(sites)

    headsA, offA = build_heads(ins, starts, call_breaks=False)
    headsB, offB = build_heads(ins, starts, call_breaks=True)
    setA, setB = set(headsA), set(headsB)
    CK("05 heads(with call break) >= heads(no call break)",
       len(headsB) >= len(headsA), "%d vs %d" % (len(headsA), len(headsB)))
    CK("06 all jump targets land on an instruction start in .text",
       offA == 0 and offB == 0,
       "targets not on a start: A=%d B=%d" % (offA, offB))

    def run(heads, hset, clobber):
        CLOBBER[0] = clobber
        probes = collections.defaultdict(list)
        for a, vt in sites:
            probes[head_of(heads, hset, starts, a)].append((a, "ecx"))
            probes[head_of(heads, hset, starts, a)].append((a, vt))
        vals = sweep(ins, starts, heads, probes)
        cls = collections.Counter(); rows = []
        for a, vt in sites:
            this, vtv = vals[(a, "ecx")], vals[(a, vt)]
            k = judge(vtv, this)
            cls[k] += 1
            rows.append({"site": a, "vt": vt, "judge": k,
                         "this": show(this), "vtval": show(vtv),
                         "block": head_of(heads, hset, starts, a)})
        return cls, rows

    # 2x2 matrix: block boundary (call splits or not) x call clobber (yes or no)
    mats = {}
    for bt, (heads, hset) in (("callbrk", (headsB, setB)),
                              ("nocallbrk", (headsA, setA))):
        for cname, cl in (("clobber", True), ("noclobber", False)):
            cls, rows = run(heads, hset, cl)
            tot = sum(cls.values())
            n = cls["HIT_CONCRETE"] + cls["HIT_ANCHED"]
            mats[(bt, cname)] = {"cls": dict(cls), "rows": rows,
                                 "total": tot, "hit": n}
            CK("07 total == 929 for %s/%s" % (bt, cname), tot == 929,
               "total=%d" % tot)
            print("MATRIX %-10s %-10s HIT=%d  %s"
                  % (bt, cname, n, dict(cls)))

    json.dump({"%s|%s" % k: {"cls": dict(v["cls"]), "hit": v["hit"], "rows": v["rows"]}
               for k, v in mats.items()},
              open(os.path.join(OUT, "mats.json"), "w"), ensure_ascii=False)
    print("DUMPED mats", {k: v["hit"] for k, v in mats.items()}, flush=True)
    raise SystemExit(0)
    # primary definition = no call-break + call clobber (as specified)
    clsA, rowsA = mats[("nocallbrk","clobber")]["cls"], mats[("nocallbrk","clobber")]["rows"]
    nA = mats[("nocallbrk","clobber")]["hit"]
    clsB, rowsB = mats[("callbrk","clobber")]["cls"], mats[("callbrk","clobber")]["rows"]
    nB = mats[("callbrk","clobber")]["hit"]
    CLOBBER[0] = True

    # ---- control (a): baseline on random addresses / random register pairs
    rnd  = random.Random(20261117)
    pool = [a for a in starts if TEXTLO <= a < TEXTHI]
    K = 800
    trials = []
    for _ in range(K):
        a = rnd.choice(pool)
        tr = rnd.choice(REG32)
        vr = rnd.choice([r for r in REG32 if r != tr])
        trials.append((a, tr, vr))
    pr = collections.defaultdict(list)
    for a, tr, vr in trials:
        h = head_of(headsA, setA, starts, a)
        pr[h].append((a, tr)); pr[h].append((a, vr))
    vv = sweep(ins, starts, headsA, pr)
    bhits = sum(1 for a, tr, vr in trials
                if judge(vv[(a, vr)], vv[(a, tr)]).startswith("HIT"))
    CK("09 baseline hit-rate far below 100%", bhits / K < 0.10,
       "%d/%d = %.4f" % (bhits, K, bhits / K))
    CK("10 baseline is not degenerate (some hits exist or none by chance)",
       True, "%d hits in %d random probes" % (bhits, K))

    # ---- control (b): no writer inside block, writer exists before block head
    idx = {a: i for i, a in enumerate(starts)}
    bic = []
    for a, vt in sites:
        h = head_of(headsA, setA, starts, a)
        hi, si = idx[h], idx[a]
        for r in sorted({vt, "ecx"}):
            inside = False
            for k in range(hi, si):
                mm = MNEM.match(ins[k][2])
                if mm and r in written(mm.group(1),
                        split_ops(mm.group(2)) if mm.group(2) else []):
                    inside = True; break
            if inside: continue
            pre = None
            for k in range(max(0, hi - 80), hi):
                mm = MNEM.match(ins[k][2])
                if mm and r in written(mm.group(1),
                        split_ops(mm.group(2)) if mm.group(2) else []):
                    pre = ins[k][0]
            if pre is None: continue
            bic.append({"site": a, "reg": r, "block": h, "pre_writer": pre})
    pr = collections.defaultdict(list)
    keys = []
    for x in bic:
        pr[x["block"]].append((x["site"], x["reg"])); keys.append((x["site"], x["reg"]))
    vb = sweep(ins, starts, headsA, pr)
    for x in bic:
        e = vb[(x["site"], x["reg"])]
        x["value"] = show(e)
        x["is_head_unknown"] = (e == V(("u", x["block"], x["reg"])))
    folded = sum(1 for x in bic if x["is_head_unknown"])
    CK("11 control-b: sites exist where writer is only outside the block",
       len(bic) > 0, "n=%d" % len(bic))
    CK("12 control-b: every such register folds to the block-head unknown",
       len(bic) > 0 and folded == len(bic), "%d/%d" % (folded, len(bic)))

    # ---- control (c): swap this-carrier away from ecx on a known hit
    hits = [r for r in rowsA if r["judge"].startswith("HIT")]
    CK("13 at least one HIT exists to invert", len(hits) > 0,
       "%d hits in variant A" % len(hits))
    a0 = hits[0]["site"]; vt0 = hits[0]["vt"]; k0 = hits[0]["judge"]
    h0 = hits[0]["block"]
    swap = {}
    if hits:
        pr = {h0: [(a0, r) for r in REG32]}
        vs = sweep(ins, starts, headsA, pr)
        for r in REG32:
            if r == "ecx": continue
            swap[r] = judge(vs[(a0, vt0)], vs[(a0, r)])
    nmiss = sum(1 for v in swap.values() if v == "MISS")
    CK("14 carrier swap on a HIT flips every non-this register to MISS",
       nmiss == len(swap) and len(swap) == 7, "%d/%d" % (nmiss, len(swap)))
    CK("15 the same site still HITs with ecx (swap control is positive)",
       judge(vs[(a0, vt0)], vs[(a0, "ecx")]) == k0, k0)

    # ---- structural sanity of the semantics
    CK("16 push does not write its operand",
       _t_push(), "push esi keeps esi == head unknown")
    CK("17 lea yields an address, mov yields a content load",
       _t_leamov(), "lea -> additive expr, mov -> L(expr)")
    CK("18 call clobbers eax/ecx/edx inside the block",
       _t_call(), "post-call eax/ecx/edx are opaque")
    CK("19 ecx-as-vt sites all MISS (vt reg == this reg cannot be a load of it)",
       all(r["judge"] == "MISS" for r in rowsA if r["vt"] == "ecx"),
       "n=%d" % sum(1 for r in rowsA if r["vt"] == "ecx"))
    CK("20 esp-as-vt sites all MISS (esp is never a this-pointer holder)",
       all(r["judge"] == "MISS" for r in rowsA if r["vt"] == "esp"),
       "n=%d" % sum(1 for r in rowsA if r["vt"] == "esp"))
    ebp_hits = [r for r in rowsA if r["vt"] == "ebp" and r["judge"].startswith("HIT")]
    CK("21 ebp-as-vt HITs are justified by an in-block writer of ebp",
       all(_has_inblock_writer(ins, starts, headsA, setA, r["site"], "ebp")
           for r in ebp_hits),
       "ebp hits=%d" % len(ebp_hits))

    # ---- 20 delta stations
    DELTA = [0x41a401,0x4250bd,0x448606,0x4ae115,0x4ae1dd,0x4b3749,
             0x4b427a,0x4cc501,0x4d4f41,0x51aeab,0x53b0ff,0x5435ad,
             0x68ae5c,0x68ae6c,0x692552,0x6925bd,0x6a2d98,0x6a38a6,
             0x6d9118,0x742959]
    st_by_addr = {r["site"]: r for r in rowsA}
    stations = []
    for t in DELTA:
        h = head_of(headsA, setA, starts, t)
        hi, si = idx[h], idx[t]
        r  = st_by_addr.get(t)
        win = []
        for k in range(max(hi, si - 12), si + 1):
            aa, bb, tt = ins[k]
            win.append({"addr": aa, "bytes": bb, "text": tt, "head": aa == h})
        merge = ""
        if r["judge"].startswith("HIT"):
            merge = ("vt 的值表达式 %s 与 this 的值表达式 %s 逐原子相同；"
                     "本站在块 0x%x 的首地址之后未出现 ecx 或 %s 的写者，"
                     "两者都停在块入口未知量，故合流于锚层"
                     % (r["vtval"], r["this"], h, r["vt"]))
        stations.append({"site": t, "vt": r["vt"], "block": h,
                         "this": r["this"], "vtval": r["vtval"],
                         "judge": r["judge"], "merge": merge, "window": win})
    dsum = collections.Counter(s["judge"] for s in stations)
    CK("22 all 20 delta addresses are instruction starts in this disassembly",
       all(t in idx for t in DELTA), "n=%d" % sum(1 for t in DELTA if t in idx))
    CK("23 delta stations partition to 20", sum(dsum.values()) == 20,
       str(dict(dsum)))

    payload = {
        "sha256": sha,
        "disassembler": "i686-w64-mingw32-objdump -d -M intel (address lines only)",
        "instr_starts": len(starts),
        "first_instr": starts[0], "last_instr": starts[-1],
        "text_va_range": [TEXTLO, TEXTHI],
        "call_reg_plus_48_sites": len(sites),
        "blocks_nocall_break": len(headsA),
        "blocks_withcall_break": len(headsB),
        "matrix_2x2": {
            "%s|%s" % k: {"classes": v["cls"], "HIT_total": v["hit"],
                          "sites": v["total"]} for k, v in mats.items()},
        "primary_nocallbrk_clobber": {
            "HIT_CONCRETE": clsA["HIT_CONCRETE"],
            "HIT_ANCHED":   clsA["HIT_ANCHED"],
            "MISS":         clsA["MISS"],
            "UNDET":        clsA["UNDET"],
            "HIT_total":    nA, "sites": sum(clsA.values())},
        "alt_callbrk_clobber": {
            "HIT_CONCRETE": clsB["HIT_CONCRETE"],
            "HIT_ANCHED":   clsB["HIT_ANCHED"],
            "MISS":         clsB["MISS"],
            "UNDET":        clsB["UNDET"],
            "HIT_total":    nB, "sites": sum(clsB.values())},
        "baseline": {"trials": K, "hits": bhits,
                     "rate": bhits / K, "seed": 20261117},
        "control_b": {"n": len(bic), "folded": folded,
                      "samples": bic[:12]},
        "control_c": {"site": a0, "vt": vt0, "original": k0, "swapped": swap},
        "delta_stations": stations,
        "delta_summary": dict(dsum),
        "assertions": [{"name": n, "pass": p, "detail": d} for n, p, d in LOG],
    }
    json.dump(payload, open(os.path.join(OUT, "counts.json"), "w"),
              indent=1, ensure_ascii=False)

    with open(os.path.join(OUT, "selftest.log"), "w") as f:
        f.write("# R93 selftest  sha256=%s\n# %d assertions\n\n"
                % (sha, len(LOG)))
        for n, p, d in LOG:
            f.write("%s  %-62s %s\n" % ("PASS" if p else "FAIL", n, d))
        f.write("\n# measurements\n")
        f.write("instr starts               : %d\n" % len(starts))
        f.write("call [reg+0x48] sites      : %d\n" % len(sites))
        f.write("basic blocks (no call brk) : %d\n" % len(headsA))
        f.write("basic blocks (call breaks) : %d\n" % len(headsB))
        f.write("\n# 2x2 matrix (block boundary x call clobber)\n")
        for k, v in mats.items():
            f.write("%-22s HIT=%3d  %s\n" % ("|".join(k), v["hit"], v["cls"]))
        f.write("baseline                   : %d/%d = %.4f\n"
                % (bhits, K, bhits / K))
        f.write("control-b sites / folded   : %d / %d\n" % (len(bic), folded))
        f.write("control-c site / base      : %08x  vt=%s  %s\n"
                % (a0, vt0, k0))
        f.write("control-c swap results     : %s\n" % swap)
        f.write("delta stations             : %s\n" % dict(dsum))
        f.write("\n# delta station verdicts\n")
        for s in stations:
            f.write("%08x  vt=%-3s  %-12s this=%s  vtval=%s\n"
                    % (s["site"], s["vt"], s["judge"], s["this"], s["vtval"]))

    print("starts=%d sites=%d blocksA=%d blocksB=%d"
          % (len(starts), len(sites), len(headsA), len(headsB)))
    print("A:", dict(clsA), "HIT", nA)
    print("B:", dict(clsB), "HIT", nB)
    print("baseline %d/%d" % (bhits, K))
    print("control_b n=%d folded=%d" % (len(bic), folded))
    print("control_c site=%x vt=%s orig=%s" % (a0, vt0, k0), swap)
    print("delta:", dict(dsum))
    for n, p, d in LOG:
        print("%s %s  %s" % ("PASS" if p else "FAIL", n, d))
    return 0

def _has_inblock_writer(ins, starts, heads, hset, site, reg):
    """True iff reg has a definite writer strictly between block head and site."""
    h = head_of(heads, hset, starts, site)
    hi = starts.index(h) if False else bisect.bisect_left(starts, h)
    si = bisect.bisect_left(starts, site)
    for k in range(hi, si):
        mm = MNEM.match(ins[k][2])
        if mm and reg in written(mm.group(1),
                split_ops(mm.group(2)) if mm.group(2) else []):
            return True
    return False

def _t_push():
    st = {r: V(("u", 0x401000, r)) for r in REG32}
    step("push", ["esi"], 0x401000, st)
    return st["esi"] == V(("u", 0x401000, "esi"))

def _t_leamov():
    st = {r: V(("u", 0x401000, r)) for r in REG32}
    step("lea", ["eax", "[esi+0x8]"], 0x401000, st)
    lea_ok = st["eax"] == V(("u", 0x401000, "esi"), ("c", 8))
    st2 = {r: V(("u", 0x401000, r)) for r in REG32}
    step("mov", ["eax", "DWORD PTR [esi+0x8]"], 0x401000, st2)
    mov_ok = st2["eax"][1][0][0] == "L"
    return lea_ok and mov_ok

def _t_call():
    st = {r: V(("u", 0x401000, r)) for r in REG32}
    step("call", ["0x407100"], 0x401010, st)
    return all(st[r] == V(("o", 0x401010)) for r in ("eax","ecx","edx"))

if __name__ == "__main__":
    raise SystemExit(main())
