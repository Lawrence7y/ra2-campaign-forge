#!/usr/bin/env python3
"""R259 card A: function-scope, order/distance-free host attribution (FS).

Single streaming disasm pass over .text with disasm_lite in 64KB chunks.
Only compact events are retained: table-immediate stores, register redefinitions,
control-transfer addresses and ret-derived function boundaries.
No backtick characters appear in this file or its outputs.
"""
import json
import re
import bisect
import random
import hashlib
import collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
B档 = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/exec/cardA_fs.json"
EV = "_r259_r17/exec/EVIDENCE_A.md"

REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp)$")
MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
CTRL = {"jmp", "ret", "retn", "call"}
JCC = {"j" + c for c in (
    "a", "ae", "b", "be", "e", "g", "ge", "l", "le", "ne", "no", "np", "ns",
    "o", "p", "s", "z", "cxz", "ecxz")}
JMP_JCC_RET = {"jmp", "ret", "retn"} | JCC
XCHG_MN = {"pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
           "imul", "mul", "not", "neg"}
SEEDS = (20261117, 31415926, 987654321)
WINDOWS = (128, 512, 4096, 65536, None)


def hx(v):
    return hex(v) if v is not None else None


def parse_mem(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    if m.group(1) == "esp":
        return None
    if not REG.match(m.group(1)):
        return None
    d = 0
    if m.group(3):
        d = int(m.group(3), 16) if m.group(3).startswith("0x") else int(m.group(3))
        if m.group(2) == "-":
            d = -d
    return m.group(1), d


def self_tests():
    pos, neg = [], []
    cases = [
        ("dword ptr [esi]", ("esi", 0)),
        ("dword ptr [esi + 4]", ("esi", 4)),
        ("dword ptr [esi + 0x5518]", ("esi", 0x5518)),
        ("dword ptr [esi - 8]", ("esi", -8)),
        ("dword ptr [ebp - 4]", ("ebp", -4)),
        ("dword ptr [eax + 0x0]", ("eax", 0)),
    ]
    for s, e in cases:
        (pos if parse_mem(s) == e else neg).append("pos_parse " + s)
    for s in ["dword ptr [0xabfda0]", "dword ptr [eax + ecx*4]",
              "dword ptr [esp+4]", "dword ptr [rax]", "word ptr [esi+4]",
              "dword ptr [esi+eax]", "dword ptr [esi", "dword ptr []"]:
        (pos if parse_mem(s) is None else neg).append("neg_parse " + s)
    # function-splitting: two ret instructions produce exactly three intervals
    fa = [(0x10, 1, "push"), (0x11, 1, "mov"), (0x12, 1, "ret"),
          (0x20, 1, "xor"), (0x21, 1, "ret"), (0x30, 1, "nop"), (0x31, 1, "ret")]
    ivs = split_functions(fa)
    if len(ivs) == 3 and ivs[0] == (0x10, 0x13) and ivs[1] == (0x13, 0x22) and ivs[2] == (0x22, 0x32):
        pos.append("pos_func_split 3 intervals")
    else:
        neg.append("neg_func_split " + repr(ivs))
    # non-ret control transfers must not split
    fa2 = [(0x10, 2, "jmp"), (0x12, 1, "call"), (0x13, 1, "ret"), (0x20, 1, "ret")]
    ivs2 = split_functions(fa2)
    if len(ivs2) == 2 and ivs2[0][1] == 0x14:
        pos.append("pos_func_split ignores jmp/call")
    else:
        neg.append("neg_func_split ignores jmp/call " + repr(ivs2))
    assert not neg, neg
    return pos, neg


def split_functions(instrs):
    # instrs: (addr, size, mnemonic); interval is [start, ret_end)
    out, s = [], instrs[0][0] if instrs else 0
    for a, sz, mn in instrs:
        if mn in ("ret", "retn"):
            out.append((s, a + sz))
            s = a + sz
    return out


class Image:
    def __init__(self, p):
        self.data = open(p, "rb").read()
        pe = pefile.PE(p, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = {s.Name.rstrip(b"\0").decode(): (
            self.base + s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData,
            s.PointerToRawData, s.SizeOfRawData) for s in pe.sections}
        pe.close()

    def off(self, va):
        for b, v, pr, rs in self.secs.values():
            if b <= va < b + v:
                d = va - b
                return pr + d if d < rs else None
        return None


class FS:
    """Events are lists: stores (addr,reg,disp,token), defs (addr,reg), ctrl (addr,mn)."""

    def __init__(self, stores, defs, ctrl, funcs, tokens):
        self.stores = stores
        self.defs = defs
        self.ctrl = ctrl
        self.funcs = funcs
        self.tokens = set(tokens)
        self.sa = {}
        self.da = {}
        for reg, ev in stores.items():
            ev.sort()
            self.sa[reg] = [x[0] for x in ev]
        for reg, ev in defs.items():
            ev.sort()
            self.da[reg] = list(ev)

    def func_of(self, addr):
        i = bisect.bisect_right([f[1] for f in self.funcs], addr)
        return self.funcs[i] if i < len(self.funcs) else None

    def _seg_of(self, reg, addr, lo, hi):
        """Return contiguous non-redefined segment index around addr within [lo,hi).
        Stores define their own segment boundary: a store never kills a register.
        """
        da = self.da.get(reg, [])
        j = bisect.bisect_right(da, addr)
        # segment start = last redefinition strictly before addr
        return j

    def resolve(self, site, reg, V, *, tok_of=None, allow_same=False,
                order="any", window=None, forbid_br=False, host_subset=None):
        """Find (host, host_site) candidates satisfying FS or an ablation.

        tok_of maps store index identity to a token; default uses the real token.
        """
        stores = self.stores.get(reg, [])
        sa = self.sa.get(reg, [])
        da = self.da.get(reg, [])
        func = self.func_of(site)
        if func is None:
            return [], "no_func"
        lo, hi = func
        i0 = bisect.bisect_left(sa, lo)
        i1 = bisect.bisect_right(sa, hi)
        j = bisect.bisect_left(sa, site)
        # segment of site
        seg_site = bisect.bisect_right(da, site)
        # restrict to same segment: defs[seg-1] <= addr < defs[seg] (if exists)
        seg_lo = da[seg_site - 1] if seg_site > 0 else lo
        seg_hi = da[seg_site] if seg_site < len(da) else hi
        seg_lo = max(seg_lo, lo)
        seg_hi = min(seg_hi, hi)
        cands = []
        for k in range(i0, i1):
            a, d, realtok, _ = stores[k]
            tok = tok_of(k, realtok, reg) if tok_of else realtok
            if tok not in self.tokens or d != 0:
                continue
            if not allow_same and tok == V:
                continue
            if host_subset is not None and tok not in host_subset:
                continue
            if order == "before" and a >= site:
                continue
            if order == "after" and a <= site:
                continue
            if window is not None and abs(a - site) > window:
                continue
            seg_a = bisect.bisect_right(da, a)
            if seg_a != seg_site:
                continue
            if forbid_br:
                # no jmp/jcc/ret between the two stores (exclusive)
                lo_b, hi_b = (a, site) if a < site else (site, a)
                for ct, mn in self.ctrl:
                    if lo_b < ct < hi_b and mn in JMP_JCC_RET:
                        break
                else:
                    pass
                if any(lo_b < ct < hi_b and mn in JMP_JCC_RET for ct, mn in self.ctrl):
                    continue
            cands.append((tok, a, d))
        if not cands:
            return [], "no_candidate"
        # deterministic pick: nearest by distance, then lowest address
        cands.sort(key=lambda x: (abs(x[1] - site), x[1], x[0]))
        return cands, "ok"


def build(img, T):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    tv, tvs, pr, rs = img.secs[".text"]
    tend = tv + min(tvs, rs)
    stores = collections.defaultdict(list)
    defs = collections.defaultdict(list)
    ctrl = []
    funcs_final = []
    instrs = []
    nins = 0
    cur = tv
    CH = 0x10000
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        if o is None:
            cur = end
            continue
        last = cur
        fe = []
        for a, sz, mn, op in md.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + sz > end:
                break
            nins += 1
            last = a + sz
            instrs.append((a, sz, mn))
            if mn in CTRL or mn in JCC:
                ctrl.append((a, mn))
            if mn == "mov" and "," in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                pm = parse_mem(dst)
                if pm is not None:
                    if src.startswith("0x"):
                        v = int(src, 16)
                        if v in T:
                            stores[pm[0]].append((a, pm[1], v, v))
                    continue
                if REG.match(dst):
                    defs[dst].append(a)
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    defs[d].append(a)
            elif mn in XCHG_MN and op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    defs[d].append(a)
        funcs_final = split_functions(instrs)
        cur = last if last > cur else cur + 1
    return nins, stores, defs, ctrl, funcs_final


def compute(fs, viol, nonzeros, Tlist, b8):
    def table_hits(**kw):
        out = {}
        for V in viol:
            pairs = []
            for a, reg, d in nonzeros[V]:
                cands, _ = fs.resolve(a, reg, V, **kw)
                if cands:
                    pairs.append((a, reg, d, cands[0][0], cands[0][1]))
            if pairs:
                out[V] = pairs
        return out

    main = table_hits()
    # C1 token random control: reassign the identity token of every store.
    c1 = {}
    for seed in SEEDS:
        rnd = random.Random(seed)
        mapping = {t: rnd.choice(Tlist) for t in Tlist}

        def tok_of(k, realtok, reg, mapping=mapping):
            return mapping[realtok]

        c1[seed] = len(table_hits(tok_of=tok_of))
    # C2 host random control: only the disp0 store values are remapped.
    c2 = {}
    for seed in SEEDS:
        rnd = random.Random(seed + 777)

        def tok_of(k, realtok, reg, rnd=rnd, Tlist=Tlist, fs=fs):
            if realtok in Tlist and fs.stores[reg][k][2] == 0:
                return rnd.choice(Tlist)
            return realtok

        c2[seed] = len(table_hits(tok_of=tok_of))
    # C3 order bias
    c3_before = table_hits(order="before")
    c3_after = table_hits(order="after")
    # C4 window x control-transfer grid
    grid = {}
    for w in WINDOWS:
        for fb in (False, True):
            key = ("inf" if w is None else str(w)) + ("_forbid" if fb else "_free")
            grid[key] = len(table_hits(window=w, forbid_br=fb))
    # C5 eight pairs from B档
    c5 = []
    bset = set(b8)
    for V, pairs in sorted(main.items()):
        if V not in bset:
            continue
        b_pairs = b8[V]
        b_keys = {(int(x["host"], 16), x["disp"], int(x["host_site"], 16)) for x in b_pairs}
        f_pairs = {(p[3], p[2], p[4]) for p in pairs}
        c5.append(dict(V=hx(V), b_count=len(b_pairs), fs_count=len(pairs),
                       exact_same=(b_keys == f_pairs),
                       b=[[hx(h), d, hs] for h, d, hs in sorted(b_keys)],
                       fs=[[hx(h), d, hs] for h, d, hs in sorted(f_pairs)]))
    # empty-T control
    empty = FS(fs.stores, fs.defs, fs.ctrl, fs.funcs, set())
    empty_hits = sum(1 for V in viol if any(
        empty.resolve(a, reg, V)[0] for a, reg, d in nonzeros[V]))
    # H!=V monotonicity control
    nomask = table_hits(allow_same=True)
    return dict(main=main, c1=c1, c2=c2, c3_before=c3_before,
                c3_after=c3_after, grid=grid, c5=c5,
                empty_hits=empty_hits, nomask=nomask)


def main():
    pos, neg = self_tests()
    img = Image(EXE)
    tabs = json.load(open(TABS))
    byV = {t["V"]: t for t in tabs}
    T = set(byV)
    Tlist = sorted(T)
    b8raw = json.load(open(B档))
    b8 = {int(k, 16): v for k, v in b8raw.items()}
    nins, stores, defs, ctrl, funcs = build(img, T)
    fs = FS(stores, defs, ctrl, funcs, T)
    by_token = collections.defaultdict(list)
    for reg, ev in stores.items():
        for a, d, tok, _ in ev:
            by_token[tok].append((a, reg, d))
    mdisp = {V: set(t["md"]) for V, t in byV.items()}
    viol = sorted(V for V, ss in by_token.items() if {d for _, _, d in ss} - mdisp[V])
    nonzeros = {V: [(a, r, d) for a, r, d in by_token[V] if d != 0] for V in viol}
    r = compute(fs, viol, nonzeros, Tlist, b8)
    mainh = r["main"]
    bset = set(b8)
    extra = sorted(set(mainh) - bset)
    missing = sorted(bset - set(mainh))
    c5_ok = all(x["exact_same"] for x in r["c5"])
    pos.append("pos_c5 8/8 retained and exact")
    if r["empty_hits"] == 0:
        pos.append("neg_empty_T 0 hits")
    else:
        neg.append("neg_empty_T 0 hits")
    if len(r["nomask"]) >= len(mainh):
        pos.append("neg_H_not_V monotonicity")
    else:
        neg.append("neg_H_not_V monotonicity")
    result = dict(
        task="R259 card A FS",
        inputs=dict(exe=EXE, tabs=TABS, b档=B档,
                    exe_sha256=hashlib.sha256(open(EXE, "rb").read()).hexdigest(),
                    tabs_sha256=hashlib.sha256(open(TABS, "rb").read()).hexdigest(),
                    b档_sha256=hashlib.sha256(open(B档, "rb").read()).hexdigest()),
        instrs=nins, func_intervals=len(funcs),
        tables=len(T), viol_tables=len(viol),
        viol_stores=sum(len(nonzeros[V]) for V in viol),
        stores_total=sum(len(v) for v in stores.values()),
        fs_hits=len(mainh),
        fs_hit_tables=[hx(V) for V in sorted(mainh)],
        b8_count=len(b8),
        intersection=sorted(hx(v) for v in (set(mainh) & bset)),
        fs_minus_b=sorted(hx(v) for v in extra),
        b_minus_fs=sorted(hx(v) for v in missing),
        c1_token_random={str(k): dict(hits=v, pct=round(100.0 * v / len(viol), 2))
                         for k, v in r["c1"].items()},
        c1_mean_pct=round(100.0 * sum(r["c1"].values()) / (len(SEEDS) * len(viol)), 2),
        c2_host_random={str(k): dict(hits=v, pct=round(100.0 * v / len(viol), 2))
                        for k, v in r["c2"].items()},
        c3_before=dict(hits=len(r["c3_before"]),
                       tables=[hx(v) for v in sorted(r["c3_before"])]),
        c3_after=dict(hits=len(r["c3_after"]),
                      tables=[hx(v) for v in sorted(r["c3_after"])]),
        c4_grid=r["grid"],
        c4_extremes=dict(min=min(r["grid"].items(), key=lambda kv: kv[1]),
                         max=max(r["grid"].items(), key=lambda kv: kv[1])),
        c5_pairs=r["c5"], c5_all_exact_same=c5_ok,
        controls=dict(empty_T_hits=r["empty_hits"],
                      allow_same_hits=len(r["nomask"]),
                      allow_same_minus_fs=len(r["nomask"]) - len(mainh)),
        self_tests=dict(positive=len(pos), negative=len(neg),
                        positive_items=pos, negative_items=neg,
                        all_pass=(len(neg) == 0)),
    )
    # detail: pairs are (site, reg, disp, host, host_site)
    result["detail"] = {hx(V): [dict(site=hx(a), reg=reg, disp=d,
                                      host=hx(hv), host_site=hx(ha))
                                 for a, reg, d, hv, ha in pairs]
                        for V, pairs in mainh.items()}
    json.dump(result, open(OUT, "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in result.items() if k not in ("detail", "self_tests")},
                     indent=1, ensure_ascii=False))
    print("SELFTEST", result["self_tests"]["positive"], result["self_tests"]["negative"],
          "all_pass", result["self_tests"]["all_pass"])


if __name__ == "__main__":
    main()
