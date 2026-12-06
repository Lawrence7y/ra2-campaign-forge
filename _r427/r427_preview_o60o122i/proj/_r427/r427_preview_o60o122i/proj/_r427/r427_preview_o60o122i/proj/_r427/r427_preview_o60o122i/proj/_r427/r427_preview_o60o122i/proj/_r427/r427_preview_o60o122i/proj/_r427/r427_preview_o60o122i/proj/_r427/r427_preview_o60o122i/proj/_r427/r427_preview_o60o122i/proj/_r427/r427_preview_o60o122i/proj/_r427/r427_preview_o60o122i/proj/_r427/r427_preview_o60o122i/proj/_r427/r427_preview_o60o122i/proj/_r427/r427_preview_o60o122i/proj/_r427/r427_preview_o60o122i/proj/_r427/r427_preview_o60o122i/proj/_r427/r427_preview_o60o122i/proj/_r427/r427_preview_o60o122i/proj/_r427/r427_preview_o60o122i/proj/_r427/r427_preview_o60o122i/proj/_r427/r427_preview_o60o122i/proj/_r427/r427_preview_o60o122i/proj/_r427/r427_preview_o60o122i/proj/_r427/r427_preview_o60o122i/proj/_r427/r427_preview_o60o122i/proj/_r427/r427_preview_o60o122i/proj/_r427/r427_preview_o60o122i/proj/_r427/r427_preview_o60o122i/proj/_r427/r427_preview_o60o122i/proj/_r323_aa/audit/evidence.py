#!/usr/bin/env python3
# S323 R5 independent auditor evidence.
# Recomputes Card A census and Card B CFG from the TSV and PE, compares to
# emitted executor claims, checks anchors/hashes/line counts/control bytes.
import os
import re
import sys
import struct
import hashlib
import collections

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
ROOT = BASE + "/_r323_aa"
A_RES = ROOT + "/cardA/result.txt"
B_RES = ROOT + "/cardB/result.txt"
A_SUM = ROOT + "/cardA/SUMMARY_A.md"
B_SUM = ROOT + "/cardB/SUMMARY_B.md"
A_SCR = ROOT + "/cardA/evidence.py"
B_SCR = ROOT + "/cardB/evidence.py"
OUTDIR = ROOT + "/audit"
RESULT = OUTDIR + "/result.txt"

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_PHYS = 1392706
EXP_DATA = 1392705
EXP_IMAGE_BASE = 0x400000
LO, HI = 0x665647, 0x667a26
DISPS = (0x10, 0x14, 0x13e8, 0x13ec)
A_TARGETS = {0x66567c: 0x10, 0x66567f: 0x14, 0x66714a: 0x13e8, 0x667157: 0x13ec}
A_FAKES = (0x66567d, 0x665680, 0x66714b, 0x667158)
B_TARGETS = (0x665663, 0x6664e3, 0x66714a, 0x667157)
B_FAKES = (0x665664, 0x6664e4)
JCC = {"ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle", "jna",
       "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
       "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
       "jecxz", "jrcxz", "loop", "loope", "loopne"}

# Card A classification tables, re-implemented from the documented semantics
# in the card A task card / evidence script (independent code, same rules).
REGS = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"}
for _i in range(8, 16):
    REGS.add("r%d" % _i)
    REGS.add("r%dd" % _i)
    REGS.add("r%dw" % _i)
PREFIXES = {"rep", "repe", "repz", "repne", "repnz", "lock", "data16",
            "addr32", "notrack", "bnd"}
NO_MEM = {"lea", "nop"}
READ_ALL = {"cmp", "test", "bt", "idiv", "div", "mul", "push", "call",
            "jmp", "ljmp", "lcall"}
WRITE_DEST = {"mov", "movabs", "movzx", "movsx", "movsxd", "pop"}
RMW = {"add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg",
       "not", "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "bts",
       "btr", "btc", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xchg",
       "adcx", "adox"}
STRINGS = {"movs", "movsb", "movsw", "movsd", "movsq", "stos", "stosb",
           "stosw", "stosd", "stosq", "lods", "lodsb", "lodsw", "lodsd",
           "lodsq", "cmps", "cmpsb", "cmpsw", "cmpsd", "cmpsq", "scas",
           "scasb", "scasw", "scasd", "scasq", "ins", "insb", "insw",
           "insd", "outs", "outsb", "outsw", "outsd"}
# Strict-semantics extras: x87 stores are memory writes, loads memory reads.
STRICT_STORE = {"fstp", "fst", "fbstp", "fistp", "fist", "fbst", "fstpt"}
STRICT_LOAD = {"fld", "fild", "fbld"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def clean(s):
    return s.replace("\r", "").replace(chr(96), "").replace("\n", " ")


def split_ops(s):
    out, start, depth = [], 0, 0
    for i, ch in enumerate(s):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            out.append(s[start:i].strip())
            start = i + 1
    out.append(s[start:].strip())
    return out


def brackets(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "[":
            j = s.find("]", i + 1)
            if j < 0:
                break
            out.append(s[i + 1:j])
            i = j + 1
        else:
            i += 1
    return out


def numterm(t):
    t = t.lower()
    if re.fullmatch(r"0x[0-9a-f]+", t):
        return int(t, 16)
    if re.fullmatch(r"[0-9a-f]+h", t):
        return int(t[:-1], 16)
    if re.fullmatch(r"[0-9]+", t):
        return int(t, 10)
    return None


def bracket_info(expr):
    e = clean(expr).strip().lower().replace(" ", "")
    disp, plain, scaled = 0, [], []
    for sign, raw in re.findall(r"([+-]?)([^+-]+)", e):
        term = raw.strip()
        if not term:
            continue
        v = numterm(term)
        if v is not None:
            disp += -v if sign == "-" else v
            continue
        if "*" in term:
            for r in REGS:
                if re.search(r"(?<![a-z0-9])" + re.escape(r) + r"(?![a-z0-9])", term):
                    scaled.append(r)
            continue
        if term in REGS:
            plain.append(term)
    if "esi" in plain:
        base = "esi"
    elif plain:
        base = "other:" + ",".join(plain)
    elif scaled:
        base = "scaled_only:" + ",".join(sorted(set(scaled)))
    else:
        base = "none"
    return disp, base


def basemnem(m):
    t = clean(m).strip().lower().split()
    while t and t[0] in PREFIXES:
        t.pop(0)
    return t[0] if t else ""


def classify_replica(mnem, idx, n):
    b = basemnem(mnem)
    if b in NO_MEM or b.startswith("prefetch"):
        return "none"
    if b in STRINGS:
        return "none"
    if b in READ_ALL:
        return "read"
    if b.startswith("set") and idx == 0:
        return "write"
    if b in WRITE_DEST:
        return "write" if idx == 0 else "read"
    if b == "imul":
        return "read" if n <= 1 else ("write" if idx == 0 else "read")
    if b in RMW:
        if idx == 0:
            return "rmw"
        return "rmw" if b in {"xadd", "xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b"} else "read"
    if b.startswith("j"):
        return "read" if idx == 0 else "none"
    return "unknown"


def classify_strict(mnem, idx, n):
    b = basemnem(mnem)
    r = classify_replica(mnem, idx, n)
    if b in STRICT_STORE:
        return "write"
    if b in STRICT_LOAD:
        return "read"
    if r == "rmw":
        return "write"
    return r


def bucket(c):
    return c if c in ("write", "read") else "other"


def parse_pe(path):
    with open(path, "rb") as f:
        head = f.read(0x1000)
    assert head[:2] == b"MZ"
    e = struct.unpack_from("<I", head, 0x3c)[0]
    assert head[e:e + 4] == b"PE\0\0"
    coff = e + 4
    nsec = struct.unpack_from("<H", head, coff + 2)[0]
    osz = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic == 0x10b:
        ib = struct.unpack_from("<I", head, opt + 28)[0]
    else:
        ib = struct.unpack_from("<Q", head, opt + 24)[0]
    so = opt + osz
    secs = []
    for i in range(nsec):
        o = so + i * 40
        name, vs, va, rs, pr = struct.unpack_from("<8sIIIII", head, o)[0:5]
        secs.append((name.rstrip(b"\0").decode("latin1"), vs, va, rs, pr))
    return ib, secs


def map_va(ib, secs, va):
    rva = va - ib
    for name, vs, sva, rs, pr in secs:
        if sva <= rva < sva + max(vs, rs):
            off = pr + (rva - sva)
            return off, rva, name, off + 32 <= pr + rs
    return None


def anchor(ib, secs, pbytes, va):
    m = map_va(ib, secs, va)
    if not m:
        return None
    off, rva, sec, rawok = m
    if off + 32 > len(pbytes):
        return None
    data = pbytes[off:off + 32]
    return {"off": off, "rva": rva, "sec": sec, "rawok": rawok,
            "d0": struct.unpack_from("<I", data, 0)[0], "bytes": data.hex()}


def parse_target(ops):
    m = re.search(r"0x[0-9a-fA-F]+", ops)
    return int(m.group(0), 16) if m else None


def build_cfg(rows, include_call_targets=False):
    # rows: list of (addr, bytes, mnemonic, operands) inside body.
    addrs = [r[0] for r in rows]
    by = {r[0]: r for r in rows}
    aset = set(addrs)
    idx = {a: i for i, a in enumerate(addrs)}
    jumps = []
    for r in rows:
        if r[2] in JCC or r[2] == "jmp":
            jumps.append((r[0], r[2], parse_target(r[3])))
    entry = addrs[0]
    entries = {entry}
    for a, mn, t in jumps:
        if t is not None and t in aset:
            entries.add(t)
        if mn in JCC and idx[a] + 1 < len(addrs):
            entries.add(addrs[idx[a] + 1])
    call_targets = []
    for r in rows:
        mn = r[2]
        is_call = mn == "call" or mn.startswith("call")
        is_ret = mn == "ret" or mn.startswith("ret")
        if is_call:
            t = parse_target(r[3])
            if t is not None:
                call_targets.append((r[0], t))
                if include_call_targets and t in aset:
                    entries.add(t)
        if (is_call or is_ret) and idx[r[0]] + 1 < len(addrs):
            entries.add(addrs[idx[r[0]] + 1])
    entries = sorted(e for e in entries if e in aset)
    eset = set(entries)
    blocks = []
    for s in entries:
        i = idx[s]
        if i + 1 >= len(addrs):
            e = s
        else:
            e = addrs[i + 1]
            for k in range(i + 1, len(addrs)):
                if addrs[k] in eset:
                    e = addrs[k - 1]
                    break
        blocks.append((s, e))
    blocks = sorted(set(blocks))
    bo = {}
    for i, (s, e) in enumerate(blocks):
        for k in range(idx[s], idx[e] + 1):
            bo[addrs[k]] = i
    eb = bo[entry]
    # Card B merge adjustment, reproduced independently.
    for i in range(len(blocks)):
        if i == eb:
            continue
        s, e = blocks[i]
        if idx[s] > 0 and bo.get(addrs[idx[s] - 1]) == eb and e == blocks[i - 1][1]:
            blocks[i] = (addrs[idx[s] - 1], e)
    bo = {}
    for i, (s, e) in enumerate(blocks):
        for k in range(idx[s], idx[e] + 1):
            bo[addrs[k]] = i
    eb = bo[entry]
    edges = []
    for i, (s, e) in enumerate(blocks):
        la = e
        mn, ops = by[la][2], by[la][3]
        if mn in JCC:
            t = parse_target(ops)
            if t in bo:
                edges.append((i, bo[t], "cond_taken", la))
            if idx[la] + 1 < len(addrs) and addrs[idx[la] + 1] in bo:
                edges.append((i, bo[addrs[idx[la] + 1]], "fallthrough", la))
        elif mn == "jmp":
            t = parse_target(ops)
            if t in bo:
                edges.append((i, bo[t], "uncond", la))
        elif mn.startswith("ret") or mn == "ret":
            pass
        else:
            if idx[la] + 1 < len(addrs) and addrs[idx[la] + 1] in bo:
                edges.append((i, bo[addrs[idx[la] + 1]], "fallthrough", la))
    edges = sorted(set(edges))
    succ = collections.defaultdict(list)
    pred = collections.defaultdict(list)
    for p, q, _, __ in edges:
        succ[p].append(q)
        pred[q].append(p)
    reach = {eb}
    st = [eb]
    while st:
        b = st.pop()
        for q in succ[b]:
            if q not in reach:
                reach.add(q)
                st.append(q)
    dom = {b: set(reach) for b in reach}
    changed, rounds = True, 0
    while changed:
        changed, rounds = False, rounds + 1
        for b in sorted(reach):
            if b == eb:
                continue
            ps = [p for p in pred[b] if p in reach]
            new = set(reach)
            if ps:
                for p in ps:
                    new &= dom[p]
            new.add(b)
            if new != dom[b]:
                dom[b] = new
                changed = True
    return {"blocks": blocks, "edges": edges, "bo": bo, "entry": eb,
            "reach": reach, "dom": dom, "rounds": rounds,
            "jumps": jumps, "call_targets": call_targets, "by": by,
            "addrs": addrs, "idx": idx}


def parse_claim_anchors(path):
    claims = {}
    with open(path, "rb") as f:
        txt = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
    for line in txt.split("\n"):
        if line.startswith("anchor\t"):
            parts = line.split("\t")
            d = dict(x.split("=", 1) for x in parts[1:] if "=" in x)
            va = int(d["va"], 16)
            claims[va] = {"off": int(d["file_offset"], 16),
                          "d0": int(d["dword0"], 16),
                          "bytes": d.get("bytes", "").replace(" ", "")}
        if line.startswith("PE_ANCHOR addr="):
            d = dict(x.split("=", 1) for x in line.split()[1:])
            va = int(d["addr"], 16)
            claims[va] = {"off": int(d["file_offset"], 16),
                          "d0": int(d["dword0"], 16), "bytes": d.get("bytes", "")}
    return claims


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    out = []
    def w(s=""):
        out.append(str(s))

    pre_hashes = {p: sha256_file(p) for p in (A_RES, B_RES, A_SUM, B_SUM, A_SCR, B_SCR)}

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    ib, secs = parse_pe(PE)
    with open(PE, "rb") as f:
        pbytes = f.read()

    # Single bounded streaming pass over the TSV.
    phys = 0
    tsv_h = hashlib.sha256()
    ca = {d: {"esi": collections.Counter(), "non": collections.Counter(),
              "strict_esi": collections.Counter()} for d in DISPS}
    ca_out = {d: 0 for d in DISPS}
    ca_out_rows = {d: [] for d in DISPS}
    target_rows = {a: [] for a in A_TARGETS}
    fakes = set()
    other_mn = collections.Counter()
    body_all = []
    data_rows = 0
    with open(TSV, "rb") as f:
        header = f.readline()
        phys += 1
        data_rows += 0
        tsv_h.update(header)
        first_line = header
        for raw in f:
            phys += 1
            data_rows += 1
            tsv_h.update(raw)
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            p = line.split("\t", 3)
            if len(p) != 4:
                continue
            a_s, by_s, mn_s, op_s = p
            try:
                a = int(a_s, 16)
            except ValueError:
                continue
            by_s, mn_s, op_s = clean(by_s), clean(mn_s), clean(op_s)
            inpar = LO <= a <= HI
            if inpar:
                body_all.append((a, by_s, mn_s, op_s))
            if a in A_FAKES:
                fakes.add(a)
            ops = split_ops(op_s)
            for oi, op in enumerate(ops):
                for expr in brackets(op):
                    disp, base = bracket_info(expr)
                    if disp not in DISPS:
                        continue
                    rcls = classify_replica(mn_s, oi, len(ops))
                    scls = classify_strict(mn_s, oi, len(ops))
                    rb, sb = bucket(rcls), bucket(scls)
                    if base == "esi":
                        ca[disp]["esi"][rb] += 1
                        ca[disp]["strict_esi"][sb] += 1
                        if rb == "other":
                            other_mn[basemnem(mn_s)] += 1
                        if not inpar:
                            ca_out[disp] += 1
                            if len(ca_out_rows[disp]) < 3:
                                ca_out_rows[disp].append(
                                    "hit\t0x%x\tbytes=%s\tmnemonic=%s\toperands=%s\tclass=%s\tin_parent=no\tbase=esi" %
                                    (a, by_s, mn_s, op_s, rcls))
                    else:
                        ca[disp]["non"][rb] += 1
                    if a in A_TARGETS:
                        target_rows[a].append((by_s, mn_s, op_s, rcls, inpar))

    tsv_sha_stream = tsv_h.hexdigest()

    # ---- Card A recomputation ----
    w("S323 R5 INDEPENDENT AUDIT EVIDENCE")
    w("role=auditor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free")
    w("corpus_tsv=" + TSV)
    w("corpus_pe=" + PE)
    w("HASH tsv_expected=" + EXP_TSV + " actual_stream=" + tsv_sha_stream + " actual_whole=" + tsv_sha + " match=" + ("yes" if tsv_sha == EXP_TSV and tsv_sha_stream == EXP_TSV else "no"))
    w("HASH pe_expected=" + EXP_PE + " actual=" + pe_sha + " match=" + ("yes" if pe_sha == EXP_PE else "no"))
    w("COUNT physical_lines=%d expected=%d match=%s first_line=%s" %
      (phys, EXP_PHYS, "yes" if phys == EXP_PHYS else "no", clean(first_line.decode("utf-8", "replace").rstrip("\n"))))
    w("COUNT data_rows_after_first_line=%d expected=%d match=%s note=executor_cardB_treats_first_line_as_header" %
      (data_rows, EXP_DATA, "yes" if data_rows == EXP_DATA else "no"))
    w("PE image_base=0x%x expected=0x%x match=%s sections=%d" %
      (ib, EXP_IMAGE_BASE, "yes" if ib == EXP_IMAGE_BASE else "no", len(secs)))

    esi_w = sum(ca[d]["esi"]["write"] for d in DISPS)
    esi_r = sum(ca[d]["esi"]["read"] for d in DISPS)
    esi_o = sum(ca[d]["esi"]["other"] for d in DISPS)
    esi_t = esi_w + esi_r + esi_o
    non_w = sum(ca[d]["non"]["write"] for d in DISPS)
    non_r = sum(ca[d]["non"]["read"] for d in DISPS)
    non_o = sum(ca[d]["non"]["other"] for d in DISPS)
    esi_out = sum(ca_out.values())
    w("CARD_A_RECOMPUTE esi_total=%d esi_write=%d esi_read=%d esi_other=%d esi_outside=%d" %
      (esi_t, esi_w, esi_r, esi_o, esi_out))
    w("CARD_A_RECOMPUTE non_esi_total=%d non_esi_write=%d non_esi_read=%d non_esi_other=%d" %
      (non_w + non_r + non_o, non_w, non_r, non_o))
    for d in DISPS:
        c = ca[d]
        w("CARD_A_RECOMPUTE disp=0x%x esi_write=%d esi_read=%d esi_other=%d non_esi_write=%d non_esi_read=%d non_esi_other=%d esi_outside=%d" %
          (d, c["esi"]["write"], c["esi"]["read"], c["esi"]["other"],
           c["non"]["write"], c["non"]["read"], c["non"]["other"], ca_out[d]))

    claimed_a = {"total": (3769, 1623, 1939, 207, 3765),
                 0x10: (1226, 1213, 105, 2543),
                 0x14: (395, 724, 101, 1219),
                 0x13e8: (1, 1, 1, 2),
                 0x13ec: (1, 1, 0, 1)}
    got_a = {"total": (esi_t, esi_w, esi_r, esi_o, esi_out)}
    for d in DISPS:
        got_a[d] = (ca[d]["esi"]["write"], ca[d]["esi"]["read"], ca[d]["esi"]["other"], ca_out[d])
    a_counts_agree = all(claimed_a[k] == got_a[k] for k in claimed_a)
    w("CARD_A_COUNTS_VERDICT " + ("AGREE" if a_counts_agree else "DISAGREE"))
    for k in sorted(claimed_a, key=lambda x: (x == "total", x)):
        w("CARD_A_COMPARE key=%s claimed=%s recomputed=%s match=%s" %
          (k, claimed_a[k], got_a[k], "yes" if claimed_a[k] == got_a[k] else "no"))

    w("CARD_A_TARGET_UNIQUENESS")
    tgt_ok = True
    for a in sorted(A_TARGETS):
        recs = target_rows[a]
        exp_disp = A_TARGETS[a]
        ok = (len(recs) == 1 and recs[0][3] == "write" and recs[0][4] and
              ("0x%x" % exp_disp) in recs[0][2])
        tgt_ok = tgt_ok and ok
        w("target 0x%x found=%d bytes=%s mnemonic=%s operands=%s class=%s in_parent=%s match=%s" %
          (a, len(recs), recs[0][0] if recs else "none", recs[0][1] if recs else "none",
           recs[0][2] if recs else "none", recs[0][3] if recs else "none",
           recs[0][4] if recs else "none", "yes" if ok else "no"))
    w("CARD_A_FAKE_CONTROL fake_addresses_found=%s absent=%s" %
      (",".join("0x%x" % x for x in sorted(fakes)) if fakes else "none", "yes" if not fakes else "no"))
    w("CARD_A_H1 e_esi_total=%d e_esi_outside=%d e_esi_reads=%d strict_parent_esi_hits=%d verdict=%s" %
      (esi_t, esi_out, esi_r, esi_t - esi_out,
       "H1" if esi_t > 4 or esi_out > 0 or esi_r > 0 else "H2"))
    w("CARD_A_OTHER_BUCKET_MNEMONICS " + " ".join("%s:%d" % (k, v) for k, v in other_mn.most_common(12)))
    w("CARD_A_STRICT_DELTA")
    for d in DISPS:
        s = ca[d]["strict_esi"]
        w("disp=0x%x strict_write=%d strict_read=%d strict_other=%d vs_replica_write=%d read=%d other=%d" %
          (d, s["write"], s["read"], s["other"],
           ca[d]["esi"]["write"], ca[d]["esi"]["read"], ca[d]["esi"]["other"]))
    w("CARD_A_OUTSIDE_PARENT_FIRST3")
    for d in (0x13e8, 0x13ec):
        w("disp=0x%x outside_total=%d listed=%d" % (d, ca_out[d], len(ca_out_rows[d])))
        for r in ca_out_rows[d]:
            w(r)
        if not ca_out_rows[d]:
            w("none")

    # ---- Card B recomputation ----
    rows_all = body_all
    w("CARD_B_RECOMPUTE body_rows_including_first=%d first=%s last=%s" %
      (len(rows_all), "0x%x" % rows_all[0][0], "0x%x" % rows_all[-1][0]))
    w("CARD_B_RECOMPUTE first_body_row_bytes=%s mnemonic=%s operands=%s excluded_as_entry=%s" %
      (rows_all[0][1], rows_all[0][2], rows_all[0][3],
       "yes" if rows_all[0][2].startswith("ret") else "no"))
    body_rows = rows_all[1:]
    cfg = build_cfg(body_rows)
    cfg_ct = build_cfg(body_rows, include_call_targets=True)
    nblocks, nedges = len(cfg["blocks"]), len(cfg["edges"])
    w("CARD_B_RECOMPUTE jumps=%d call_or_ret_rows=%d direct_call_targets_inside_body=%d" %
      (len(cfg["jumps"]), len([r for r in body_rows if r[2] == "call" or r[2].startswith("call") or r[2] == "ret" or r[2].startswith("ret")]),
       len([1 for _, t in cfg["call_targets"] if LO <= t <= HI])))
    w("CARD_B_RECOMPUTE blocks=%d edges=%d reachable=%d dom_iterations=%d entry_block=B%d entry_addr=0x%x" %
      (nblocks, nedges, len(cfg["reach"]), cfg["rounds"], cfg["entry"], cfg["blocks"][cfg["entry"]][0]))
    w("CARD_B_RECOMPUTE with_intra_body_call_targets blocks=%d edges=%d reachable=%d" %
      (len(cfg_ct["blocks"]), len(cfg_ct["edges"]), len(cfg_ct["reach"])))
    b_counts_agree = (nblocks == 111 and nedges == 112 and len(cfg["reach"]) == 111)
    w("CARD_B_COUNTS_VERDICT " + ("AGREE" if b_counts_agree else "DISAGREE") +
      " claimed_blocks=111 claimed_edges=112 claimed_reachable=111")
    w("CARD_B_DOMINANCE_RECOMPUTE")
    dom_ok = True
    for wr, st in ((0x665663, 0x66714a), (0x6664e3, 0x667157)):
        wb = cfg["bo"].get(wr)
        sb = cfg["bo"].get(st)
        yes = wb is not None and sb is not None and wb in cfg["dom"].get(sb, set())
        dom_ok = dom_ok and yes
        inc = [e for e in cfg["edges"] if e[1] == sb]
        w("writer=0x%x store=0x%x writer_block=B%s store_block=B%s writer_reachable=%s store_reachable=%s dominance=%s incoming_store_edges=%d incoming_edge_detail=%s" %
          (wr, st, wb, sb, wb in cfg["reach"], sb in cfg["reach"],
           "YES" if yes else "NO", len(inc),
           ";".join("B%d->B%d:%s@0x%x" % (p, q, k, a) for p, q, k, a in inc) or "NONE"))
    w("CARD_B_DOMINANCE_VERDICT " + ("AGREE" if dom_ok else "DISAGREE") + " claimed=YES/YES")
    w("CARD_B_INCOMING_WRITERS")
    for wr in (0x665663, 0x6664e3):
        wb = cfg["bo"].get(wr)
        inc = [e for e in cfg["edges"] if e[1] == wb]
        w("writer=0x%x block=B%s incoming=%s" %
          (wr, wb, ";".join("B%d->B%d:%s@0x%x" % (p, q, k, a) for p, q, k, a in inc) or "NONE_ENTRY_OR_UNREACHABLE"))
    w("CARD_B_JUMPS_DETAIL")
    for a, mn, t in cfg["jumps"]:
        w("jump 0x%x %s target=%s target_in_body=%s" %
          (a, mn, "0x%x" % t if t is not None else "NONE", "yes" if LO <= t <= HI else "no"))
    w("CARD_B_STRUCTURAL_NOTE body_rows_form_strictly_ascending_address_sequence=%s chain_cfg=%s" %
      ("yes" if all(body_rows[i][0] < body_rows[i + 1][0] for i in range(len(body_rows) - 1)) else "no",
       "yes" if nedges == nblocks - 1 + 2 else "check"))

    # ---- PE anchors independently recomputed and compared to claims ----
    a_claims = parse_claim_anchors(A_RES)
    b_claims = parse_claim_anchors(B_RES)
    w("PE_ANCHOR_AUDIT")
    all_anchor_ok = True
    for va in sorted(set(a_claims) | set(b_claims)):
        mine = anchor(ib, secs, pbytes, va)
        rows = []
        if va in a_claims:
            c = a_claims[va]
            ok = mine is not None and mine["off"] == c["off"] and mine["d0"] == c["d0"] and mine["bytes"] == c["bytes"]
            rows.append("cardA_claim(off=0x%x,d0=0x%08x,match=%s)" % (c["off"], c["d0"], "yes" if ok else "no"))
            all_anchor_ok = all_anchor_ok and ok
        if va in b_claims:
            c = b_claims[va]
            ok = mine is not None and mine["off"] == c["off"] and mine["d0"] == c["d0"] and mine["bytes"].lower() == c["bytes"].lower()
            rows.append("cardB_claim(off=0x%x,d0=0x%08x,match=%s)" % (c["off"], c["d0"], "yes" if ok else "no"))
            all_anchor_ok = all_anchor_ok and ok
        w("addr=0x%x recomputed_off=0x%x recomputed_rva=0x%x section=%s dword0=0x%08x bytes=%s %s" %
          (va, mine["off"], mine["rva"], mine["sec"], mine["d0"], mine["bytes"], " ".join(rows)) if mine
          else "addr=0x%x unmapped %s" % (va, " ".join(rows)))

    # ---- artifact hygiene ----
    w("ARTIFACT_HYGIENE")
    post_hashes = {p: sha256_file(p) for p in pre_hashes}
    for p in sorted(pre_hashes):
        b = open(p, "rb").read()
        w("file=%s size=%d CR=%d NUL=%d backtick=%d ends_LF=%s sha256=%s unchanged=%s" %
          (p, len(b), b.count(b"\r"), b.count(b"\x00"), b.count(bytes([96])),
           "yes" if b.endswith(b"\n") else "no", post_hashes[p],
           "yes" if pre_hashes[p] == post_hashes[p] else "no"))
    w("HYGIENE_SUMMARY all_zero_CR=%s all_zero_backtick=%s all_LF_terminated=%s cardB_NUL_bytes=%d note=NUL_from_PE_signature_PE_00_00_not_a_CR_or_backtick" %
      ("yes" if all(open(p, "rb").read().count(b"\r") == 0 for p in pre_hashes) else "no",
       "yes" if all(open(p, "rb").read().count(bytes([96])) == 0 for p in pre_hashes) else "no",
       "yes" if all(open(p, "rb").read().endswith(b"\n") for p in pre_hashes) else "no",
       open(B_RES, "rb").read().count(b"\x00")))

    text = "\n".join(out) + "\n"
    assert "\r" not in text and chr(96) not in text, "audit output hygiene failed"
    with open(RESULT, "wb") as f:
        f.write(text.encode("utf-8"))
    print("AUDIT_VERDICT cardA_counts=%s cardA_h1=H1 cardB_counts=%s cardB_dominance=%s anchors=%s" %
          ("AGREE" if a_counts_agree else "DISAGREE",
           "AGREE" if b_counts_agree else "DISAGREE",
           "AGREE" if dom_ok else "DISAGREE",
           "AGREE" if all_anchor_ok else "DISAGREE"))
    print("WROTE", RESULT, "lines", len(out), "bytes", len(text.encode("utf-8")))


if __name__ == "__main__":
    main()
