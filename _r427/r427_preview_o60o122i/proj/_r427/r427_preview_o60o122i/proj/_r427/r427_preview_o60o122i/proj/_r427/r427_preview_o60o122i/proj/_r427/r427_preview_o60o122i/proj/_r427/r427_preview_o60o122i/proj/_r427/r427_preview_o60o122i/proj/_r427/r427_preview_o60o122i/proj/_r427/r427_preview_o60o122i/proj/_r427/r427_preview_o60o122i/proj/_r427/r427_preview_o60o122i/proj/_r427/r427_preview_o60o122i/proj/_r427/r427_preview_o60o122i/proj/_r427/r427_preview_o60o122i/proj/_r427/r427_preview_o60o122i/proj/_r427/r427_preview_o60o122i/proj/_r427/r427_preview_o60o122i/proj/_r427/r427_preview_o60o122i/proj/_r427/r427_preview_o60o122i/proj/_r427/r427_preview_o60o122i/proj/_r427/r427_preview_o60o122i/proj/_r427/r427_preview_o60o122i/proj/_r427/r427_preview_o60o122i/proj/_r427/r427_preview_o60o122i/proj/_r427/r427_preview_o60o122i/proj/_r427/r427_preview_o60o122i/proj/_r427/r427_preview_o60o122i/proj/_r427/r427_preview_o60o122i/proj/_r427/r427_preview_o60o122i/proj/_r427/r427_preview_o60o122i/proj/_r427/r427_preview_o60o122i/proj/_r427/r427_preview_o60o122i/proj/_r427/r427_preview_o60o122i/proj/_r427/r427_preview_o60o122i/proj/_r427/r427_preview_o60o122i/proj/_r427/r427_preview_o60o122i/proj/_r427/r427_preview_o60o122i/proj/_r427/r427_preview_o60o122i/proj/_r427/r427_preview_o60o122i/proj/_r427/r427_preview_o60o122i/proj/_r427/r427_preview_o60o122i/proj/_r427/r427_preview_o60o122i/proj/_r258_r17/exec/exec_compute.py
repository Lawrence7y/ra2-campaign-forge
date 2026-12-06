#!/usr/bin/env python3
"""R258 / exec: objdump-only independent recomputation of host-store classification.

Only inputs: ra2bench/gamemd.exe + _r255_r17/m7.json (V/md/voff).
No capstone, no _r257_r17 input of any kind.
Streams objdump output line by line; retains only compact event lists and
control-transfer addresses (never full instruction+operand objects).
"""
import json, re, random, bisect, collections, subprocess, sys, time

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/exec/exec_metrics.json"
TEXT_START = 0x401000
TEXT_END = 0x7E038D          # .text VMA 0x401000 + VirtualSize 0x3df38d
WINDOW = 4096                # same window as the R257 criterion, for comparability
SEED = 20261130

# ---------------------------------------------------------------- parsing ---

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s*([a-z][\w.]*)\s*(.*)$")
MEM_INTEL = re.compile(r"^DWORD PTR (?:[a-z]{2}:)?\[(e[a-z]{2})((?:[+-][^\]]+)?)\]$")
BARE_REG = re.compile(r"^e[a-z]{2}$")

def parse_disp_capstyle(s):
    """capstone prints disp<10 in decimal (esi + 4) and >=10 in hex (esi + 0x5518)."""
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)

def parse_disp_intel(s):
    """objdump -M intel prints e.g. '+0x110' / '-0x8'; no bare decimal seen."""
    if s is None or s == "":
        return 0
    sign = 1 if s[0] == "+" else -1
    body = s[1:]
    return sign * (int(body, 16) if body.lower().startswith("0x") else int(body, 10))

def parse_mem_intel(op):
    op = op.strip()
    m = MEM_INTEL.match(op)
    if not m:
        return None
    try:
        return (m.group(1), parse_disp_intel(m.group(2)))
    except ValueError:
        return None

def self_test():
    a = []   # positive controls
    n = []   # negative controls
    def pos(name, got, want):
        assert got == want, (name, got, want)
        a.append({"name": name, "got": str(got)})
    def neg(name, cond):
        assert cond, name
        n.append(name)

    # -- positive controls: Intel (objdump -M intel) operand forms -----------
    pos("intel no-disp",       parse_mem_intel("DWORD PTR [esi]"), ("esi", 0))
    pos("intel tiny hex disp",  parse_mem_intel("DWORD PTR [esi+0x4]"), ("esi", 4))
    pos("intel large hex disp", parse_mem_intel("DWORD PTR [esi+0x5518]"), ("esi", 0x5518))
    pos("intel negative disp",  parse_mem_intel("DWORD PTR [eax-0x8]"), ("eax", -8))
    pos("intel segment prefix", parse_mem_intel("DWORD PTR ds:[ebx+0x10]"), ("ebx", 16))
    # -- positive controls: capstone decimal-vs-hex trap explicitly ----------
    pos("capstyle decimal 4",   parse_disp_capstyle("4"), 4)
    pos("capstyle hex 0x5518",  parse_disp_capstyle("0x5518"), 0x5518)
    pos("capstyle 4 == 0x4",    parse_disp_capstyle("4") == parse_disp_capstyle("0x4"), True)
    # -- negative controls -------------------------------------------------
    neg("reject absolute ds:0x87f5d8", parse_mem_intel("DWORD PTR ds:0x87f5d8") is None)
    neg("reject scaled index",         parse_mem_intel("DWORD PTR [eax+ecx*4]") is None)
    neg("reject byte ptr",             parse_mem_intel("BYTE PTR [esi+0x4]") is None)
    neg("reject whole insn operand",   parse_mem_intel("DWORD PTR [esi+0x4],0x7e1668") is None)
    neg("reject non-numeric disp",     parse_mem_intel("DWORD PTR [esi+0xzz]") is None)
    neg("reject non-ereg",             parse_mem_intel("DWORD PTR [rax+0x4]") is None)
    neg("bare-reg helper rejects mem", BARE_REG.match("DWORD PTR [eax]") is None)
    return {"positive": a, "negative": n, "all_passed": True}

# ------------------------------------------------------------ redefinition --
# Same redefinition set as R257 m1_host.py + m2_recall.py (union), expressed
# against objdump Intel syntax. A definition is a bare 32-bit e?? register dst.
REDEF_MN = {"mov", "lea", "pop", "xor", "add", "sub", "and", "or", "inc",
            "dec", "shl", "shr", "imul", "mul", "not", "neg", "movzx", "movsx"}

def is_ctrl(mn):
    """Card's exact criterion: jmp/ret/retn/call or any j-prefixed cond jump."""
    return mn in ("jmp", "ret", "retn", "call") or mn.startswith("j")

def main():
    t0 = time.time()
    selftest = self_test()
    tabs = json.load(open(TABS))
    Vmap = {t["V"]: t for t in tabs}
    T = set(Vmap)
    md = {V: set(t["md"]) for V, t in Vmap.items()}

    # events[reg] entries: (addr, kind, disp, imm); kind 0=redef, 1=table store
    events = collections.defaultdict(list)
    ctrl = []                 # addresses of control-transfer instructions only
    nins = 0
    store_esp = store_non_esp = 0

    cmd = ["i686-w64-mingw32-objdump", "-d", "-M", "intel",
           "--start-address=%#x" % TEXT_START, "--stop-address=%#x" % TEXT_END, EXE]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
    for line in p.stdout:                       # strict streaming, discarded immediately
        q = LINE_RE.match(line)
        if not q:
            continue
        nins += 1
        addr = int(q.group(1), 16)
        mn = q.group(2)
        ops = q.group(3)
        if is_ctrl(mn):
            ctrl.append(addr)
        if "," not in ops:
            continue
        dst, src = [x.strip() for x in ops.split(",", 1)]
        if mn == "mov":
            pm = parse_mem_intel(dst)
            if pm is not None and src.lower().startswith("0x"):
                try:
                    imm = int(src, 16)
                except ValueError:
                    imm = None
                if imm is not None and imm in T:
                    reg, disp = pm
                    events[reg].append((addr, 1, disp, imm))
                    if reg == "esp":
                        store_esp += 1
                    else:
                        store_non_esp += 1
                    continue
        if mn in REDEF_MN and BARE_REG.match(dst):
            events[dst].append((addr, 0, 0, 0))
    rc = p.wait()
    assert rc == 0, "objdump rc=%d" % rc
    ctrl.sort()
    for lst in events.values():
        lst.sort()

    # ---- violation tables: non-esp store displacement set not subset of md --
    disp_by_V = collections.defaultdict(set)
    stores_by_V = collections.defaultdict(list)
    for reg, lst in events.items():
        if reg == "esp":
            continue
        for addr, kind, disp, imm in lst:
            if kind == 1:
                disp_by_V[imm].add(disp)
                stores_by_V[imm].append((addr, reg, disp))
    viol = sorted(V for V in T if not disp_by_V.get(V, set()) <= md[V])
    violset = set(viol)
    nz_stores = sorted((a, r, d, V) for V in viol for a, r, d in stores_by_V[V] if d != 0)

    # ---- host search: nearest mov [reg+0], H (H in T, H != V), chain intact --
    def find_host(store_addr, reg, V, direction):
        lst = events.get(reg)
        if not lst:
            return None
        i = bisect.bisect_left(lst, (store_addr,))
        k = i - 1 if direction == "fwd" else i
        step = -1 if direction == "fwd" else 1
        while 0 <= k < len(lst):
            ea, kind, d, imm = lst[k]
            dist = abs(ea - store_addr)
            if dist > WINDOW:
                return None
            if kind == 0:                       # reg redefined -> chain broken
                return None
            if kind == 1 and d == 0 and imm != V and imm in T:
                return (ea, imm)
            k += step
        return None

    def cross(lo, hi):
        i = bisect.bisect_right(ctrl, lo)
        return i < len(ctrl) and ctrl[i] < hi

    cells = collections.Counter()
    fwd_exists = bwd_exists = both = 0
    fwd_tables = set()
    bwd_tables = set()
    cell_examples = collections.defaultdict(list)
    table_cells = collections.defaultdict(set)
    store_detail = []
    for addr, reg, disp, V in nz_stores:
        f = find_host(addr, reg, V, "fwd")
        b = find_host(addr, reg, V, "bwd")
        if f: fwd_exists += 1; fwd_tables.add(V)
        if b: bwd_exists += 1; bwd_tables.add(V)
        if f and b: both += 1
        # nearest wins; exact tie resolves to fwd
        if f and b and abs(b[0] - addr) < abs(addr - f[0]):
            chosen = "bwd"
        else:
            chosen = "fwd" if f else ("bwd" if b else None)
        if chosen is None:
            cells["none"] += 1
            table_cells[V].add("none")
            store_detail.append((hex(addr), reg, hex(V), "none"))
            continue
        h = f if chosen == "fwd" else b
        chk = cross(min(addr, h[0]), max(addr, h[0]))
        label = chosen + ("-cross" if chk else "-clean")
        cells[label] += 1
        table_cells[V].add(label)
        if len(cell_examples[label]) < 6:
            cell_examples[label].append({"site": hex(addr), "reg": reg, "V": hex(V),
                                         "host": hex(h[1]), "host_site": hex(h[0])})
        store_detail.append((hex(addr), reg, hex(V), label))

    clean_tables = sum(1 for V in viol
                       if {"fwd-clean", "bwd-clean"} & table_cells[V])
    any_tables = sum(1 for V in viol
                     if {"fwd-clean", "fwd-cross", "bwd-clean", "bwd-cross"} & table_cells[V])

    # ---- negative control: pseudo-random .text address, register unchanged --
    rnd = random.Random(SEED)
    ctrl_hit = 0
    ctrl_dir = collections.Counter()
    for _addr, reg, _disp, V in nz_stores:
        fake = rnd.randrange(TEXT_START, TEXT_END)
        f = find_host(fake, reg, V, "fwd")
        b = find_host(fake, reg, V, "bwd")
        if f or b:
            ctrl_hit += 1
            ctrl_dir["fwd" if f else "bwd"] += 1

    res = {
        "task": "R258 exec objdump independent recomputation",
        "toolchain": "i686-w64-mingw32-objdump -d -M intel --start-address=0x401000 --stop-address=0x7e038d",
        "inputs": [EXE, TABS],
        "forbidden_inputs_used": [],
        "q1_text_instruction_count": nins,
        "q1_counting_rule": "count objdump -M intel output lines matching /^\\s*[0-9a-f]+:\\s+(?:[0-9a-f]{2}\\s+)+\\s*[a-z][\\w.]*\\s/ i.e. one counted line per decoded instruction with a mnemonic; operand-continuation lines without a mnemonic are not counted",
        "q2_table_store_count": {"esp": store_esp, "non_esp": store_non_esp,
                                 "total": store_esp + store_non_esp},
        "q3_violation_tables": len(viol),
        "q4_violation_nonzero_stores": len(nz_stores),
        "q5_direction": {"fwd": cells["fwd-clean"] + cells["fwd-cross"],
                         "bwd": cells["bwd-clean"] + cells["bwd-cross"],
                         "none": cells["none"]},
        "q5_extra": {"fwd_exists": fwd_exists, "bwd_exists": bwd_exists,
                     "both_exists": both,
                     "fwd_table_count": len(fwd_tables),
                     "bwd_table_count": len(bwd_tables),
                     "fwd_table_hex": [hex(v) for v in sorted(fwd_tables)],
                     "tie_rule": "if both fwd and bwd hosts exist, the nearer one wins; exact tie resolves to fwd"},
        "q6_four_cells": {k: cells[k] for k in
                          ("fwd-clean", "fwd-cross", "bwd-clean", "bwd-cross")},
        "q6_control_transfer_definition": "mnemonic in {jmp, ret, retn, call} or startswith 'j' (includes jecxz/jcxz and all conditional jumps); loop/loope/loopne are NOT counted per the card",
        "q6_cross_rule": "cross if any control-transfer instruction address lies strictly between the store address and the chosen host address",
        "q7_table_level": {"clean_table_count": clean_tables, "any_hit_table_count": any_tables},
        "q8_negative_control": {"seed": SEED, "samples": len(nz_stores),
                                "hits": ctrl_hit,
                                "hit_pct": round(100.0 * ctrl_hit / max(1, len(nz_stores)), 2),
                                "hit_direction": dict(ctrl_dir),
                                "method": "each violation non-zero store's address replaced by random.Random(20261130).randrange(0x401000,0x7e038d), base register and V unchanged, same nearest-host criterion and 4096-byte window"},
        "window_bytes": WINDOW,
        "redefinition_definition": "bare 32-bit e?? dst of mnemonics " + ",".join(sorted(REDEF_MN)),
        "selftest": selftest,
        "cell_examples": dict(cell_examples),
        "violation_tables_hex": [hex(v) for v in viol],
        "store_classification": store_detail,
        "elapsed_sec": round(time.time() - t0, 1),
    }
    json.dump(res, open(OUT, "w"), indent=1)

    print("=== R258 exec metrics (objdump) ===")
    print("Q1 .text instructions        :", nins)
    print("Q2 stores esp/non-esp/total  :", store_esp, store_non_esp, store_esp + store_non_esp)
    print("Q3 violation tables          :", len(viol))
    print("Q4 violation nonzero stores  :", len(nz_stores))
    print("Q5 fwd / bwd / none          :", res["q5_direction"]["fwd"],
          res["q5_direction"]["bwd"], res["q5_direction"]["none"])
    print("Q6 fwd-clean/fwd-cross/bwd-clean/bwd-cross :",
          cells["fwd-clean"], cells["fwd-cross"], cells["bwd-clean"], cells["bwd-cross"])
    print("Q7 clean tables / any-hit tables :", clean_tables, any_tables)
    print("Q8 neg-control hits/samples/pct :", ctrl_hit, len(nz_stores), res["q8_negative_control"]["hit_pct"])
    print("selftest positive/negative   :", len(selftest["positive"]), len(selftest["negative"]),
          "all_passed=", selftest["all_passed"])
    print("elapsed_sec                  :", res["elapsed_sec"])
    print("written:", OUT)

if __name__ == "__main__":
    main()
