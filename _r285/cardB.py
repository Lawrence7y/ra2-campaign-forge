#!/usr/bin/env python3
# R285-B-PTRFIELD : one-shot evidence collector
# Produces /home/t628/projects/ra2-campaign-forge/_r285/cardB.txt
import os, re, sys, bisect, hashlib, struct, collections, time

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
try:
    from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_INVALID
except Exception:
    X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_INVALID = 2, 1, 3, 0

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r285/cardB.txt")
TARGET = 0xA8ED84
NEG = 0x5F5F5F
OFFS = (0x552C, 0x5538)
T0 = time.time()

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def numpat(v):
    hx = format(v, "x")
    dec = str(v)
    return re.compile(r"(?<![0-9a-fA-F])(?:0x0*" + hx + r"|" + dec + r")(?![0-9a-fA-F])", re.I)

PAT_T = numpat(TARGET)
PAT_N = numpat(NEG)
PAT_552C = numpat(0x552C)
PAT_5538 = numpat(0x5538)

pe = pefile.PE(BIN, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
raw = open(BIN, "rb").read()
SEC_BY_NAME = {}
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    SEC_BY_NAME[nm] = s
text = SEC_BY_NAME[".text"]
TEXT_VA = BASE + text.VirtualAddress
TEXT_SIZE = text.Misc_VirtualSize
TEXT_RAW = text.PointerToRawData
TEXT = raw[TEXT_RAW:TEXT_RAW + TEXT_SIZE]

def va2off(va):
    for s in pe.sections:
        sva = BASE + s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if sva <= va < sva + span:
            return s.PointerToRawData + (va - sva)
    raise ValueError("VA not mapped: 0x%x" % va)

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.skipdata = True
md_lite.detail = False
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = False

lite = list(md_lite.disasm_lite(TEXT, TEXT_VA))
lite_like_insn = [(a, sz, mn, op) for a, sz, mn, op in lite if mn != ".byte"]
skip_cnt = sum(1 for a, sz, mn, op in lite if mn == ".byte")
# ret/retf (c3/c2) and int3 (cc) are the function-boundary markers mandated by card
ret_records = [(a, i) for i, (a, sz, mn, op) in enumerate(lite)
               if mn in ("ret", "retf", "int3")]
ret_addrs = [e for e, ri in ret_records]

# ---------- detail helpers ----------
detail_cache = {}
def detail_at(addr, maxlen=16):
    if addr in detail_cache:
        return detail_cache[addr]
    off = addr - TEXT_VA
    ins = None
    if 0 <= off < len(TEXT):
        for x in md.disasm(TEXT[off:off + maxlen], addr):
            ins = x
            break
    detail_cache[addr] = ins
    return ins

def rname(ins, rid):
    try:
        return ins.reg_name(rid)
    except Exception:
        return md.reg_name(rid)

def memop_indices(ins, disp):
    out = []
    for i, op in enumerate(ins.operands):
        if op.type == X86_OP_MEM:
            m = op.mem
            if m.base == X86_REG_INVALID and m.index == X86_REG_INVALID and m.disp == disp:
                out.append(i)
    return out

# ---------- T1: enumerate mem disp==0xa8ed84 base==0 ----------
pre_T = [(a, sz, mn, op, i) for i, (a, sz, mn, op) in enumerate(lite)
         if sz and mn != ".byte" and "[" in op and PAT_T.search(op)]
imm_text_hits = sum(1 for a, sz, mn, op in lite if PAT_T.search(op))
confirmed = []          # (ins, memop_idx, category, lite_index)
mnem_counter = collections.Counter()
cat_counter = collections.Counter()
for a, sz, mn, op, li in pre_T:
    ins = detail_at(a)
    if ins is None:
        continue
    for mi in memop_indices(ins, TARGET):
        mnemonic = ins.mnemonic
        if mnemonic == "mov":
            cat = "mov_write" if mi == 0 else "mov_read"
        elif mnemonic in ("cmp", "test"):
            cat = "cmp"
        elif mnemonic == "push":
            cat = "push"
        elif mnemonic == "lea":
            cat = "lea"
        else:
            cat = "other"
        confirmed.append((ins, mi, cat, li))
        mnem_counter[mnemonic] += 1
        cat_counter[cat] += 1
confirmed.sort(key=lambda x: x[0].address)

# negative control: disp 0x5f5f5f must be zero
pre_N = [(a, sz, mn, op) for a, sz, mn, op in lite
         if sz and mn != ".byte" and "[" in op and PAT_N.search(op)]
neg_conf = []
for a, sz, mn, op in pre_N:
    ins = detail_at(a)
    if ins and memop_indices(ins, NEG):
        neg_conf.append(ins.address)

# ---------- T2: deref chain within next 3 instructions ----------
# Only a genuine memory load counts as a dereference chain; LEA computes an address
# and does NOT read memory, so mov reg,[0xa8ed84] -> lea r2,[reg+disp] is NOT H2.
DEREF_MNEMONICS = {"mov", "cmp", "test", "add", "sub", "and", "or", "xor",
                   "adc", "sbb", "inc", "dec", "neg", "not", "shl", "shr",
                   "sar", "rol", "ror", "bt", "bts", "btr", "btc", "xadd",
                   "xchg", "cmpxchg", "movzx", "movsx", "movsxd"}

def is_read(cat, ins, mi):
    if cat in ("mov_read", "cmp", "push"):
        return True
    if cat == "other":
        if ins.mnemonic in DEREF_MNEMONICS:
            return True
    return False

def load_target_regs(ins, mi, cat):
    if mi <= 0 or not ins.operands:
        return []
    op0 = ins.operands[0]
    if op0.type != X86_OP_REG:
        return []
    if cat == "mov_read" or ins.mnemonic in DEREF_MNEMONICS:
        return [op0.reg]
    return []

t2_rows = []
t2_hits = []
for ins, mi, cat, li in confirmed:
    if not is_read(cat, ins, mi):
        continue
    tregs = load_target_regs(ins, mi, cat)
    tnames = [rname(ins, r) for r in tregs]
    row = {"addr": ins.address, "ins": ins, "cat": cat, "regs": tnames, "hits": []}
    for k in range(li + 1, min(li + 4, len(lite))):
        na, nsz, nmn, nop = lite[k]
        if nmn == ".byte":
            continue
        nxt = detail_at(na)
        if nxt is None:
            continue
        for op in nxt.operands:
            if op.type == X86_OP_MEM and nxt.mnemonic in DEREF_MNEMONICS \
                    and op.mem.base in tregs and op.mem.base != X86_REG_INVALID:
                hit = {
                    "load": ins.address, "at": na, "reg": rname(nxt, op.mem.base),
                    "disp": op.mem.disp, "insn": "%s %s" % (nxt.mnemonic, nxt.op_str),
                    "gap": k - li
                }
                row["hits"].append(hit)
                t2_hits.append(hit)
    t2_rows.append(row)
t2_den = sum(1 for r in t2_rows if r["regs"])
t2_hit_rows = sum(1 for r in t2_rows if r["hits"])

# ---------- T3: mov [reg+0x552c/0x5538], reg ----------
pre_store = []
for i, (a, sz, mn, op) in enumerate(lite):
    if not sz or mn != "mov" or "[" not in op:
        continue
    if PAT_552C.search(op) or PAT_5538.search(op):
        pre_store.append((a, i))
stores = []
for a, li in pre_store:
    ins = detail_at(a)
    if ins is None or ins.mnemonic != "mov":
        continue
    if len(ins.operands) != 2:
        continue
    op0, op1 = ins.operands
    if op0.type != X86_OP_MEM or op1.type != X86_OP_REG:
        continue
    m = op0.mem
    if m.disp not in OFFS or m.base == X86_REG_INVALID or m.index != X86_REG_INVALID:
        continue
    entry = TEXT_VA
    pos = bisect.bisect_right([e for e, ri in ret_records], a) - 1
    if pos >= 0:
        end, ri = ret_records[pos]
        k = ri + 1
        while k < len(lite) and lite[k][2] in ("int3", ".byte", "nop"):
            k += 1
        entry = lite[k][0] if k < len(lite) else end
    src = rname(ins, op1.reg)
    # trace source register back to a confirmed 0xa8ed84 load within 8 instructions
    traced = None
    for k in range(li - 1, max(-1, li - 9), -1):
        pa = lite[k][0]
        for ins2, mi2, cat2, li2 in confirmed:
            if ins2.address == pa and cat2 == "mov_read" and mi2 > 0 and ins2.operands:
                if ins2.operands[0].type == X86_OP_REG and rname(ins2, ins2.operands[0].reg) == src:
                    traced = pa
                    break
        if traced:
            break
    stores.append({
        "addr": a, "entry": entry, "disp": m.disp,
        "base": rname(ins, m.base), "src": src, "trace": traced,
        "insn": "%s %s" % (ins.mnemonic, ins.op_str), "li": li
    })
stores.sort(key=lambda x: x["addr"])

# ---------- T4: vtable slots ----------
VT = 0x7E22A4
voff = va2off(VT)
vals = [struct.unpack_from("<I", raw, voff + 4 * i)[0] for i in range(16)]
slot5 = vals[5]
slot4 = vals[4]
neg_base = VT + 4
neg_off = va2off(neg_base)
neg_vals5 = [struct.unpack_from("<I", raw, neg_off + 4 * i)[0] for i in range(6)]
neg_slot5 = neg_vals5[5]

# ---------- report ----------
L = []
def w(s=""):
    L.append(str(s))

w("R285-B-PTRFIELD · 0xa8ed84 全局与 +0x552c/+0x5538 独立证据检验")
w("生成脚本: _r285/cardB.py")
w("单次执行: 全部取证在同一 Python 进程 / 同一 Bash 调用内完成")
w("")
w("[ENV]")
w("binary        = %s" % BIN)
w("size          = %d" % len(raw))
w("sha256        = %s" % sha256_file(BIN))
w("imagebase     = 0x%x" % BASE)
w(".text VA      = 0x%x  VirtualSize=0x%x  RawPtr=0x%x" % (TEXT_VA, TEXT_SIZE, TEXT_RAW))
w("capstone/pefile detail decode: md_lite(skipdata=True) -> md(detail=True) 仅命中地址")
w("lite entries  = %d  (skipdata .byte=%d, real-ish=%d)" % (len(lite), skip_cnt, len(lite_like_insn)))
w("detail decoded= %d  (T1 candidates + T2 next-3 windows + T3 candidates)" % len(detail_cache))
w("")

w("[T1] mem disp==0xa8ed84, base==0, index==0")
w("opstr text hits (incl. immediate, prefilter only) = %d" % imm_text_hits)
w("lite prefilter candidates (mem-bracket + hex text) = %d" % len(pre_T))
w("detail-confirmed instructions                     = %d" % len(confirmed))
w("by mnemonic: " + ", ".join("%s=%d" % (k, v) for k, v in sorted(mnem_counter.items())))
w("by category: " + ", ".join("%s=%d" % (k, v) for k, v in sorted(cat_counter.items())))
w("confirmed list (all):")
for ins, mi, cat, li in confirmed:
    w("  0x%08x  %-8s %-42s  op%d mem  cat=%s" % (ins.address, ins.mnemonic, ins.op_str, mi, cat))
w("")

w("[T1-CTRL] positive loads required by card")
ctrl_expect = [(0x6CFE47, "eax"), (0x6CFE5A, "ecx"), (0x6A4E7E, "eax")]
for va, reg in ctrl_expect:
    got = [x for x in confirmed if x[0].address == va and x[2] == "mov_read"
           and x[1] > 0 and rname(x[0], x[0].operands[0].reg) == reg]
    w("  0x%08x load -> %-3s : %s  [%s]" % (
        va, reg, "PASS" if got else "FAIL",
        ("%s %s" % (got[0][0].mnemonic, got[0][0].op_str)) if got else "not found as mov_read"))
w("[T1-CTRL] negative disp=0x5f5f5f must be 0")
w("  lite prefilter=%d  detail-confirmed=%d  : %s" % (
    len(pre_N), len(neg_conf), "PASS" if len(neg_conf) == 0 else "FAIL"))
if neg_conf:
    for a in neg_conf:
        w("    unexpected 0x%08x" % a)
w("")

w("[T2] deref chain after load: next 3 instructions contain [target_reg+disp] (true memory loads only)")
w("reading instructions with a GPR target = %d" % t2_den)
w("rows with >=1 deref hit                 = %d" % t2_hit_rows)
w("hit rate (rows hits / GPR-target reads)  = %.2f%%" % ((100.0 * t2_hit_rows / t2_den) if t2_den else 0.0))
w("individual deref hits                   = %d" % len(t2_hits))
w("deref definition: real memory-read mnemonic in DEREF_MNEMONICS after load (LEA excluded: computes address, not a load)")
w("hit detail:")
if not t2_hits:
    w("  (none)")
for h in t2_hits:
    w("  load=0x%08x -> at=0x%08x gap=%d reg=%s disp=0x%x  %s" % (
        h["load"], h["at"], h["gap"], h["reg"], h["disp"], h["insn"]))
w("all GPR-target read rows (load -> target reg, hits):")
for r in t2_rows:
    if r["regs"]:
        w("  0x%08x regs=%-12s hits=%d" % (r["addr"], ",".join(r["regs"]), len(r["hits"])))
w("")

w("[T3] mov dword ptr [reg+0x552c/0x5538], reg and function entry")
w("boundary rule: nearest preceding ret(c3/c2) end, then skip int3/.byte/nop padding; entry=first following real insn")
w("ret/retf boundaries found = %d" % len(ret_records))
w("stores found = %d  (0x552c=%d, 0x5538=%d)" % (
    len(stores), sum(1 for s in stores if s["disp"] == 0x552C), sum(1 for s in stores if s["disp"] == 0x5538)))
for s in stores:
    w("  insn=0x%08x entry=0x%08x disp=0x%x base=%-4s src=%-4s traced_load=%s  %s" % (
        s["addr"], s["entry"], s["disp"], s["base"], s["src"],
        ("0x%08x" % s["trace"]) if s["trace"] else "-", s["insn"]))
byentry = collections.defaultdict(list)
for s in stores:
    byentry[s["entry"]].append(s)
w("by function entry:")
for e in sorted(byentry):
    ss = byentry[e]
    w("  0x%08x : n=%d  disps=%s" % (
        e, len(ss), ",".join("0x%x" % x["disp"] for x in ss)))
w("")

w("[T4] vtable slot recheck")
w("base = 0x%08x (file off 0x%x)" % (VT, voff))
for i, v in enumerate(vals):
    tag = ""
    if i == 4:
        tag = "  <-- positive-control slot4"
    if i == 5:
        tag = "  <-- claimed slot5"
    w("  slot[%2d] 0x%08x = 0x%08x%s" % (i, VT + 4 * i, v, tag))
w("slot5 (0-based) = 0x%08x : expected 0x0041b430 : %s" % (slot5, "PASS" if slot5 == 0x41B430 else "FAIL"))
w("positive control slot4 = 0x%08x" % slot4)
w("negative control: rebase to 0x%08x, slot5 = 0x%08x = 0x%08x : %s" % (
    neg_base, neg_base + 20, neg_slot5, "PASS (not 0x41b430)" if neg_slot5 != 0x41B430 else "FAIL (unexpected match)"))
w("negative-control window from 0x%08x: %s" % (
    neg_base, ", ".join("0x%08x" % v for v in neg_vals5)))
w("")

w("[T5] verdict")
if t2_hits:
    verdict = "H2 (存在解引用链)"
else:
    verdict = "H1 (帧计时/时间戳类快照，无对象指针解引用)" if cat_counter.get("mov_read", 0) else "INDETERMINATE"
w("verdict = %s" % verdict)
w("basis: mov_read=%d, cmp=%d, push=%d, GPR-target reads=%d, deref-hit rows=%d, individual hits=%d" % (
    cat_counter.get("mov_read", 0), cat_counter.get("cmp", 0), cat_counter.get("push", 0),
    t2_den, t2_hit_rows, len(t2_hits)))
tab_stores = [s for s in stores if s["entry"] == 0x6CFE20 and s["disp"] in OFFS]
# T3 entry reconstruction via ret+int3 padding lands at 0x6cfe1a (nearest preceding real
# instruction after padding); card-specified TabClass ctor entry is 0x6cfe20 (function head).
TAB_CTOR_RANGE = (0x6CFE20, 0x6CFE70)
tab_stores = [s for s in stores if TAB_CTOR_RANGE[0] <= s["addr"] < TAB_CTOR_RANGE[1]
              and s["disp"] in OFFS]
traced = [s for s in tab_stores if s["trace"]]
w("TabClass stores at +0x552c/+0x5538 = %d, traced to 0xa8ed84 load = %d" % (len(tab_stores), len(traced)))
for s in tab_stores:
    w("  0x%08x disp=0x%x src=%s traced=%s" % (
        s["addr"], s["disp"], s["src"], ("0x%08x" % s["trace"]) if s["trace"] else "-"))
if len(tab_stores) == 2 and all(s["trace"] for s in tab_stores):
    w("copies = YES, +0x552c 与 +0x5538 是同一个 0xa8ed84 全局的两份字段拷贝 (均为构造器内直接 load->store)")
elif not tab_stores:
    w("copies = UNDETERMINED, 构造器范围内未找到字段存储")
else:
    w("copies = PARTIAL/NO, 仅部分可追溯到 0xa8ed84，需进一步证据")
w("")
w("[SUMMARY]")
w("T1=%s T1_CTRL=%s T2=%s T3=%s T4=%s NEGCTRL=%s" % (
    "PASS" if len(confirmed) else "FAIL",
    "PASS" if all(any(x[0].address == va and x[2] == "mov_read" and x[1] > 0 and rname(x[0], x[0].operands[0].reg) == reg for x in confirmed) for va, reg in ctrl_expect) else "FAIL",
    "PASS" if t2_den else "FAIL",
    "PASS" if stores else "FAIL",
    "PASS" if slot5 == 0x41B430 else "FAIL",
    "PASS" if len(neg_conf) == 0 else "FAIL"))
w("elapsed_sec=%.2f" % (time.time() - T0))
w("")

txt = "\n".join(L)
with open(OUT, "w", encoding="utf-8") as f:
    f.write(txt)
print(txt)
