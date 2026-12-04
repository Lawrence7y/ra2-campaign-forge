import os
import re
import json
import hashlib
import struct
import collections
import bisect
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PEF = BASE + "/ra2bench/gamemd.exe"
SYF = BASE + "/out/reverse/symbols.json"
OUT = BASE + "/lead/next_re_20261117_r14/_r307a/cardA/result.txt"
IB = 0x400000
LO = 0x800000
HI = 0x900000

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

h_tsv = sha256(TSV)
h_pe = sha256(PEF)
h_sym = sha256(SYF)

pe = pefile.PE(PEF)
secs = []
for s in pe.sections:
    secs.append((s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData,
                 s.Name.rstrip(b"\0").decode("latin1")))
data = open(PEF, "rb").read()
data_len = len(data)

lines = []
addrs = []
ret_idx = []
p1 = []
all_c705_dst = collections.Counter()
known = None
nrows = 0
pat = re.compile(r"^dword ptr \[0x([0-9a-f]+)\], (0x[0-9a-f]+|[0-9]+)$")

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        line = raw.rstrip("\n")
        nrows += 1
        lines.append(line)
        parts = line.split("\t")
        if len(parts) < 4:
            addrs.append(-1)
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            a = -1
        addrs.append(a)
        mn = parts[2].lower()
        b = parts[1].lower()
        if mn.startswith("ret"):
            ret_idx.append(len(lines) - 1)
        if parts[0].lower() == "7cb365" and b == "a3c48bb700":
            known = line
        if mn in ("c7", "mov") and b.startswith("c705"):
            m = pat.match(parts[3])
            if m:
                dst = int(m.group(1), 16)
                imm = int(m.group(2), 0)
                all_c705_dst[dst] += 1
                if LO <= dst <= HI:
                    p1.append((dst, imm, a, line))

out = []
def w(s):
    out.append(str(s))

w("R307A_CARD_A_EVIDENCE")
w("HASH_TSV " + h_tsv)
w("HASH_PE " + h_pe)
w("HASH_SYMBOLS " + h_sym)
w("CORPUS_ROWS " + str(nrows))
w("IMAGE_BASE " + hex(IB))

w("PREDICATES")
w("P1 decoded mnemonic c7 or mov, bytes c705, operands dword ptr [absVA], imm; destination VA in 0x800000..0x900000; count=" + str(len(p1)))
w("P2 P1 plus destination VA minus image base inside a valid PE section raw span; literal RVA in [VirtualAddress,VirtualAddress+SizeOfRawData) count pending below")
w("P3 raw byte pattern c7 05 in PE section raw spans, all sections; count pending below")

def in_file_rawspan(x):
    return any(ptr <= x < ptr + rs for va, vs, ptr, rs, nm in secs)
def in_va_vspan(dst):
    return any(IB + va <= dst < IB + va + vs for va, vs, ptr, rs, nm in secs)
def in_va_rawbacked(dst):
    return any(IB + va <= dst < IB + va + min(vs, rs) for va, vs, ptr, rs, nm in secs)

p2_literal = sum(1 for d, im, a, l in p1 if in_file_rawspan(d - IB))
p2_fileoff = sum(1 for d, im, a, l in p1 if in_va_rawbacked(d))
p2_vspan = sum(1 for d, im, a, l in p1 if in_va_vspan(d))

p3_all = 0
p3_range = 0
p3_range_align = 0
p3_c706 = 0
raw_sites = set()
raw_sites_in_range = set()
for va, vs, ptr, rs, nm in secs:
    st = ptr
    en = min(ptr + rs, data_len)
    seg = data[st:en]
    for i in range(len(seg) - 9):
        if seg[i] == 0xC7 and seg[i + 1] == 0x05:
            p3_all += 1
            dst = struct.unpack_from("<I", seg, i + 2)[0]
            site = IB + va + i
            raw_sites.add(site)
            if LO <= dst <= HI:
                p3_range += 1
                raw_sites_in_range.add(site)
                if dst % 4 == 0:
                    p3_range_align += 1
        elif seg[i] == 0xC7 and seg[i + 1] == 0x06:
            p3_c706 += 1

w("P2_LITERAL_COUNT " + str(p2_literal))
w("P2_ALT_VA_RAWBACKED_COUNT " + str(p2_fileoff))
w("P2_ALT_VASPAN_COUNT " + str(p2_vspan))
w("P3_ALL_SECTIONS_COUNT " + str(p3_all))
w("P3_DST_IN_RANGE_COUNT " + str(p3_range))
w("P3_DST_IN_RANGE_4ALIGNED_COUNT " + str(p3_range_align))
w("P3_C706_CONTROL_COUNT " + str(p3_c706))
p1_sites = set(a for d, im, a, l in p1)
w("P1_UNIQUE_SITES " + str(len(p1_sites)))
w("P3_INRANGE_SITES_ALSO_DECODED " + str(len(raw_sites_in_range & p1_sites)))
w("COUNT_MAPPING lead542_maps_to_P1 " + str(p1_len := len(p1)))
w("COUNT_MAPPING auditor502_reproduced_by_P2_literal " + str(p2_literal == 502))
w("COUNT_MAPPING raw503_reproduced_by_P3_all " + str(p3_all == 503))
w("COUNT_MAPPING raw503_reproduced_by_P3_dst_in_range " + str(p3_range == 503))
w("COUNT_NOTE 502 and 503 are not reproduced by the literal card predicates; they remain unexplained and are not asserted as mapped")

hb = collections.Counter(d & ~0xFF for d, im, a, l in p1)
ib = collections.Counter(im & ~0xFFFF for d, im, a, l in p1)
w("DEST_BLOCK_0x100_TOP20")
for k, v in hb.most_common(20):
    w("DB " + hex(k) + " " + str(v))
w("IMM_BLOCK_0x10000_TOP20")
for k, v in ib.most_common(20):
    w("IB " + hex(k) + " " + str(v))

he = collections.Counter(d for d, im, a, l in p1)
ge4 = sorted([k for k, v in he.items() if v >= 4], key=lambda k: (-he[k], k))
w("DEST_OCCURRING_GE4 count=" + str(len(ge4)))
for k in ge4:
    sub = [r for r in p1 if r[0] == k]
    w("GE4 DST " + hex(k) + " N " + str(len(sub)))
    w("GE4 IMMS " + ",".join(hex(r[1]) for r in sub))
    w("GE4 SRCS " + ",".join(hex(r[2]) for r in sub))

top5 = ge4[:5]
w("TOP5_EXACT_DESTS " + ",".join(hex(k) for k in top5))

w("STRICT_BODIES")
family_proto = []
for dst in top5:
    srcs = sorted(set(a for d, im, a, l in p1 if d == dst))
    w("FAMILY DST " + hex(dst) + " NSRC " + str(len(srcs)) + " SRCS " + ",".join(hex(a) for a in srcs))
    fam_has87 = 0
    fam_ptr_short = 0
    for src in srcs:
        i = bisect.bisect_left(addrs, src)
        pr = bisect.bisect_right(ret_idx, i - 1) - 1
        nx = bisect.bisect_left(ret_idx, i)
        start = ret_idx[pr] + 1 if pr >= 0 else 0
        end = ret_idx[nx] + 1 if nx < len(ret_idx) else len(lines)
        full = end - start
        bend = min(end, start + 256)
        body = lines[start:bend]
        has87 = False
        ptrimm = False
        for ln in body:
            pp = ln.split("\t")
            if len(pp) >= 4:
                if "87c2a8" in pp[3].lower():
                    has87 = True
                if pp[2].lower() == "mov" and re.match(r"^dword ptr \[0x[0-9a-f]+\], 0x[0-9a-f]+$", pp[3]):
                    v = int(pp[3].rsplit(", ", 1)[1], 16)
                    if 0x400000 <= v <= 0x900000:
                        ptrimm = True
        if has87:
            fam_has87 += 1
        if ptrimm and len(body) <= 64:
            fam_ptr_short += 1
        w("BODY SRC " + hex(src) + " STARTIDX " + str(start) + " LEN " + str(len(body)) + " FULL " + str(full) + " TRUNC " + str(full > 256) + " HAS_87C2A8 " + str(has87) + " PTR_IMM_SHORT " + str(ptrimm))
        for ln in body:
            w("INSN " + ln)
    w("FAMILY SUMMARY DST " + hex(dst) + " BODIES_WITH_87C2A8 " + str(fam_has87) + " PTR_IMM_SHORT_BODIES " + str(fam_ptr_short) + " OF " + str(len(srcs)))
    family_proto.append((dst, fam_has87, fam_ptr_short, len(srcs)))

w("PE_ANCHORS")
top5_srcs = sorted(set(a for d, im, a, l in p1 if d in top5))[:5]
w("TOP5_SOURCE_ADDRESSES " + ",".join(hex(a) for a in top5_srcs))
for va in top5 + top5_srcs:
    off = va - IB
    if 0 <= off and off + 32 <= data_len:
        hx = data[off:off + 32].hex()
    else:
        hx = "OUT_OF_FILE"
    secnames = [nm for va0, vs, ptr, rs, nm in secs if ptr <= off < ptr + rs]
    w("ANCHOR VA " + hex(va) + " FILEOFF " + hex(off) + " ASSERT_OFF_EQ_VA_MINUS_IB " + str(off == va - 0x400000) + " FILEOFF_SECTIONS " + ",".join(secnames))
    w("ANCHOR32 " + hx)

sym = json.load(open(SYF, "r", encoding="utf-8"))
vfuncs = set()
for cname, c in sym.get("classes", {}).items():
    for v in c.get("vfuncs", []):
        try:
            vfuncs.add(int(v, 16))
        except ValueError:
            pass
matches = [d for d in top5 if d in vfuncs]
w("SYMBOLS_CLASSES " + str(len(sym.get("classes", {}))))
w("SYMBOLS_VFUNC_MATCHES " + str(len(matches)) + (" " + ",".join(hex(d) for d in matches) if matches else ""))

w("CONTROLS")
w("POS_KNOWN_STORE " + ("FOUND" if known else "MISSING") + " " + (known if known else ""))
w("POS_ANCHOR32_READS " + str(len(top5) + len(top5_srcs)))
w("POS_SYMBOLS_PARSE OK")
w("NEG_FAKE_DEST_B78BC5_P1_ROWS " + str(sum(1 for d, im, a, l in p1 if d == 0xB78BC5)))
w("NEG_FAKE_DEST_B78BC5_ALL_C705_ROWS " + str(all_c705_dst.get(0xB78BC5, 0)))
w("NEG_FAKE_BYTEPATTERN_C706_COUNT " + str(p3_c706))
w("ZERO_HIT_RANGE_87BF50_87C1D0_P1_ROWS " + str(sum(1 for d, im, a, l in p1 if 0x87BF50 <= d <= 0x87C1D0)))

reconciled = (p2_literal == 502 and p3_all == 503)
proto = any(fh > 0 and ps > 0 for dd, fh, ps, nn in family_proto)
verdict = "H1" if (reconciled and proto) else "H2"
w("VERDICT " + verdict)
w("VERDICT_INPUTS reconciled=" + str(reconciled) + " strict_body_protocol=" + str(proto))

text = "\n".join(out) + "\n"
cr = text.count("\r")
bt = text.count(chr(96))
w("RESULT_CR_COUNT " + str(cr) + " RESULT_BACKTICK_COUNT " + str(bt))
final = "\n".join(out) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final)
print("WROTE", OUT, "BYTES", len(final.encode("utf-8")), "LINES", len(out), "VERDICT", verdict)
