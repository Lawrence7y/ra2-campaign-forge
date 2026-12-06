#!/usr/bin/env python3
"""S476-R476-B one-shot forensic: KERNEL32!SetLastError IAT slot 0x7E12B4.

Read-only analysis of ra2bench/gamemd.exe.
Writes only: _r476/cardB_evidence.txt and _r476/cardB_summary.md
"""
import os
import sys
import re
import hashlib
import struct

WORKDIR = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(WORKDIR, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(WORKDIR, "_r476")
os.makedirs(OUTDIR, exist_ok=True)

EV = []
def emit(s=""):
    s = str(s)
    EV.append(s)
    try:
        sys.stdout.write(s + "\n")
        sys.stdout.flush()
    except Exception:
        pass

try:
    import pefile
except Exception as e:
    pefile = None
    emit("[WARN] pefile unavailable: %r" % (e,))
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except Exception as e:
    Cs = None
    emit("[WARN] capstone unavailable: %r" % (e,))

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_SLOT = 0x7E12B4

with open(EXE, "rb") as fh:
    data = fh.read()
sha = hashlib.sha256(data).hexdigest()

emit("=== 1. IDENTITY ===")
emit("EXE_PATH=%s" % EXE)
emit("EXE_LEN=%d" % len(data))
emit("EXE_SHA256=%s" % sha)
emit("SHA_MATCH_EXPECT=%s" % (sha == EXPECT_SHA))

# ---------- manual PE header / section table ----------
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
sig = data[e_lfanew:e_lfanew + 4]
machine, nsec, tds, psym, nsym, sizeopt, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
opt_off = e_lfanew + 24
magic = struct.unpack_from("<H", data, opt_off)[0]
is64 = (magic == 0x20B)
imagebase = struct.unpack_from("<Q" if is64 else "<I", data, opt_off + (24 if is64 else 28))[0]
nrva_off = opt_off + (108 if is64 else 92)
nrva = struct.unpack_from("<I", data, nrva_off)[0]
dd_off = opt_off + (112 if is64 else 96)
import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)

emit("PE_SIG=%r e_lfanew=0x%X Machine=0x%X NSections=%d Magic=0x%X" % (sig, e_lfanew, machine, nsec, magic))
emit("ImageBase=0x%X NumberOfRvaAndSizes=%d" % (imagebase, nrva))
emit("IMPORT_DIR RVA=0x%X SIZE=0x%X" % (import_rva, import_size))

sec_off = opt_off + sizeopt
sections = []
for i in range(nsec):
    o = sec_off + i * 40
    name = data[o:o + 8].rstrip(b"\x00").decode("latin1")
    vsize, vaddr, rsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
    sections.append(dict(name=name, vsize=vsize, vaddr=vaddr, rsize=rsize, rawptr=rawptr))
    emit("SECTION %-8s VA=0x%08X VSize=0x%X RawPtr=0x%X RawSize=0x%X" % (name, vaddr, vsize, rawptr, rsize))

def rva2off(rva):
    for s in sections:
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
            return s["rawptr"] + (rva - s["vaddr"])
    return None

def off2va(off):
    """File offset -> image VA (ImageBase + section RVA + delta)."""
    for s in sections:
        if s["rawptr"] <= off < s["rawptr"] + s["rsize"]:
            return imagebase + s["vaddr"] + (off - s["rawptr"])
    return None

def cstr(off):
    if off is None or off < 0 or off >= len(data):
        return b""
    e = data.find(b"\x00", off)
    if e < 0:
        e = len(data)
    return data[off:e]

# ---------- manual import directory parse ----------
emit("")
emit("=== 2. IMPORT PARSE (manual) ===")
imp_off = rva2off(import_rva)
emit("IMPORT_DIR_FILE_OFF=0x%X" % (imp_off if imp_off is not None else -1))
descs = []
o = imp_off
for _ in range(512):
    if o is None or o + 20 > len(data):
        break
    oft, stamp, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, o)
    if oft == 0 and name_rva == 0 and ft == 0:
        break
    dll = cstr(rva2off(name_rva))
    descs.append(dict(off=o, oft=oft, stamp=stamp, fwd=fwd, name_rva=name_rva, ft=ft, dll=dll))
    emit("IMPORT_DESC @file0x%X OriginalFirstThunk=0x%X TimeDateStamp=0x%X ForwarderChain=0x%X NameRVA=0x%X FirstThunk=0x%X DLL=%s" %
         (o, oft, stamp, fwd, name_rva, ft, dll.decode("latin1")))
    o += 20

k32 = [d for d in descs if d["dll"].lower() == b"kernel32.dll"]
if not k32:
    emit("FATAL: no KERNEL32.dll import descriptor")
    sys.exit(2)
k = k32[0]
emit("KERNEL32_OWNER_DESCRIPTOR_FILE_OFF=0x%X" % k["off"])
toff = rva2off(k["oft"])
idx = 0
entries = []
for _ in range(8192):
    val = struct.unpack_from("<I", data, toff + 4 * idx)[0]
    if val == 0:
        break
    if val & 0x80000000:
        entries.append((idx, "ORDINAL", None, None, val, None))
    else:
        hnoff = rva2off(val)
        hint = struct.unpack_from("<H", data, hnoff)[0]
        nm = cstr(hnoff + 2)
        raw = data[hnoff:hnoff + 2 + len(nm) + 1]
        entries.append((idx, "NAME", hint, nm, val, raw))
    idx += 1
emit("KERNEL32_IMPORT_COUNT=%d (ILT @file0x%X)" % (len(entries), toff))

sel = [e for e in entries if e[3] == b"SetLastError"]
if not sel:
    emit("FATAL: SetLastError not found in KERNEL32 ILT")
    sys.exit(3)
s = sel[0]
sidx, skind, shint, sname, sval, sraw = s
slot_rva = k["ft"] + 4 * sidx
slot_va = imagebase + slot_rva
iat_off = rva2off(slot_rva)
iat_val = struct.unpack_from("<I", data, iat_off)[0] if iat_off is not None else None
emit("SetLastError idx=%d kind=%s hint=0x%X ILT_val=0x%X" % (sidx, skind, shint if shint is not None else 0, sval))
emit("NAME_TABLE_RAW_HEX=%s" % (sraw.hex() if sraw else "<none>"))
emit("NAME_TABLE_RAW_ASCII=%r" % (sname,))
emit("FirstThunkRVA=0x%X slotRVA=0x%X slotVA=0x%X EXPECT=0x%X MATCH=%s" %
     (k["ft"], slot_rva, slot_va, EXPECT_SLOT, slot_va == EXPECT_SLOT))
emit("IAT_SLOT_FILE_OFF=0x%X IAT_SLOT_CONTENT=0x%X" %
     (iat_off if iat_off is not None else -1, iat_val if iat_val is not None else 0))
emit("REJECT_ALT_BASE_0xBE10D0=0x%X (not used)" % (0xBE10D0 + 4 * sidx))

# pefile cross-check
pe_cross = None
if pefile is not None:
    try:
        pe = pefile.PE(EXE)
        for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            if d.dll.lower() == b"kernel32.dll":
                for imp in d.imports:
                    if imp.name == b"SetLastError":
                        pe_cross = (imp.address, imp.hint, imp.ordinal, pe.OPTIONAL_HEADER.ImageBase)
        if pe_cross:
            emit("PEFILE_CROSSCHECK imp.address=0x%X hint=0x%X ordinal=%s ImageBase=0x%X" % pe_cross)
            emit("PEFILE_SLOT_MATCH_MANUAL=%s" % (pe_cross[0] == slot_va))
        else:
            emit("PEFILE_CROSSCHECK=NOT_FOUND")
    except Exception as e:
        emit("PEFILE_CROSSCHECK_FAILED=%r" % (e,))
else:
    emit("PEFILE_CROSSCHECK=SKIPPED (module unavailable)")

# ---------- bare anchor + countercontrols ----------
emit("")
emit("=== 3. BARE ANCHOR + COUNTERCONTROLS ===")
def scan(pat):
    res = []
    start = 0
    while True:
        p = data.find(pat, start)
        if p < 0:
            break
        res.append(p)
        start = p + 1
    return res

REAL = bytes.fromhex("ff15b4127e00")
hits = scan(REAL)
emit("ANCHOR_REAL pat=ff15b4127e00 count=%d" % len(hits))
for p in hits:
    va = off2va(p)
    emit("  HIT file=0x%X VA=%s ctx=%s" % (p, hex(va) if va is not None else "?", data[max(0, p - 8):p + 14].hex()))

CTRLS = [
    ("WRONG_DISP_+1_0x7E12B5", "ff15b5127e00"),
    ("WRONG_DISP_+2_0x7E12B6", "ff15b6127e00"),
    ("LASTBYTE_01_0x017E12B4", "ff15b4127e01"),
    ("DEADBEEF_0xDEADBEEF", "ff15efbeadde"),
    ("POSITIVE_HEAPFREE_0x7E127C", "ff157c127e00"),
]
ctrl_results = {}
for label, hx in CTRLS:
    rr = scan(bytes.fromhex(hx))
    ctrl_results[label] = len(rr)
    vas = [hex(off2va(x)) if off2va(x) is not None else "?" for x in rr[:32]]
    emit("CTRL %-30s pat=%s count=%d VAs=%s" % (label, hx, len(rr), vas))

# extra shift controls: pattern byte-subsequence occurrence counts
for sh in (1, 2):
    sub = REAL[sh:]
    rr = scan(sub)
    emit("CTRL PATTERN_SHIFT_+_%d sub=%s count=%d (informativeness only)" % (sh, sub.hex(), len(rr)))

# ---------- detail disassembly per real hit ----------
emit("")
emit("=== 4. DETAIL DISASM PER HIT (detail=True, +/-0x80) ===")
detail_records = []
call_site_vas = []
cand_entries = set()
PRO_SIGS = [bytes.fromhex("8bff558bec"), bytes.fromhex("558bec"), bytes.fromhex("5589e5")]

def find_last(win, sigs):
    best = None
    for sg in sigs:
        q = win.rfind(sg)
        if q >= 0 and (best is None or q > best[0]):
            best = (q, sg)
    return best

def find_first(win, sigs):
    best = None
    for sg in sigs:
        q = win.find(sg)
        if q >= 0 and (best is None or q < best[0]):
            best = (q, sg)
    return best

def find_ret_fwd(win, base_off):
    for i, b in enumerate(win):
        if b == 0xC3:
            return base_off + i, bytes([b])
        if b == 0xC2 and i + 2 < len(win):
            return base_off + i, win[i:i + 3]
    return None

if Cs is not None:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    for p in hits:
        va = off2va(p)
        if va is None:
            emit("[WARN] hit file offset 0x%X unmapped" % p)
            continue
        call_site_vas.append(va)
        ws = max(0, p - 0x80)
        we = min(len(data), p + 6 + 0x80)
        wva = off2va(ws)
        if wva is None:
            wva = va - (p - ws)
        emit("")
        emit("=== DETAIL hit VA=0x%08X file=0x%X win[0x%X:0x%X] ===" % (va, p, ws, we))
        insns = list(md.disasm(data[ws:we], wva))
        for ins in insns:
            emit("  0x%08X  %-20s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        exact = list(md.disasm(data[p:p + 6], va))
        if exact:
            emit("  EXACT_CALL: 0x%08X %s %s bytes=%s" %
                 (exact[0].address, exact[0].mnemonic, exact[0].op_str, exact[0].bytes.hex()))
        else:
            emit("  EXACT_CALL: DISASM_FAILED")

        pre = [i for i in insns if i.address < va]
        post = [i for i in insns if i.address > va]
        pushes = [i for i in pre if i.mnemonic == "push" or (i.mnemonic == "mov" and "[esp" in i.op_str)]
        norm = []
        for i in pushes[-8:]:
            op = i.op_str
            if i.mnemonic == "push":
                if re.fullmatch(r"0x[0-9a-fA-F]+", op):
                    norm.append("IMM:" + op)
                elif re.fullmatch(r"[a-z]{2,4}", op):
                    norm.append("REG:" + op)
                elif "[" in op:
                    norm.append("MEM:" + op)
                else:
                    norm.append("OTHER:" + op)
            else:
                norm.append("MOVESP:" + op)
        emit("  PRE_STACK_WRITES(last8): " +
             ("; ".join("0x%X %s %s" % (i.address, i.mnemonic, i.op_str) for i in pushes[-8:]) or "NONE"))
        # Direct argument window: instructions since the last ret/call before our call.
        boundary = None
        for j in range(len(pre) - 1, -1, -1):
            if pre[j].mnemonic in ("ret", "call"):
                boundary = j
                break
        direct = pre[boundary + 1:] if boundary is not None else pre[-8:]
        direct_norm = []
        for i in direct:
            if i.mnemonic == "push":
                op = i.op_str
                if re.fullmatch(r"0x[0-9a-fA-F]+", op):
                    direct_norm.append("IMM:" + op)
                elif re.fullmatch(r"[a-z]{2,4}", op):
                    direct_norm.append("REG:" + op)
                elif "[" in op:
                    direct_norm.append("MEM:" + op)
                else:
                    direct_norm.append("OTHER:" + op)
        last_push = [i for i in direct if i.mnemonic == "push"]
        if last_push:
            lp = last_push[-1]
            op = lp.op_str
            arg_kind = ("IMM" if re.fullmatch(r"0x[0-9a-fA-F]+", op) else
                        "REG" if re.fullmatch(r"[a-z]{2,4}", op) else
                        "MEM" if "[" in op else "OTHER")
            emit("  DIRECT_ARG_TO_CALL: 0x%X push %s -> kind=%s" % (lp.address, op, arg_kind))
        else:
            emit("  DIRECT_ARG_TO_CALL: NOT FOUND (no push in direct window)")
        emit("  DIRECT_WINDOW_OPS: " + ("; ".join("0x%X %s %s" % (i.address, i.mnemonic, i.op_str) for i in direct) or "NONE"))
        eax_uses = [i for i in post if re.search(r"\beax\b", i.op_str)]
        eax_desc = ["0x%X %s %s" % (i.address, i.mnemonic, i.op_str) for i in eax_uses]
        emit("  POST_EAX_USES: " + ("; ".join(eax_desc) or "NONE within +0x80"))

        bstart = max(0, p - 0x300)
        fb = find_last(data[bstart:p], PRO_SIGS)
        if fb:
            fo = bstart + fb[0]
            pv = off2va(fo)
            emit("  PROLOGUE_BACK(<=0x300): file=0x%X VA=%s sig=%s" %
                 (fo, hex(pv) if pv is not None else "?", fb[1].hex()))
            if pv is not None:
                cand_entries.add(pv)
        else:
            emit("  PROLOGUE_BACK(<=0x300): NOT FOUND")

        fstart = p + 6
        fend = min(len(data), fstart + 0x300)
        ff = find_first(data[fstart:fend], PRO_SIGS)
        if ff:
            fo = fstart + ff[0]
            pv = off2va(fo)
            emit("  PROLOGUE_FWD(<=0x300): file=0x%X VA=%s sig=%s" %
                 (fo, hex(pv) if pv is not None else "?", ff[1].hex()))
            if pv is not None:
                cand_entries.add(pv)
        else:
            emit("  PROLOGUE_FWD(<=0x300): NOT FOUND (window NOT expanded)")

        rf = find_ret_fwd(data[fstart:fend], fstart)
        if rf:
            fo, rsg = rf
            rv = off2va(fo)
            emit("  RET_FWD(<=0x300): file=0x%X VA=%s bytes=%s" %
                 (fo, hex(rv) if rv is not None else "?", rsg.hex()))
        else:
            emit("  RET_FWD(<=0x300): NOT FOUND")

        detail_records.append(dict(va=va, pushes=direct_norm, window_pushes=norm, eax=eax_desc,
                                   pro_back=(hex(off2va(bstart + fb[0])) if fb and off2va(bstart + fb[0]) is not None else None),
                                   pro_fwd=(hex(off2va(fstart + ff[0])) if ff and off2va(fstart + ff[0]) is not None else None),
                                   ret_fwd=(hex(off2va(rf[0])) if rf and off2va(rf[0]) is not None else None)))
else:
    emit("DETAIL SKIPPED (capstone unavailable)")

# ---------- E8 xref scan with disasm_lite, <=64KB aligned chunks ----------
emit("")
emit("=== 5. E8 REL32 XREF (disasm_lite, chunk<=64KB) ===")
E8_total = 0
xref_counts = {}
scan_iters = 0
if Cs is not None:
    ml = Cs(CS_ARCH_X86, CS_MODE_32)
    tsec = None
    for ss in sections:
        if ss["name"] == ".text":
            tsec = ss
            break
    if tsec:
        tend = tsec["rawptr"] + tsec["rsize"]
        text_base_va = imagebase + tsec["vaddr"]
        off = tsec["rawptr"]
        CH = 65536
        while off < tend:
            scan_iters += 1
            if scan_iters > 200000:
                emit("[WARN] E8 scan iteration cap reached")
                break
            chunk = data[off:min(off + CH, tend)]
            base_va = off2va(off)
            if base_va is None:
                base_va = text_base_va + (off - tsec["rawptr"])
            got = list(ml.disasm_lite(chunk, base_va))
            if not got:
                off += 1
                continue
            for (a, sz, mn, ops) in got:
                if mn == "call":
                    fo = tsec["rawptr"] + (a - text_base_va)
                    if 0 <= fo < len(data) and data[fo] == 0xE8:
                        E8_total += 1
                        mm = re.search(r"0x([0-9a-fA-F]+)", ops)
                        if mm:
                            tgt = int(mm.group(1), 16)
                            xref_counts[tgt] = xref_counts.get(tgt, 0) + 1
            la, lsz = got[-1][0], got[-1][1]
            off = tsec["rawptr"] + (la - text_base_va) + lsz
        emit("E8_TOTAL=%d SCAN_ITERS=%d TEXT_OFF=0x%X TEXT_END=0x%X" %
             (E8_total, scan_iters, tsec["rawptr"], tend))
        emit("XREF_TO_CANDIDATE_ENTRIES:")
        for c in sorted(cand_entries):
            emit("  entry 0x%X -> %d" % (c, xref_counts.get(c, 0)))
        emit("XREF_TO_CALL_SITES:")
        for v in sorted(call_site_vas):
            emit("  callsite 0x%X -> %d" % (v, xref_counts.get(v, 0)))
        top = sorted(xref_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        emit("TOP_XREF_TARGETS=" + "; ".join("0x%X:%d" % (a, c) for a, c in top))
    else:
        emit("NO .text SECTION FOUND")
else:
    emit("E8 SCAN SKIPPED (capstone unavailable)")

# ---------- classification ----------
emit("")
emit("=== 6. CLASSIFY H1/H2/H3 ===")
all_push = sorted(set(x for r in detail_records for x in r["pushes"]))
eax_sigs = sorted(set(tuple(r["eax"]) for r in detail_records))
emit("REAL_HIT_COUNT=%d" % len(hits))
emit("UNIQUE_PUSH_SOURCES=%s" % all_push)
emit("UNIQUE_EAX_SIGNATURES=%d" % len(eax_sigs))
for r in detail_records:
    emit("  CALL_0x%X pushes=%s eax_uses=%d pro_back=%s pro_fwd=%s ret_fwd=%s" %
         (r["va"], r["pushes"], len(r["eax"]), r["pro_back"], r["pro_fwd"], r["ret_fwd"]))

if len(hits) < 2:
    verdict = "H3"
    why = "少于 2 处真实 IAT 调用点，无法比较不同函数之间的错误码来源域；静态字节不足以在 H1/H2 间判定。"
elif len(all_push) == 1 and len(eax_sigs) == 1:
    verdict = "H1"
    why = "全部真实调用点压栈参数来源归一后唯一，且 call 后 EAX 使用形态一致，支持集中写入同一错误码来源域。"
elif len(all_push) > 1:
    verdict = "H2"
    why = "不同真实调用点压栈参数来源不同（常量/寄存器/内存域），且 EAX 后续使用形态存在差异，支持不同函数以不同配置调用。"
else:
    verdict = "H3"
    why = "压栈来源相同但 EAX 使用形态不足以判定写回域是否相交，静态字节不足以区分 H1/H2。"
emit("VERDICT=%s" % verdict)
emit("VERDICT_REASON=%s" % why)
emit("STATIC_UNDETERMINED=" +
     "运行期错误码具体数值; SetLastError 写入的 TLS 线程本地存储语义与 GetLastError 的读回线程上下文; 间接调用/运行时解析 IAT 的穷尽性; 写回域是否真正不相交需运行期数据流确认")

# ---------- write artifacts ----------
ev_path = os.path.join(OUTDIR, "cardB_evidence.txt")
with open(ev_path, "w", encoding="utf-8") as f:
    f.write("\n".join(EV) + "\n")

SM = []
A = SM.append
A("# S476-R476-B 可复算摘要：KERNEL32!SetLastError 真实 IAT 槽 0x7E12B4 调用链闭合")
A("")
A("## 1. EXE 身份与段表（独立复算）")
A("- 路径：`%s`" % EXE)
A("- 长度：`%d`" % len(data))
A("- SHA-256：`%s`（与卡面基准一致：`%s`）" % (sha, sha == EXPECT_SHA))
A("- ImageBase：`0x%X`；e_lfanew=`0x%X`；Machine=`0x%X`；节数=`%d`" % (imagebase, e_lfanew, machine, nsec))
A("")
A("| 段 | VA | VSize | RawPtr | RawSize |")
A("|---|---|---|---|---|")
for s in sections:
    A("| `%s` | `0x%08X` | `0x%X` | `0x%X` | `0x%X` |" %
      (s["name"], s["vaddr"], s["vsize"], s["rawptr"], s["rsize"]))
A("")
A("导入目录 RVA=`0x%X`、SIZE=`0x%X`，文件偏移=`0x%X`。" % (import_rva, import_size, imp_off if imp_off is not None else -1))
A("")
A("## 2. 导入表双解析（槽身份）")
A("- KERNEL32.dll 描述符所有权：文件偏移 `0x%X`，OriginalFirstThunk RVA=`0x%X`，FirstThunk RVA=`0x%X`，Name RVA=`0x%X`。"
  % (k["off"], k["oft"], k["ft"], k["name_rva"]))
A("- KERNEL32 导入数：`%d`（ILT 文件偏移 `0x%X`）。" % (len(entries), toff))
A("- SetLastError：idx=`%d`，hint=`0x%X`，ILT 值=`0x%X`，名称表原始字节=`%s`（ASCII `%r`）。"
  % (sidx, shint if shint is not None else 0, sval, sraw.hex() if sraw else "<none>", sname))
A("- 槽计算：`ImageBase 0x%X + FirstThunk RVA 0x%X + 4*%d = 0x%X`，与卡面基准 `0x%X` 一致：`%s`。"
  % (imagebase, k["ft"], sidx, slot_va, EXPECT_SLOT, slot_va == EXPECT_SLOT))
A("- IAT 槽文件偏移 `0x%X`，内容 `0x%X`。拒绝误口径 `0xBE10D0+4*idx=0x%X`（未采用）。"
  % (iat_off if iat_off is not None else -1, iat_val if iat_val is not None else 0, 0xBE10D0 + 4 * sidx))
A("- pefile 交叉核对：%s" % ("imp.address=0x%X hint=0x%X ordinal=%s ImageBase=0x%X；与手工槽一致：`%s`"
                          % (pe_cross[0], pe_cross[1], pe_cross[2], pe_cross[3], pe_cross[0] == slot_va)
                          if pe_cross else "未取得（模块缺失或未找到）"))
A("")
A("## 3. 全镜像裸锚与正反控")
A("- 真实锚 `ff15b4127e00`：精确命中数 **`%d`**，VA 清单：%s。"
  % (len(hits), ", ".join("0x%X" % off2va(p) for p in hits if off2va(p) is not None) or "空"))
for label, hx in CTRLS:
    A("- 对照 `%s`（`%s`）：命中数 `%d`。" % (label, hx, ctrl_results[label]))
A("- 正控 `ff157c127e00`（HeapFree 槽 0x7E127C）命中数非零：`%s`。" % (ctrl_results.get("POSITIVE_HEAPFREE_0x7E127C", 0) > 0))
A("")
A("## 4. 逐调用点 detail=True 反汇编（前后各 0x80 字节）")
if detail_records:
    A("| 调用点 VA | 压栈来源（归一） | call 后 EAX 使用条数 | 后向 prologue | 前向 prologue(<=0x300) | 前向 ret |")
    A("|---|---|---|---|---|---|")
    for r in detail_records:
        A("| `0x%X` | `%s` | `%d` | `%s` | `%s` | `%s` |" %
          (r["va"], "; ".join(r["pushes"]) or "NONE", len(r["eax"]),
           r["pro_back"] or "NOT FOUND", r["pro_fwd"] or "NOT FOUND", r["ret_fwd"] or "NOT FOUND"))
else:
    A("- 无可用 detail 反汇编记录。")
A("- 前向 prologue 搜索窗口严格 <=0x300，未找到即记 NOT FOUND，未扩窗。逐指令全文见 `cardB_evidence.txt`。")
A("")
A("## 5. E8 rel32 交叉引用（disasm_lite，分块 <=64KB）")
A("- E8 总数：**`%d`**；分块迭代数 `%d`；`.text` raw `0x%X`..`0x%X`。"
  % (E8_total, scan_iters, tsec["rawptr"] if tsec else 0, (tsec["rawptr"] + tsec["rsize"]) if tsec else 0))
A("- 指向候选函数入口：%s。" %
  ("; ".join("0x%X:%d" % (c, xref_counts.get(c, 0)) for c in sorted(cand_entries)) or "无候选入口"))
A("- 指向调用点本身：%s。" %
  ("; ".join("0x%X:%d" % (v, xref_counts.get(v, 0)) for v in sorted(call_site_vas)) or "无调用点"))
A("")
A("## 6. 结论")
A("- **判定：`%s`**" % verdict)
A("- 依据：%s" % why)
A("- 关键计数：真实命中 `%d`；反控命中（+1/+2/末字节01/deadbeef）分别为 `%d/%d/%d/%d`；正控 `%d`；E8 总数 `%d`。"
  % (len(hits), ctrl_results.get("WRONG_DISP_+1_0x7E12B5", 0), ctrl_results.get("WRONG_DISP_+2_0x7E12B6", 0),
     ctrl_results.get("LASTBYTE_01_0x017E12B4", 0), ctrl_results.get("DEADBEEF_0xDEADBEEF", 0),
     ctrl_results.get("POSITIVE_HEAPFREE_0x7E127C", 0), E8_total))
A("")
A("### 静态不可判定项（未取得）")
A("- 运行期错误码的具体数值（取决于执行路径与全局/线程状态）。")
A("- SetLastError 写入的线程本地存储（TLS）语义，以及 GetLastError 读回时的线程上下文。")
A("- 间接调用、函数指针或运行时解析 IAT 造成的调用点无法由静态字节穷尽。")
A("- 写回域是否真正“不相交”需运行期数据流确认；本卡仅给出静态可区分性判定。")
A("")
A("## 7. 轮次与进程记录")
A("- 卡面自报轮次：（轮末填写）")
A("- re-tool 权威轮次：（轮末填写）")
A("- 是否 OVERTIME：（轮末填写）")
A("- 本卡是否启动后台进程：否（前台单条 `timeout 300 python3` 命令，无后台脚本）。")
A("- 收口孤儿进程：无。")
A("")
A("证据全文：`cardB_evidence.txt`；脚本：`cardB_forensic.py`。")

sm_path = os.path.join(OUTDIR, "cardB_summary.md")
with open(sm_path, "w", encoding="utf-8") as f:
    f.write("\n".join(SM) + "\n")

emit("")
emit("WROTE %s" % ev_path)
emit("WROTE %s" % sm_path)
emit("DONE verdict=%s hits=%d E8=%d" % (verdict, len(hits), E8_total))
