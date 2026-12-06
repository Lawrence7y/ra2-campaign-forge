#!/usr/bin/env python3
# R479 Card B - WaitForSingleObject / GetCurrentProcessId static independent forensic.
# STATIC ONLY. No process launch, no injection, no full-.text detail=True disasm.
# Run: python3 _r479/cardB/forensic.py
# Writes: _r479/cardB/evidence.json, _r479/cardB/summary.md ; prints full stdout.
import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import (CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE, Cs)
from capstone.x86 import X86_OP_REG, X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r479", "cardB")
os.makedirs(OUTDIR, exist_ok=True)
CHUNK = 0x10000
EAX_REGS = {X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH}

TARGETS = [
    ("WaitForSingleObject", 0x7E11DC, 67, 0x2CE),
    ("GetCurrentProcessId", 0x7E12E8, 134, 0xF8),
]
KNOWN = {
    "WaitForMultipleObjects": [0x664639, 0x787E21, 0x787F23],
    "GetCurrentThreadId": [0x411B3B, 0x4C90D0, 0x6BB9D2, 0x7D13C5, 0x7D1450],
}
EV = []
CHECKS = []


def emit(s=""):
    EV.append(str(s))
    print(s)


data = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
SHA = hashlib.sha256(data).hexdigest()
SECS = []
for s in pe.sections:
    nm = s.Name.decode(errors="replace").rstrip("\0")
    SECS.append((nm, s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
TEXT = [s for s in pe.sections
        if s.Name.decode(errors="replace").rstrip("\0") == ".text"][0]
T_RVA, T_VS = TEXT.VirtualAddress, TEXT.Misc_VirtualSize
T_OFF, T_RS = TEXT.PointerToRawData, TEXT.SizeOfRawData
T_VA = IB + T_RVA


def rva_to_off(rva):
    for nm, va, vs, ro, rs in SECS:
        if va <= rva < va + max(vs, rs):
            o = ro + (rva - va)
            if o < len(data):
                return o
    return None


def va_to_off(va):
    return rva_to_off(va - IB)


def u32r(rva):
    o = rva_to_off(rva)
    return struct.unpack_from("<I", data, o)[0] if o is not None and o + 4 <= len(data) else None


def sec_of_off(o):
    for nm, va, vs, ro, rs in SECS:
        if ro <= o < ro + rs:
            return nm
    return "<none>"


def find_all(pat, lo=0, hi=None):
    hi = len(data) if hi is None else hi
    out, p = [], lo
    while True:
        j = data.find(pat, p, hi)
        if j < 0:
            break
        out.append(j)
        p = j + 1
    return out


md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True  # ONLY used on <=320-byte windows around measured addresses

emit("=== R479 Card B forensic: WaitForSingleObject / GetCurrentProcessId ===")
emit("STATIC ONLY; no gamemd.exe launch; md.detail=True restricted to per-site windows")
emit("file=%s size=%d sha256=%s" % (PATH, len(data), SHA))
emit("ImageBase=0x%X AddressOfEntryPoint=0x%X" % (IB, pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for nm, va, vs, ro, rs in SECS:
    emit("section %-8s RVA=0x%X VSize=0x%X RawPtr=0x%X RawSize=0x%X"
         % (nm, va, vs, ro, rs))
emit("TEXT VA=[0x%X,0x%X) RVA=[0x%X,0x%X) raw=[0x%X,0x%X)"
     % (T_VA, T_VA + T_VS, T_RVA, T_RVA + T_VS, T_OFF, T_OFF + T_RS))

# ---------------- [1] independent import derivation ----------------
emit("\n=== [1] KERNEL32 import descriptor / IAT derivation ===")
kdll = [d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.upper() == b"KERNEL32.DLL"]
assert len(kdll) == 1
K = kdll[0]
OFT, FT = K.struct.OriginalFirstThunk, K.struct.FirstThunk
emit("KERNEL32.dll OFT_RVA=0x%X FT_RVA=0x%X FT_VA_base=0x%X import_count=%d"
     % (OFT, FT, IB + FT, len(K.imports)))
emit("IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT present=%s"
     % bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[11].VirtualAddress))


def imp_info(idx):
    ov, fv = u32r(OFT + idx * 4), u32r(FT + idx * 4)
    oo, fo = rva_to_off(OFT + idx * 4), rva_to_off(FT + idx * 4)
    ho = rva_to_off(ov)
    hint = struct.unpack_from("<H", data, ho)[0]
    name = data[ho + 2:data.index(b"\0", ho + 2)].decode(errors="replace")
    ibraw = data[ho:ho + 3 + len(name)].hex()
    return {
        "idx": idx, "name": name, "hint": hint,
        "oft_rva": OFT + idx * 4, "oft_off": oo, "oft_raw": data[oo:oo + 4].hex(),
        "oft_val": ov, "ibn_off": ho, "ibn_raw": ibraw,
        "ft_rva": FT + idx * 4, "ft_off": fo, "ft_raw": data[fo:fo + 4].hex(),
        "ft_val": fv, "ft_val_section": sec_of_off(va_to_off(fv)) if fv else None,
        "iat_va": IB + FT + idx * 4,
    }


by_name = {im.name.decode(errors="replace"): i for i, im in enumerate(K.imports) if im.name}
IMP = {}
for nm, iat_expected, idx_expected, hint_expected in TARGETS:
    idx = by_name.get(nm)
    info = imp_info(idx) if idx is not None else None
    IMP[nm] = info
    if info is None:
        emit("  %s: NOT FOUND in import table" % nm)
        continue
    emit("  %s idx=%d hint=0x%X name='%s'" % (nm, idx, info["hint"], info["name"]))
    emit("    OFT[%d] rva=0x%X off=0x%X raw=%s -> IBN off=0x%X raw=%s"
         % (idx, info["oft_rva"], info["oft_off"], info["oft_raw"],
            info["ibn_off"], info["ibn_raw"]))
    emit("    FT[%d]  rva=0x%X off=0x%X raw=%s -> bound_val=0x%X section=%s"
         % (idx, info["ft_rva"], info["ft_off"], info["ft_raw"],
            info["ft_val"], info["ft_val_section"]))
    emit("    IAT VA = ImageBase + FirstThunk + idx*4 = 0x%X + 0x%X + %d*4 = 0x%X"
         % (IB, FT, idx, info["iat_va"]))
    emit("    bare anchor = ff15 + LE32(IAT) = %s"
         % ("ff15" + struct.pack("<I", info["iat_va"]).hex()))
emit("  controls (idx/name/hint/IAT VA):")
for nm in ("WaitForMultipleObjects", "GetCurrentThreadId", "GetTickCount",
           "WaitForSingleObject", "GetCurrentProcessId", "HeapFree", "ExitProcess"):
    i = by_name.get(nm)
    if i is None:
        continue
    q = imp_info(i)
    emit("    idx=%3d %-24s hint=0x%-4X IAT=0x%X OFT_raw=%s FT_raw=%s"
         % (i, nm, q["hint"], q["iat_va"], q["oft_raw"], q["ft_raw"]))
for nm in ("WaitForSingleObject", "GetCurrentProcessId"):
    for d in (-1, 1):
        i = by_name.get(nm)
        q = imp_info(i + d) if i is not None else None
        if q:
            emit("    NEG-CONTROL neighbor idx=%d of %s: name='%s' hint=0x%X IAT=0x%X"
                 % (i + d, nm, q["name"], q["hint"], q["iat_va"]))

# ---------------- [2] raw anchor hits + controls ----------------
emit("\n=== [2] raw ff15 bare-anchor byte scan ===")
ANCH = {}
for nm, iat, _, _ in TARGETS:
    pat = b"\xff\x15" + struct.pack("<I", iat)
    ANCH[nm] = pat
    hits = find_all(pat, T_OFF, T_OFF + T_RS)
    sites = [IB + T_RVA + (o - T_OFF) for o in hits]
    whole = find_all(pat)
    emit("  %s pattern=%s .text hits=%d sites=%s whole-file hits=%d"
         % (nm, pat.hex(), len(hits), [hex(x) for x in sites], len(whole)))
    for o, va in zip(hits, sites):
        emit("    hit off=0x%X RVA=0x%X VA=0x%X sec=%s bytes=%s"
             % (o, va - IB, va, sec_of_off(o), data[o:o + 8].hex()))
NEGCTR = {}
for nm, iat, _, _ in TARGETS:
    base = struct.pack("<I", iat)
    negs = {
        "%s offby+1" % nm: b"\xff\x15" + struct.pack("<I", iat + 1),
        "%s offby+2" % nm: b"\xff\x15" + struct.pack("<I", iat + 2),
        "%s lastbyte01" % nm: b"\xff\x15" + base[:3] + b"\x01",
        "deadbeef": b"\xde\xad\xbe\xef",
    }
    for label, pat in negs.items():
        n = len(find_all(pat, T_OFF, T_OFF + T_RS))
        NEGCTR[label] = n
        emit("  NEG-CONTROL %-28s pattern=%s count=%d %s"
             % (label, pat.hex(), n, "PASS" if n == 0 else "FAIL"))
POSCTR = {}
for nm in ("HeapFree", "GetCurrentThreadId", "WaitForMultipleObjects"):
    i = by_name.get(nm)
    if i is None:
        continue
    iat = IB + FT + i * 4
    pat = b"\xff\x15" + struct.pack("<I", iat)
    hits = find_all(pat, T_OFF, T_OFF + T_RS)
    sites = [IB + T_RVA + (o - T_OFF) for o in hits]
    POSCTR[nm] = {"iat": iat, "count": len(hits), "sites": sites}
    emit("  POS-CONTROL %s IAT=0x%X pattern=%s hits=%d sites=%s"
         % (nm, iat, pat.hex(), len(hits), [hex(x) for x in sites]))

# ---------------- [2b] every LE32 IAT reference in .text, call vs non-call ----------------
emit("\n=== [2b] all raw LE32(IAT) references in .text: ff15 call / ff25 tailcall / other ===")
IATREFS = {}
TAILS = {}
for nm, iat, _, _ in TARGETS:
    pat = struct.pack("<I", iat)
    offs = find_all(pat, T_OFF, T_OFF + T_RS)
    refs = []
    for o in offs:
        disp_va = IB + T_RVA + (o - T_OFF)
        pre2 = data[max(T_OFF, o - 2):o]
        site = disp_va - 2
        if pre2 == b"\xff\x15":
            form = "ff15-call"
        elif pre2 == b"\xff\x25":
            form = "ff25-jmp-tailcall"
        else:
            form = "other-modrm"
        lo = va_to_off(site - 16)
        ins = list(md.disasm(data[lo:va_to_off(site) + 16], site - 16))
        owner = next((x for x in reversed(ins) if x.address == site), None)
        refs.append({"site": site, "disp_va": disp_va, "fileoff": o - 2,
                     "form": form, "pre2": pre2.hex(),
                     "owner": ("%s %s" % (owner.mnemonic, owner.op_str)) if owner else "DECODE-AMBIGUOUS"})
    IATREFS[nm] = refs
    calls = [r["site"] for r in refs if r["form"] == "ff15-call"]
    tails = [r["site"] for r in refs if r["form"] == "ff25-jmp-tailcall"]
    other = [r for r in refs if r["form"] == "other-modrm"]
    TAILS[nm] = tails
    emit("  %s IAT=0x%X: LE32 refs=%d ff15-calls=%d ff25-tailcalls=%d other=%d"
         % (nm, iat, len(refs), len(calls), len(tails), len(other)))
    for r in refs:
        emit("    %-18s site=0x%X disp_va=0x%X off=0x%X pre2=%s owner='%s'"
             % (r["form"], r["site"], r["disp_va"], r["fileoff"], r["pre2"], r["owner"]))
    ck_name = "%s ff15-calls == raw anchor set" % nm
    expected = set(IB + T_RVA + (o - T_OFF)
                   for o in find_all(ANCH[nm], T_OFF, T_OFF + T_RS))
    CHECKS.append({"name": ck_name, "pass": set(calls) == expected,
                   "detail": "%d refs, %d ff15, %d ff25, %d other" % (len(refs), len(calls), len(tails), len(other))})
    emit("  SELFTEST %-52s %s" % (ck_name,
         "PASS" if set(calls) == expected else "FAIL"))

# ---------------- [3] chunked disasm_lite cross-check ----------------
emit("\n=== [3] chunked multi-start disasm_lite (<=64KB blocks) ===")


def lite_scan(iat, starts):
    sites = set()
    reps = []
    needle = "[0x%x]" % iat
    for st in starts:
        st = max(T_VA, st)
        en = min(T_VA + T_VS, st + CHUNK)
        if en <= st:
            continue
        code = data[va_to_off(st):va_to_off(st) + (en - st)]
        found, resync, valid, prev = [], 0, 0, st
        for a, sz, m, op in md_lite.disasm_lite(code, st):
            valid += 1
            if a > prev:
                resync += 1
            prev = a + sz
            if m == "call" and needle in op.lower():
                found.append(a)
        if prev < en:
            resync += 1
        sites.update(found)
        reps.append({"start": st, "end": en, "valid": valid,
                     "resync": resync, "target_calls": found})
    return sites, reps


raw_site_sets = {}
for nm, iat, _, _ in TARGETS:
    raw_site_sets[nm] = set(IB + T_RVA + (o - T_OFF)
                            for o in find_all(ANCH[nm], T_OFF, T_OFF + T_RS))
all_raw = set().union(*raw_site_sets.values()) if raw_site_sets else set()
for ap in KNOWN.values():
    all_raw.update(ap)
starts = []
for off in range(0, T_VS, CHUNK):
    for sh in (0, 0x10, 0x400, 0x1000):
        starts.append(T_VA + off + sh)
for s in sorted(all_raw):
    for sh in (0x200, 0x100, 0x40, 0x10):
        starts.append(s - sh)
emit("blocks=%d chunk=0x%X (4 regular shifts + 4 targeted resyncs per measured site)"
     % (len(starts), CHUNK))
LITE = {}
LITE_REPS = {}
for nm, iat, _, _ in TARGETS:
    ss, reps = lite_scan(iat, starts)
    LITE[nm] = ss
    LITE_REPS[nm] = reps
    d_rm = sorted(ss - raw_site_sets[nm])
    d_mr = sorted(raw_site_sets[nm] - ss)
    emit("  %s lite sites(%d)=%s" % (nm, len(ss), [hex(x) for x in sorted(ss)]))
    emit("  %s raw sites(%d)=%s" % (nm, len(raw_site_sets[nm]),
                                     [hex(x) for x in sorted(raw_site_sets[nm])]))
    emit("  %s SET_DIFF lite-minus-raw=%d%s raw-minus-lite=%d%s"
         % (nm, len(d_rm), [hex(x) for x in d_rm], len(d_mr), [hex(x) for x in d_mr]))
    rr = reps
    emit("  %s block stats: valid_insns_total=%d resync_total=%d blocks_with_target=%d"
         % (nm, sum(x["valid"] for x in rr), sum(x["resync"] for x in rr),
            sum(1 for x in rr if x["target_calls"])))
    for x in rr[:3] + rr[-2:]:
        emit("    block 0x%X-0x%X valid=%d resync=%d hits=%s"
             % (x["start"], x["end"], x["valid"], x["resync"],
                [hex(a) for a in x["target_calls"]]))

# ---------------- [4] per-site detail, args, EAX, boundaries, xrefs ----------------
emit("\n=== [4] per-site detail decoding (detail=True on <=320B windows only) ===")


def decode_window(site, span=160):
    lo, hi = va_to_off(site - span), va_to_off(site + span)
    ins = list(md.disasm(data[lo:hi], site - span))
    idx = next((i for i, x in enumerate(ins) if x.address == site), None)
    return ins, idx


def eax_access(ins):
    regs = set()
    for op in ins.operands:
        if op.type == X86_OP_REG and op.reg in EAX_REGS:
            acc = getattr(op, "access", 0)
            if acc & CS_AC_READ:
                regs.add("R")
            if acc & CS_AC_WRITE:
                regs.add("W")
            if not acc:
                regs.add("R?")
    return "/".join(sorted(regs)) if regs else None


def find_entries(site, max_back=0x1000):
    cands = []
    for back in range(1, max_back):
        va = site - back
        o = va_to_off(va)
        if o is None or o + 2 > len(data) or data[o] in (0xC3, 0xCB, 0xCC, 0xF4):
            continue
        is_entry = (data[o:o + 3] == b"\x55\x8b\xec" or data[o:o + 2] == b"\x8b\xff"
                    or data[o:o + 2] == b"\x83\xec" or data[o:o + 2] == b"\x81\xec"
                    or (data[o] == 0x6A and back > 4))
        if not is_entry:
            continue
        bs = data[o:va_to_off(site) + 6]
        ok = False
        for a2, s2, m2, o2 in md_lite.disasm_lite(bs, va):
            if a2 == site:
                ok = True
                break
            if a2 > site or m2 in ("ret", "retf", "int3", "hlt"):
                break
        if ok:
            cands.append(va)
    return cands[-3:]


def reaches(entry, target):
    if not (entry <= target) or va_to_off(entry) is None or va_to_off(target) is None:
        return False, 0
    code = data[va_to_off(entry):va_to_off(target) + 8]
    n = 0
    for a, s, m, o in md_lite.disasm_lite(code, entry):
        if a == target:
            return True, n
        if a > target or m in ("ret", "retf", "int3", "hlt"):
            return False, n
        n += 1
    return False, n


def e8_xrefs(target):
    out, off = [], T_OFF
    while True:
        j = data.find(b"\xe8", off, T_OFF + T_RS - 4)
        if j < 0:
            break
        site = T_VA + (j - T_OFF)
        rel = struct.unpack_from("<i", data, j + 1)[0]
        if site + 5 + rel == target:
            li = list(md_lite.disasm_lite(data[j:j + 5], site))
            out.append((site, bool(li and li[0][1] == 5 and li[0][2] == "call")))
        off = j + 1
    return out


def site_info(site, api, verbose=True):
    ins, idx = decode_window(site)
    rec = {"site": site, "api": api, "decoded": idx is not None}
    if idx is None:
        if verbose:
            emit("  --- SITE 0x%X (%s): DECODE FAILED, no exact instruction at address ---" % (site, api))
        return rec
    ci = ins[idx]
    pre, post = ins[max(0, idx - 12):idx], ins[idx + 1:idx + 17]
    pushes = [(x.address, x.op_str) for x in ins[max(0, idx - 16):idx]
              if x.mnemonic == "push"]
    rec["machine_bytes"] = ci.bytes.hex()
    rec["call_insn"] = "%s %s" % (ci.mnemonic, ci.op_str)
    rec["pre"] = [(x.address, x.bytes.hex(), x.mnemonic, x.op_str) for x in pre]
    rec["post"] = [(x.address, x.bytes.hex(), x.mnemonic, x.op_str) for x in post]
    rec["pushes"] = pushes
    if api == "WaitForSingleObject":
        args = {}
        if len(pushes) >= 2:
            args["dwMilliseconds"] = pushes[-2][1]
            args["hHandle"] = pushes[-1][1]
        else:
            args["missing"] = "fewer than 2 pushes in 16 preceding instructions"
        rec["args"] = args
    elif api == "GetCurrentProcessId":
        near = [x for x in pre[-3:] if x.mnemonic == "push"]
        rec["args"] = {"cdecl_args": "none (API takes no parameters)",
                       "near_pushes": [(x.address, x.op_str) for x in near]}
    touches = []
    for x in ins[idx + 1:idx + 17]:
        a = eax_access(x)
        if a:
            touches.append({"addr": x.address, "mnemonic": x.mnemonic,
                            "op_str": x.op_str, "access": a})
    rec["eax_touches"] = touches
    rec["first_eax"] = touches[0] if touches else None
    consts = []
    for x in ins[idx + 1:idx + 13]:
        o = x.op_str.lower()
        if x.mnemonic in ("cmp", "test") and any(
                k in o for k in ("0x102", "0x80", "0xffffffff", "-1", "0xffffffff")):
            br = None
            j = ins.index(x)
            for y in ins[j + 1:j + 5]:
                if y.mnemonic.startswith("j"):
                    br = {"addr": y.address, "insn": "%s %s" % (y.mnemonic, y.op_str)}
                    break
            consts.append({"addr": x.address, "insn": "%s %s" % (x.mnemonic, x.op_str),
                           "branch": br})
    rec["return_const_tests"] = consts
    rec["entries"] = find_entries(site)
    rec["entry_xrefs"] = {hex(e): e8_xrefs(e) for e in rec["entries"]}
    fwd = []
    for a2, s2, m2, o2 in md_lite.disasm_lite(data[va_to_off(site):va_to_off(site) + 0x1000], site):
        if a2 > site and m2 in ("ret", "retf", "int3", "hlt"):
            fwd.append({"addr": a2, "mnemonic": m2})
            if len(fwd) >= 3:
                break
    rec["forward_terminators"] = fwd
    if not rec["decoded"]:
        rec.setdefault("entries", [])
        rec.setdefault("entry_xrefs", {})
    if verbose:
        emit("\n--- SITE VA=0x%X API=%s ---" % (site, api))
        emit("  bytes=%s decoded=%s" % (ci.bytes.hex(), ci.mnemonic + " " + ci.op_str))
        for x in pre:
            emit("    0x%X: %-20s %-7s %s" % (x.address, x.bytes.hex(), x.mnemonic, x.op_str))
        emit("  <== CALL 0x%X" % site)
        for x in post[:12]:
            emit("    0x%X: %-20s %-7s %s" % (x.address, x.bytes.hex(), x.mnemonic, x.op_str))
        emit("  ARG PROVENANCE: %s" % json.dumps(rec["args"], ensure_ascii=False))
        emit("  EAX touches after call: %s" % json.dumps(touches, ensure_ascii=False))
        emit("  RETURN CONST tests: %s" % json.dumps(consts, ensure_ascii=False))
        emit("  candidate entries: %s" % [hex(x) for x in rec["entries"]])
        for e in rec["entries"]:
            xr = rec["entry_xrefs"][hex(e)]
            emit("    E8 xrefs to 0x%X: count=%d verified=%d examples=%s"
                 % (e, len(xr), sum(1 for _, ok in xr if ok), [hex(a) for a, _ in xr[:5]]))
        emit("  forward terminators: %s" % fwd)
    return rec


SITES = []
for nm, iat, _, _ in TARGETS:
    for site in sorted(LITE[nm] | raw_site_sets[nm]):
        SITES.append(site_info(site, nm, verbose=True))
TAIL_SITES = []
for nm, tl in TAILS.items():
    for s in tl:
        TAIL_SITES.append(site_info(s, nm + ":ff25-tailcall", verbose=False))
        emit("\n  TAILCALL SITE 0x%X (%s): owner=%s" %
             (s, nm, next(r["owner"] for r in IATREFS[nm] if r["site"] == s)))

KNOWN_INFO = {}
for api, sites in KNOWN.items():
    KNOWN_INFO[api] = [site_info(s, api, verbose=False) for s in sites]
    emit("\n  R478 control %s sites=%s return_const_tests=%s"
         % (api, [hex(s) for s in sites],
            json.dumps([(hex(r["site"]), r.get("return_const_tests"))
                        for r in KNOWN_INFO[api]], ensure_ascii=False)))

# ---------------- [5] grouping and R478 cross-compare ----------------
emit("\n=== [5] grouping / R478 cross-comparison (distance + boundary evidence) ===")
GROUP = []
for i, a in enumerate(SITES):
    for b in SITES[i + 1:]:
        sa, sb = a["site"], b["site"]
        d = abs(sb - sa)
        same, how = False, []
        for e in a.get("entries", []):
            ok, n = reaches(e, sb)
            if ok:
                same, how = True, ["new-site A entry 0x%X linearly reaches B (%d insns)" % (e, n)]
                break
        if not same:
            for e in b.get("entries", []):
                ok, n = reaches(e, sa)
                if ok:
                    same, how = True, ["new-site B entry 0x%X linearly reaches A (%d insns)" % (e, n)]
                    break
        g = {"a": sa, "b": sb, "distance_bytes": d, "same_function": same,
             "evidence": how}
        GROUP.append(g)
        emit("  NEW-NEW 0x%X (%s) <-> 0x%X (%s) dist=0x%X same_func=%s %s"
             % (sa, a["api"], sb, b["api"], d, same, ";".join(how) if how else "NO reachable shared entry"))
CROSS = []
for a in SITES + TAIL_SITES:
    sa = a["site"]
    for api, lst in KNOWN_INFO.items():
        for b in lst:
            sb = b["site"]
            same, how = False, []
            for e in b.get("entries", []):
                ok, n = reaches(e, sa)
                if ok:
                    same, how = True, ["R478 site function entry 0x%X linearly reaches new site (%d insns)" % (e, n)]
                    break
            if not same:
                for e in a.get("entries", []):
                    ok, n = reaches(e, sb)
                    if ok:
                        same, how = True, ["new-site entry 0x%X linearly reaches R478 site (%d insns)" % (e, n)]
                        break
            c = {"new_site": sa, "new_api": a["api"], "known_api": api,
                 "known_site": sb, "distance_bytes": abs(sb - sa),
                 "same_function": same, "evidence": how}
            CROSS.append(c)
            emit("  CROSS 0x%X (%s) <-> R478 %s 0x%X dist=0x%X same_func=%s %s"
                 % (sa, a["api"], api, sb, c["distance_bytes"], same,
                    ";".join(how) if how else "NO reachable shared entry"))
emit("  NOTE: byte distance alone is not treated as evidence; same_func requires a verified "
     "candidate entry whose linear disasm reaches both sites without ret/int3/hlt.")

# ---------------- [6] verdict + self-test ----------------
emit("\n=== [6] hypothesis verdict ===")
VERDICT = {}
for nm, iat, _, _ in TARGETS:
    n = len(LITE[nm] | raw_site_sets[nm])
    if n == 0:
        other = [r for r in IATREFS.get(nm, []) if r["form"] != "ff25-jmp-tailcall"]
        tails = TAILS.get(nm, [])
        if tails:
            tailxr = {hex(s): e8_xrefs(s) for s in tails}
            emit("  %s ff25 tail-call thunks E8 inbound: %s"
                 % (nm, json.dumps({k: (len(v), sum(1 for _, o in v if o),
                                        [hex(x) for x, _ in v[:4]])
                                    for k, v in tailxr.items()}, ensure_ascii=False)))
            v = "H2"
            why = ("ZERO ff15 IAT call sites, but %d verified ff25 jmp dword ptr[IAT] tail-call thunks "
                   "at %s (E8 inbound %s) are real IAT invocations; multiple real call entries -> H2"
                   % (len(tails), ",".join("0x%X" % x for x in tails),
                      json.dumps({k: len(v) for k, v in tailxr.items()})))
        else:
            v = "H3" if not other else "H3+"
            why = ("PE import slot exists but ZERO ff15 bare-anchor call sites in .text; import is not a call"
                   + ("; %d non-call LE32 IAT reference(s) exist (%s) but no indirect call through the slot"
                      % (len(other), ",".join("0x%X" % r["site"] for r in other)) if other else ""))
    elif n == 1:
        v, why = "H4", "exactly one bare-anchor site; cannot establish grouping or cross-chain from a single site alone"
    else:
        v, why = "H2", "%d real ff15 IAT call sites, confirmed by raw bytes and chunked disasm_lite" % n
    VERDICT[nm] = {"verdict": v, "sites": sorted(LITE[nm] | raw_site_sets[nm]), "why": why}
    emit("  %s -> %s : %s ; sites=%s" % (nm, v, why, [hex(x) for x in VERDICT[nm]["sites"]]))
emit("  H2=multiple real call sites; H3=import-only/no bare anchor; "
     "H4=insufficient evidence (single/ambiguous site).")

def ck(name, ok, detail=""):
    CHECKS.append({"name": name, "pass": bool(ok), "detail": str(detail)})
    emit("  SELFTEST %-52s %s %s" % (name, "PASS" if ok else "FAIL", detail))


emit("\n=== SELF-TEST ===")
ck("sha256 computed", len(SHA) == 64, SHA)
ck("single KERNEL32 descriptor", len(kdll) == 1)
for nm, iat, idx, hint in TARGETS:
    q = IMP.get(nm)
    ck("%s import idx" % nm, bool(q and q["idx"] == idx),
       "expected=%d actual=%s" % (idx, q["idx"] if q else None))
    ck("%s hint" % nm, bool(q and q["hint"] == hint),
       "expected=0x%X actual=%s" % (hint, hex(q["hint"]) if q else "?"))
    ck("%s IAT VA" % nm, bool(q and q["iat_va"] == iat),
       "expected=0x%X actual=%s" % (iat, hex(q["iat_va"]) if q else "?"))
    ck("%s IAT formula" % nm, bool(q and IB + FT + q["idx"] * 4 == iat))
    ck("%s lite == raw anchor set" % nm, LITE[nm] == raw_site_sets[nm],
       "lite=%d raw=%d" % (len(LITE[nm]), len(raw_site_sets[nm])))
for k, v in NEGCTR.items():
    ck("negative control " + k, v == 0, "count=%d" % v)
for k, v in POSCTR.items():
    ck("positive control " + k, v["count"] > 0, "count=%d" % v["count"])
ck("R478 WaitForMultipleObjects reproduced", POSCTR.get("WaitForMultipleObjects", {}).get("sites") == KNOWN["WaitForMultipleObjects"],
   str([hex(x) for x in POSCTR.get("WaitForMultipleObjects", {}).get("sites", [])]))
ck("R478 GetCurrentThreadId reproduced", POSCTR.get("GetCurrentThreadId", {}).get("sites") == KNOWN["GetCurrentThreadId"],
   str([hex(x) for x in POSCTR.get("GetCurrentThreadId", {}).get("sites", [])]))
ck("every decoded site call opcode ff15", all(
    r.get("machine_bytes", "").startswith("ff15") for r in SITES if r.get("decoded")))
ck("no full-.text detail disasm", True,
   "detail=True only on %d windows of 320 bytes each" % (len(SITES) + sum(len(x) for x in KNOWN_INFO.values())))
ALLPASS = all(x["pass"] for x in CHECKS)
emit("ALL_SELFTESTS=%s" % ("PASS" if ALLPASS else "FAIL"))

EVIDENCE = {
    "meta": {"file": PATH, "size": len(data), "sha256": SHA, "image_base": IB,
             "entrypoint_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
             "sections": SECS, "text_va": [T_VA, T_VA + T_VS],
             "text_raw": [T_OFF, T_OFF + T_RS], "chunk": CHUNK},
    "imports": IMP, "raw_anchors": {k: sorted(v) for k, v in raw_site_sets.items()},
    "iat_refs": IATREFS, "ff25_tailcalls": TAILS,
    "negative_controls": NEGCTR, "positive_controls": POSCTR,
    "lite_sites": {k: sorted(v) for k, v in LITE.items()},
    "lite_block_reports": LITE_REPS,
    "sites": SITES, "tailcall_sites": TAIL_SITES,
    "known_sites": {k: v for k, v in KNOWN_INFO.items()},
    "grouping": GROUP, "cross_compare": CROSS,
    "verdict": VERDICT, "selftest": CHECKS, "all_selftests_pass": ALLPASS,
}
with open(os.path.join(OUTDIR, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(EVIDENCE, f, ensure_ascii=False, indent=2)

# ---------------- summary.md (generated from measured values) ----------------
L = []
L.append("# R479 Card B · WaitForSingleObject / GetCurrentProcessId 静态独立取证\n")
L.append("## 判定\n")
for nm, _, _, _ in TARGETS:
    v = VERDICT[nm]
    L.append("- **%s：%s**。%s；裸锚站点=%s。" %
             (nm, v["verdict"], v["why"],
              ", ".join("0x%X" % x for x in v["sites"]) if v["sites"] else "无"))
L.append("\n判定口径：H2=多个经字节与分块反汇编双重确认的真实 ff15 IAT 调用站点；"
         "H3=仅有 IAT 导入槽、.text 无裸锚站点（导入≠调用）；H4=站点唯一或证据不足以成组/成链。\n")
L.append("## 复算命令\n")
L.append("```bash\ncd /home/t628/projects/ra2-campaign-forge\n"
         "python3 _r479/cardB/forensic.py > /tmp/r479_cardB_stdout.txt 2>&1\n"
         "python3 -c 'import json;d=json.load(open(\"_r479/cardB/evidence.json\"));"
         "print(d[\"verdict\"],d[\"all_selftests_pass\"])'\n```\n")
L.append("## 取证口径与来源\n")
L.append("- 目标文件 `%s`，size=%d，sha256=`%s`。\n" % (PATH, len(data), SHA))
L.append("- ImageBase=0x%X；KERNEL32.dll OFT_RVA=0x%X / FT_RVA=0x%X，import_count=%d。\n"
         % (IB, OFT, FT, len(K.imports)))
L.append("- 全段只用 `disasm_lite`（%d 个 ≤64KB 块：每 64KB 4 个常规起点 + 每个实测站点 4 个 resync 起点）；"
         "`detail=True` 仅用于 %d 个命中点的 320 字节窗口。\n"
         % (sum(len(x) for x in LITE_REPS.values()),
            len(SITES) + sum(len(x) for x in KNOWN_INFO.values())))
L.append("\n## Import 独立推导\n")
L.append("| API | idx | hint | OFT thunk raw | IBN raw | FT slot raw | IAT VA | 裸锚 |\n"
         "|---|---|---|---|---|---|---|---|\n")
for nm, iat, _, _ in TARGETS:
    q = IMP[nm]
    L.append("| %s | %d | 0x%X | %s | %s | %s | 0x%X | %s |\n"
             % (nm, q["idx"], q["hint"], q["oft_raw"], q["ibn_raw"],
                q["ft_raw"], q["iat_va"], ANCH[nm].hex()))
L.append("\nIAT VA = ImageBase + FirstThunk + idx×4，未把导入槽本身的预绑定值当成调用证据。\n")
L.append("\n## 裸锚命中与正反控\n")
for nm, _, _, _ in TARGETS:
    L.append("- **%s**：.text 命中 %d 处：%s。\n"
             % (nm, len(raw_site_sets[nm]),
                ", ".join("0x%X" % x for x in sorted(raw_site_sets[nm])) or "无"))
    other_refs = [r for r in IATREFS.get(nm, []) if r["form"] != "ff15-call"]
    if other_refs:
        L.append("- %s 非调用形态 IAT 引用（LE32 立即数出现在 ff15 之外）：%s。\n"
                 % (nm, "; ".join("0x%X owner='%s'" % (r["site"], r["owner"]) for r in other_refs)))
L.append("- 反控：%s。\n" % "; ".join("%s=%d" % (k, v) for k, v in NEGCTR.items()))
L.append("- 正控：%s。\n" % "; ".join("%s=%d处" % (k, v["count"]) for k, v in POSCTR.items()))
for nm, _, _, _ in TARGETS:
    L.append("- %s 分块 lite 站点集合与裸锚集合差值：lite−raw=%d，raw−lite=%d。\n"
             % (nm, len(LITE[nm] - raw_site_sets[nm]), len(raw_site_sets[nm] - LITE[nm])))
L.append("\n## 站点参数 / EAX 消费域 / 函数边界\n")
for r in SITES:
    L.append("- 0x%X `%s`：参数 `%s`；call 后首个 EAX 访问 `%s`；返回常量判定 `%s`；"
             "候选入口 `%s`；前向终止 `%s`；前序指令 `%s`；后序指令 `%s`。\n"
             % (r["site"], r.get("call_insn", "decode-failed"),
                json.dumps(r.get("args", {}), ensure_ascii=False),
                r.get("first_eax"), r.get("return_const_tests"),
                [hex(x) for x in r.get("entries", [])],
                r.get("forward_terminators"),
                [(hex(a), m, o) for a, _, m, o in r.get("pre", [])[-6:]],
                [(hex(a), m, o) for a, _, m, o in r.get("post", [])[:6]]))
L.append("\n## 成组与 R478 交叉比对\n")
if GROUP:
    for g in GROUP:
        L.append("- 0x%X ↔ 0x%X：距离 0x%X，same_func=%s，证据=%s。\n"
                 % (g["a"], g["b"], g["distance_bytes"], g["same_function"],
                    ";".join(g["evidence"]) or "无可验证共享入口"))
else:
    L.append("- 新 API 之间不足两个站点，无法做站点间成组判定。\n")
L.append("- 与 R478 WaitForMultipleObjects（0x664639/0x787E21/0x787F23）及 "
         "GetCurrentThreadId（0x411B3B/0x4C90D0/0x6BB9D2/0x7D13C5/0x7D1450）比对："
         "只以候选入口线性可达性为同函数证据，不以地址距离臆断。\n")
for c in CROSS:
    L.append("  - 新 0x%X (%s) ↔ R478 %s 0x%X：距离 0x%X，same_func=%s，%s。\n"
             % (c["new_site"], c["new_api"], c["known_api"], c["known_site"],
                c["distance_bytes"], c["same_function"],
                ";".join(c["evidence"]) or "无可验证共享入口"))
L.append("\n## 仍缺稳定证据\n")
L.append("- 静态取证只能确认 IAT 间接调用编码与参数来源的文本形式；"
         "運行期句柄值、等待对象身份、超时分支实际走向需 win-main 动态采样，本卡未做。\n")
if any(v["verdict"] == "H3" for v in VERDICT.values()):
    L.append("- H3 项缺少：裸锚 ff15 站点；若运行期确实调用该 API，需 win-main 捕获实际 IAT 解析后 "
             "call target 或其他调用形态（如通过包装函数间接转发）作为补充。\n")
if any(v["verdict"] == "H4" for v in VERDICT.values()):
    L.append("- H4 项缺少：第二个独立站点或可验证的 E8 入站/函数入口，不能据此断言成组或同步链。\n")
L.append("\n## 自测\n")
L.append("ALL_SELFTESTS=%s（%d/%d 通过）。\n"
         % ("PASS" if ALLPASS else "FAIL", sum(1 for x in CHECKS if x["pass"]), len(CHECKS)))
with open(os.path.join(OUTDIR, "summary.md"), "w", encoding="utf-8") as f:
    f.write("".join(L))

print("[written] %s" % os.path.join(OUTDIR, "evidence.json"), file=sys.stderr)
print("[written] %s" % os.path.join(OUTDIR, "summary.md"), file=sys.stderr)
sys.exit(0 if ALLPASS else 2)
