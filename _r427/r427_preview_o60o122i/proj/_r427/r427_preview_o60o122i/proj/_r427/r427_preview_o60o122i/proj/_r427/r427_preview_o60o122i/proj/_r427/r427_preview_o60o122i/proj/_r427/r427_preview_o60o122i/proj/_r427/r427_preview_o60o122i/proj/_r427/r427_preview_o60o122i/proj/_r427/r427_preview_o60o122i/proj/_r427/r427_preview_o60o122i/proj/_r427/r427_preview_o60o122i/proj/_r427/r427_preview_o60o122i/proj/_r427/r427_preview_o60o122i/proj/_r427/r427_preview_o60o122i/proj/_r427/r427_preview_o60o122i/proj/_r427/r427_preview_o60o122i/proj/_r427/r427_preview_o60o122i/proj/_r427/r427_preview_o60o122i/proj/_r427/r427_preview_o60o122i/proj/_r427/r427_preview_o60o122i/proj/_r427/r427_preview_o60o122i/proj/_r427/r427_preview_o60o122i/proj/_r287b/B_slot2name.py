#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R284-B-SLOT2NAME: 47 个命令类 vtable 槽 2（显示名）静态全表。
口径：RTTI(vt-4 -> COL -> +12 TD -> +8 name)，槽 2 = [vt+8]，
反汇编到首个 ret/jmp 停；按甲/乙/丙/基类分类并提取显示名来源。
"""
import struct
import hashlib
from collections import defaultdict
import pefile
import capstone

BIN = "ra2bench/gamemd.exe"
DATA = open(BIN, "rb").read()
PE = pefile.PE(data=DATA)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.decode("latin1").rstrip("\x00"), s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData)
        for s in PE.sections]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True

VT0, STEP, NVT = 0x7EB84C, 0x28, 47
TXT_LO, TXT_HI = 0x1000, 0x3000
SRC_FILE_VA = 0x825FB8


def rva2off(rva):
    for name, va, span, raw in SECS:
        if va <= rva < va + span:
            return raw + (rva - va), name
    return None, None


def va2off(va):
    return rva2off(va - IB)


def sec_of(va):
    return va2off(va)[1]


def rd(va, n):
    off, _ = va2off(va)
    if off is None or off < 0 or off + n > len(DATA):
        return b""
    return DATA[off:off + n]


def rd32(va):
    b = rd(va, 4)
    if len(b) != 4:
        return None
    return struct.unpack("<I", b)[0]


def cstr(va, cap=512):
    off, _ = va2off(va)
    if off is None:
        return None
    end = DATA.find(b"\x00", off, off + cap)
    if end < 0:
        end = off + cap
    raw = DATA[off:end]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("latin1")


def rtti(vt):
    col = rd32(vt - 4)
    td = rd32(col + 12) if col is not None else None
    if td is None:
        return None, col, td
    name = cstr(td + 8)
    return name, col, td


def class_short(name):
    if not name:
        return name
    s = name
    if s.startswith(".?AV"):
        s = s[4:]
    # 基类名恰好等于去前缀后的后缀本体，先特判，避免切空
    if s == "CommandClass@@":
        return "CommandClass"
    if s.endswith("CommandClass@@"):
        s = s[:-len("CommandClass@@")]
    elif s.endswith("@@"):
        s = s[:-2]
    return s


def disasm_body(va, maxins=32):
    """流式反汇编：遇到首条 ret/jmp 停止，不保留全量对象。"""
    out, a = [], va
    raw = rd(va, 256)
    if not raw:
        return out
    for ins in MD.disasm(raw, a):
        out.append((ins.mnemonic, ins.op_str, ins.bytes))
        a += ins.size
        if ins.mnemonic.startswith("ret") or ins.mnemonic in ("jmp", "jmpq"):
            break
        if len(out) >= maxins:
            break
    return out


def imm_from_op(op):
    op = op.strip()
    try:
        return int(op, 16) if op.startswith("0x") else int(op, 10)
    except ValueError:
        return None


def classify(body):
    mn = [x[0] for x in body]
    ops = [x[1] for x in body]
    # 基类纯转发: mov eax,[ecx] ; jmp [eax+0x10]
    if len(body) >= 2 and mn[0] == "mov" and ops[0].startswith("eax, dword ptr [ecx]"):
        if mn[1] == "jmp" and "[eax + 0x10]" in ops[1]:
            return "base"
    # 形态乙: mov eax, imm ; ret
    if len(body) == 2 and mn[0] == "mov" and mn[1].startswith("ret"):
        p = ops[0].split(",")
        if len(p) == 2 and imm_from_op(p[1]) is not None:
            return "B"
    # 形态丙: 取 [ecx+4] 后 push id / sprintf 风格
    if any("[ecx + 4]" in o for o in ops) and any("call" in m for m in mn):
        return "C"
    # 形态甲: push <TXT id> / push 0x825fb8 / mov ecx,<key> / call 0x734e60 / ret
    if any(m.startswith("ret") for m in mn) and any("call" in m for m in mn):
        return "A"
    return "UNKNOWN"


def parse_A(body):
    txt_id, key_va, src_va = None, None, None
    for m, o, _ in body:
        if m == "push":
            v = imm_from_op(o)
            if v is not None:
                if TXT_LO <= v <= TXT_HI:
                    txt_id = v
                elif v == SRC_FILE_VA:
                    src_va = v
        if m == "mov" and o.startswith("ecx,"):
            key_va = imm_from_op(o.split(",", 1)[1])
    return txt_id, key_va, src_va


def parse_C(body):
    txt_id, key_va, fmt_va = None, None, None
    for m, o, _ in body:
        if m == "push":
            v = imm_from_op(o)
            if v is not None and TXT_LO <= v <= TXT_HI:
                txt_id = v
        if m == "mov" and o.startswith("ecx,"):
            key_va = imm_from_op(o.split(",", 1)[1])
        if m.startswith("ret"):
            pass
        # push eax 前的格式串通常作为 push <fmt_va> 或 mov edx,<fmt_va>
        if m == "push":
            v = imm_from_op(o)
            if v is not None and va2off(v)[0] is not None and v not in (SRC_FILE_VA,):
                # 形态丙里 0xa8f654 是返回缓冲区，0x825fb8 是源文件名
                if v != 0xA8F654:
                    fmt_va = v
    return txt_id, key_va, fmt_va


def wide_preview(va, nbytes=64):
    raw = rd(va, nbytes)
    if not raw:
        return "", b"", ""
    txt = raw.decode("utf-16le", errors="replace")
    txt = txt.split("\x00")[0]
    before = rd(va - 16, 16)
    after = rd(va + nbytes, 16)
    return txt, before, after


rows = []
rtti_ok = 0
for i in range(NVT):
    vt = VT0 + i * STEP
    name, col, td = rtti(vt)
    if name:
        rtti_ok += 1
    s2 = rd32(vt + 8)
    s2sec = sec_of(s2) if s2 is not None else None
    body = disasm_body(s2) if (s2 is not None and s2sec == ".text") else []
    form = classify(body) if body else "FAIL"
    detail = ""
    rec = dict(i=i, name=name, short=class_short(name), vt=vt, s2=s2,
               s2sec=s2sec, form=form, n=len(body), detail="", body=body)
    if form == "A" or form == "C":
        f = parse_A if form == "A" else parse_C
        tid, key, extra = f(body)
        key_s = cstr(key) if key else None
        rec["txt_id"] = tid
        rec["key_va"] = key
        rec["key_s"] = key_s
        if form == "A":
            detail = "TXT id=%s (%s) key@%s=%r src@%s=%r" % (
                hex(tid) if tid else "?", tid, hex(key) if key else "?", key_s,
                hex(extra) if extra else "?", cstr(extra) if extra else None)
        else:
            fmt_s = cstr(extra) if extra else None
            rec["fmt_va"], rec["fmt_s"] = extra, fmt_s
            detail = "TXT id=%s key@%s=%r fmt@%s=%r" % (
                hex(tid) if tid else "?", hex(key) if key else "?", key_s,
                hex(extra) if extra else "?", fmt_s)
    elif form == "B":
        p = ops = imm_from_op(body[0][1].split(",", 1)[1])
        wtxt, before, after = wide_preview(p)
        rec["wide_va"] = p
        rec["wide_txt"] = wtxt
        detail = "wide@%s=%r before=%s after=%s" % (
            hex(p), wtxt, before.hex(" "), after.hex(" "))
    elif form == "base":
        detail = "mov eax,[ecx] ; jmp [eax+0x10] (纯转发)"
    else:
        detail = "解析失败或非 .text 段: sec=%s n=%d" % (s2sec, len(body))
    rec["detail"] = detail
    rows.append(rec)

# ---------- 输出 ----------
print("=" * 100)
print("R284-B-SLOT2NAME · 47 个命令类槽 2（显示名）静态全表")
print("=" * 100)
print("IMAGE=%s SHA256_16=%s IMAGEBASE=%s" % (
    BIN, hashlib.sha256(DATA).hexdigest()[:16], hex(IB)))
print("vtable 区间 %s..%s 步长 %s 共 %d 个" % (
    hex(VT0), hex(VT0 + STEP * (NVT - 1)), hex(STEP), NVT))
print()
print("%-3s %-34s %-10s %-10s %-5s %-3s %s" % (
    "No", "类名", "vtable", "槽2", "形态", "ins", "显示名来源 / TXT id"))
print("-" * 100)
for r in rows:
    print("%-3d %-34s %-10s %-10s %-5s %-3d %s" % (
        r["i"], r["short"] or "<RTTI FAIL>", hex(r["vt"]),
        hex(r["s2"]) if r["s2"] else "?", r["form"], r["n"], r["detail"]))

# 宽字符串族实证
print()
print("=" * 100)
print("形态乙宽字符串族实证 (UTF-16LE，非 ASCII)")
print("=" * 100)
for r in rows:
    if r["form"] != "B":
        continue
    p = r["wide_va"]
    raw = rd(p, 64)
    before = rd(p - 16, 16)
    after = rd(p + 64, 16)
    print("%-28s slot2=%s wide@%s" % (r["short"], hex(r["s2"]), hex(p)))
    print("  UTF-16LE(64B)=%r" % raw.decode("utf-16le", errors="replace"))
    print("  bytes[-16:]=%s" % before.hex(" "))
    print("  bytes[0:64]=%s" % raw.hex(" "))
    print("  bytes[64:80]=%s" % after.hex(" "))
    # 字节证据：宽串每隔一字节为 0x00，ASCII 源码串则无此规律且含可打印路径
    pairs = [(raw[j], raw[j + 1]) for j in range(0, 32, 2)]
    zero_high = sum(1 for lo, hi in pairs if hi == 0 and 0x20 <= lo < 0x7F)
    print("  高字节为 0 且低字节可打印的 UTF-16LE 单元数=%d/32" % zero_high)

# 形态丙格式串细节
print()
print("=" * 100)
print("形态丙（Team 类）TXT 键串 + sprintf 格式串")
print("=" * 100)
for r in rows:
    if r["form"] != "C":
        continue
    print("%-20s slot2=%s TXT id=%s key@%s=%r fmt@%s=%r" % (
        r["short"], hex(r["s2"]),
        hex(r.get("txt_id")) if r.get("txt_id") else "?",
        hex(r["key_va"]) if r.get("key_va") else "?",
        r.get("key_s"),
        hex(r.get("fmt_va")) if r.get("fmt_va") else "?",
        r.get("fmt_s")))

# 统计
print()
print("=" * 100)
print("统计")
print("=" * 100)
from collections import Counter
cnt = Counter(r["form"] for r in rows)
print("形态甲(A)=%d 形态乙(B)=%d 形态丙(C)=%d 基类(base)=%d 失败(FAIL)=%d 合计=%d" % (
    cnt["A"], cnt["B"], cnt["C"], cnt["base"], cnt["FAIL"], len(rows)))
print("注: 调度卡前提称形态甲 43 个，但 43+2+5+1=51 与 47 矛盾；实测为甲 %d + 乙 %d + 丙 %d + 基类 %d = 47" % (
    cnt["A"], cnt["B"], cnt["C"], cnt["base"]))
print("RTTI 解析成功=%d/%d" % (rtti_ok, NVT))
ids = defaultdict(list)
for r in rows:
    if r.get("txt_id") is not None:
        ids[r["txt_id"]].append(r["short"])
dups = {k: v for k, v in ids.items() if len(v) > 1}
print("TXT id 总数=%d 唯一=%d 重复=%d" % (
    sum(len(v) for v in ids.values()), len(ids), len(dups)))
if dups:
    for k in sorted(dups):
        print("  重复 TXT id %s (%s): %s" % (hex(k), k, ", ".join(dups[k])))
else:
    print("  无重复 TXT id")

# 正反控
print()
print("=" * 100)
print("正反控")
print("=" * 100)
checks = []
by_name = {r["short"]: r for r in rows}
sync = by_name.get("MultiplayerSync")
dbg = by_name.get("MultiplayerDebug")
inf = by_name.get("SetInfantryTab")
chk_sync = (sync and sync["s2"] == 0x537AD0 and
            sync.get("wide_txt", "").startswith("Game sync"))
checks.append(("正控 MultiplayerSync 槽2=0x537ad0 且文本以 Game sync 开头", bool(chk_sync),
               "s2=%s text=%r" % (hex(sync["s2"]) if sync else "?",
                                  sync.get("wide_txt") if sync else None)))
chk_dbg = (dbg and dbg["s2"] == 0x537A70 and
           dbg.get("wide_txt", "").startswith("Multiplayer debug"))
checks.append(("正控 MultiplayerDebug 槽2=0x537a70 且文本以 Multiplayer debug 开头", bool(chk_dbg),
               "s2=%s text=%r" % (hex(dbg["s2"]) if dbg else "?",
                                  dbg.get("wide_txt") if dbg else None)))
chk_inf = (inf and inf["s2"] == 0x535EB0 and inf.get("txt_id") == 0x185E)
checks.append(("正控 SetInfantryTab 槽2=0x535eb0 且 TXT id=0x185e", bool(chk_inf),
               "s2=%s id=%s" % (hex(inf["s2"]) if inf else "?",
                                hex(inf.get("txt_id")) if inf and inf.get("txt_id") else "?")))
src_raw = rd(SRC_FILE_VA, 64)
src_s = cstr(SRC_FILE_VA)
# 宽串判据：奇数位高字节几乎全为 0；ASCII 路径串奇数位是可打印字母，且含盘符/反斜杠
ascii_evidence = src_raw[:48]
chk_src = (src_s is not None and "\\" in src_s and ":" in src_s and
           not all(ascii_evidence[j + 1] == 0 for j in range(0, 32, 2)))
checks.append(("反控 0x825fb8 是 ASCII 源码路径串而非宽串", bool(chk_src),
               "cstr=%r bytes48=%s" % (src_s, ascii_evidence.hex(" "))))
base = rows[38]
base_body = " ; ".join("%s %s" % (m, o) for m, o, _ in base["body"])
chk_base = (base["short"] == "CommandClass" and base["s2"] == 0x535CF0 and
            "jmp" in base_body and "[eax + 0x10]" in base_body)
checks.append(("反控 基类 0x535cf0 是 mov eax,[ecx];jmp [eax+0x10] 而非 ret 桩", bool(chk_base),
               base_body))
chk_xor = False
xor_off, _ = va2off(0x4C9150)
if xor_off is not None:
    bb = disasm_body(0x4C9150, 4)
    chk_xor = (len(bb) >= 2 and bb[0][0] == "xor" and "eax, eax" in bb[0][1]
               and bb[1][0].startswith("ret"))
    xor_desc = " ; ".join("%s %s" % (m, o) for m, o, _ in bb)
else:
    xor_desc = "VA 不在任何段内"
checks.append(("反控 0x4c9150 是 xor eax,eax;ret（槽8基类桩，非槽2）", bool(chk_xor), xor_desc))
fails = [r for r in rows if r["form"] == "FAIL" or r["s2sec"] != ".text" or not r["name"]]
checks.append(("反控 无槽2解析失败/落非 .text 段（否则如实列出）", len(fails) == 0,
               "失败数=%d %s" % (len(fails),
                                 [(r["i"], r["name"], r["s2"], r["s2sec"]) for r in fails])))
for label, ok, desc in checks:
    print("[%s] %s" % ("PASS" if ok else "FAIL", label))
    print("      %s" % desc)

# 汇总
all_ok = (rtti_ok == NVT and cnt["FAIL"] == 0 and not dups and
          all(ok for _, ok, _ in checks))
print()
print("=" * 100)
print("汇总: RTTI %d/%d, 形态 A=%d B=%d C=%d base=%d FAIL=%d, 重复TXT id=%d, 正反控通过=%d/%d" % (
    rtti_ok, NVT, cnt["A"], cnt["B"], cnt["C"], cnt["base"], cnt["FAIL"],
    len(dups), sum(1 for _, ok, _ in checks if ok), len(checks)))
print("RESULT: %s" % ("PASS" if all_ok else "FAIL"))
print("=" * 100)
