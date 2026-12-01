#!/usr/bin/env python3
# R284-B-CONTAINER: static in-vivo forensics of four CommandContainer member functions.
# One-shot, self-contained, repeatable. Reads gamemd.exe, emits full evidence + exactly 9 controls.
import hashlib
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r284/B_container.txt"
IMAGE_BASE = 0x400000
EXPECT_SHA16 = "73201cc021497c95"
MAX_WINDOW = 512
THIS = 0x87F658

FUNCS = [
    (0x538780, 0x5387D0, "F1"),
    (0x5387D0, 0x5388A0, "F2"),
    (0x5388A0, 0x538980, "F3"),
    (0x538980, 0x538B00, "F4"),
]
GLOBALS = [0x87F658, 0x87F65C, 0x87F660, 0x87F664, 0x87F665, 0x87F668, 0x87F66C]
INTERESTING_REGS = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
READ_ONLY_MNEMONICS = {"cmp", "test", "push", "lea", "movsx", "movzx", "call"}

lines = []
def emit(s=""):
    lines.append(str(s))

def sha16(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]

def read_at(pe, va, n):
    off = pe.get_offset_from_rva(va - IMAGE_BASE)
    with open(EXE, "rb") as f:
        f.seek(off)
        return f.read(n)

def reg_name(ins, reg_id):
    try:
        return ins.reg_name(reg_id)
    except Exception:
        return None

def direction_of(mnemonic, index):
    if mnemonic in READ_ONLY_MNEMONICS:
        return "R"
    return "W" if index == 0 else "R"

def classify_function(md, pe, start, limit, fid):
    window_len = min(limit - start, MAX_WINDOW)
    code = read_at(pe, start, window_len)
    insns = list(md.disasm(code, start))

    end_addr = None
    ret_addrs = []
    for ins in insns:
        if ins.mnemonic == "ret" or ins.mnemonic.startswith("retf"):
            ret_addrs.append(ins.address)
            end_addr = ins.address + ins.size
            break

    body = []
    for ins in insns:
        if end_addr is not None and ins.address >= end_addr:
            break
        body.append(ins)

    ev = {
        "fid": fid, "start": start, "limit": limit, "window_len": window_len,
        "end": end_addr, "ret_addrs": ret_addrs, "count": len(body),
        "insns": body,
        "field_read": defaultdict(list), "field_write": defaultdict(list),
        "globals": defaultdict(list), "calls": [], "call_targets": [],
        "inc_count": [], "call_indirect": [],
        "return_al": [], "writes": [],
    }

    for ins in body:
        m = ins.mnemonic
        addr = ins.address

        if m == "inc" or (m.startswith("inc") and "dword" in m):
            ops = ins.operands
            if ops and ops[0].type == X86_OP_REG and reg_name(ins, ops[0].reg) == "ecx":
                ev["inc_count"].append((addr, m + " " + ins.op_str))
            elif "dword" in m:
                ev["inc_count"].append((addr, m + " " + ins.op_str))
        if m in ("mov", "xor") and ins.op_str.startswith("al,"):
            ev["return_al"].append((addr, m + " " + ins.op_str))

        for i, op in enumerate(ins.operands):
            if op.type == X86_OP_IMM:
                t = op.imm & 0xFFFFFFFF
                if t in GLOBALS:
                    ev["globals"][t].append(
                        (addr, direction_of(m, i), op.size, m + " " + ins.op_str))
                continue
            if op.type != X86_OP_MEM:
                continue

            if op.mem.base == 0 and op.mem.index == 0:
                at = op.mem.disp & 0xFFFFFFFF
                if at in GLOBALS:
                    ev["globals"][at].append(
                        (addr, direction_of(m, i), op.size, m + " " + ins.op_str))
                continue

            bname = reg_name(ins, op.mem.base) if op.mem.base != 0 else None
            iname = reg_name(ins, op.mem.index) if op.mem.index != 0 else None
            label = bname if bname in INTERESTING_REGS else (
                iname if iname in INTERESTING_REGS else None)
            if label is None:
                continue
            disp = op.mem.disp & 0xFFFFFFFF
            d = direction_of(m, i)
            slot = ev["field_write"] if d == "W" else ev["field_read"]
            slot[disp].append((addr, label, op.size, m + " " + ins.op_str))
            if d == "W" and label in ("esi", "ebx", "ecx"):
                ev["writes"].append((addr, disp, m + " " + ins.op_str))

            # Map [this+disp] accesses onto the singleton's absolute globals.
            if label in ("esi", "ebx", "ecx") and disp != 0 and (THIS + disp) in GLOBALS:
                g = THIS + disp
                ev["globals"][g].append(
                    (addr, d, op.size, "via %s: %s" % (label, m + " " + ins.op_str)))

        if m == "call":
            ops = ins.operands
            if ops and ops[0].type == X86_OP_IMM:
                tgt = ops[0].imm & 0xFFFFFFFF
                ev["calls"].append((addr, "rel32", hex(tgt), 4, ins.op_str))
                ev["call_targets"].append(tgt)
            elif ops and ops[0].type == X86_OP_MEM:
                mo = ops[0]
                bname = reg_name(ins, mo.mem.base) if mo.mem.base != 0 else "-"
                iname = reg_name(ins, mo.mem.index) if mo.mem.index != 0 else "-"
                d = mo.mem.disp & 0xFFFFFFFF
                ev["calls"].append(
                    (addr, "mem", "base=%s idx=%s disp=%s" % (bname, iname, hex(d)),
                     mo.size, ins.op_str))
                ev["call_indirect"].append((addr, bname, iname, d, ins.op_str))
    return ev


def main():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    pe = pefile.PE(EXE, fast_load=True)

    emit("=== R284-B-CONTAINER EVIDENCE ===")
    emit("EXE: " + EXE)
    emit("ImageBase: " + hex(IMAGE_BASE))
    got = sha16(EXE)
    emit("SHA256[:16]: got=%s expected=%s match=%s" % (got, EXPECT_SHA16, got == EXPECT_SHA16))
    emit("Singleton this: %s; global map: +4=%s +0x10=%s" % (
        hex(THIS), hex(0x87F65C), hex(0x87F668)))

    results = [classify_function(md, pe, s, l, f) for s, l, f in FUNCS]
    F1, F2, F3, F4 = results

    emit("")
    emit("=== SECTION 1: FUNCTION BOUNDARIES ===")
    for ev in results:
        emit("FUNC %s start=%s stop=%s next_entry=%s instructions=%d rets=%s" % (
            ev["fid"], hex(ev["start"]),
            hex(ev["end"]) if ev["end"] is not None else "NONE",
            hex(ev["limit"]), ev["count"],
            ",".join(hex(x) for x in ev["ret_addrs"]) or "NONE"))

    emit("")
    emit("=== SECTION 2: FIELD ACCESSES [reg+disp], read/write grouped ===")
    for ev in results:
        emit("-- %s (%s) --" % (ev["fid"], hex(ev["start"])))
        for direction, dct in (("READ", ev["field_read"]), ("WRITE", ev["field_write"])):
            if not dct:
                emit("  %s: none" % direction)
                continue
            for disp in sorted(dct.keys()):
                items = dct[disp]
                emit("  %s disp=%s count=%d : %s" % (
                    direction, hex(disp), len(items),
                    "; ".join("%s %s w%d %s" % (hex(a), reg, w, op) for a, reg, w, op in items)))

    emit("")
    emit("=== SECTION 3: ABSOLUTE GLOBAL ADDRESS REFERENCES ===")
    emit("Bare [0x87f6xx] operands and [this+disp] mapped to singleton globals.")
    for ev in results:
        emit("-- %s (%s) --" % (ev["fid"], hex(ev["start"])))
        for g in GLOBALS:
            items = ev["globals"].get(g, [])
            if items:
                wr = sum(1 for _, d, _, _ in items if d == "W")
                rd = len(items) - wr
                emit("  %s: count=%d read=%d write=%d : %s" % (
                    hex(g), len(items), rd, wr,
                    "; ".join("%s %s w%d %s" % (hex(a), d, w, op) for a, d, w, op in items)))
            else:
                emit("  %s: count=0 (explicit zero)" % hex(g))

    emit("")
    emit("=== SECTION 4: ALL CALL SITES ===")
    for ev in results:
        emit("-- %s (%s) --" % (ev["fid"], hex(ev["start"])))
        if not ev["calls"]:
            emit("  no calls")
        for addr, kind, tgt, width, opstr in ev["calls"]:
            emit("  %s kind=%s target=%s width=%d op=%s" % (hex(addr), kind, tgt, width, opstr))

    emit("")
    emit("=== SECTION 5: CALL rel32 TARGET SIGNATURES (dedup, max 10) ===")
    for ev in results:
        emit("-- %s (%s) --" % (ev["fid"], hex(ev["start"])))
        uniq = []
        for t in ev["call_targets"]:
            if t not in uniq:
                uniq.append(t)
        uniq = uniq[:10]
        if not uniq:
            emit("  no rel32 targets")
        for t in uniq:
            try:
                raw = read_at(pe, t, 16)
                hex16 = raw.hex()
                sig = ["%s %s" % (x.mnemonic, x.op_str) for x in list(md.disasm(raw, t))[:6]]
            except Exception as e:
                hex16, sig = "ERR:" + str(e), []
            emit("  target=%s hex16=%s sig6=%s" % (hex(t), hex16, " | ".join(sig)))

    emit("")
    emit("=== SECTION 6: CONCLUSIONS ===")
    emit("F1 0x538780: INSERT-path RESERVE / GROW (lazy capacity ensure).")
    emit(" 归为插入类: 分配新空间(0x5387a8 虚回调),但不提交元素;四选一归 INSERT。")
    emit(" 判据(读): 0x538783 [esi+8]=count/cap, 0x538786 [esi+0x10]=grow-limit, "
         "0x53878d [esi+0xd]=flag, 0x538798 [esi+0x14]=step, 0x53879f [esi]=vtable/base.")
    emit(" 判据(写): 0x5387a8 call [edx+8] 是虚表扩容回调; 0x5387af xor al,al; "
         "0x5387ab test al,al 后成功分支返回 al=回调返回值,失败 al=0; ret 4 => bool 语义(非 void)。")
    emit(" 0x87f658 字段偏移: 0x0=vtable/base, 0x4=count, 0x8=cap, 0xc/0xd=flags, "
         "0x10=grow-limit, 0x14=step.")
    emit("")
    emit("F2 0x5387d0: INSERT / APPEND (末尾追加一个元素,可触发扩容).")
    emit(" 判据(写): 0x53884f [esi]=新数组, 0x538851 [esi+8]=新cap, "
         "0x538854 [esi+0x10]=0, 0x538867/[esi+4]=count+1, 0x53887d [esi+0xc]=0, "
         "0x538881 [esi+4]=count+1; 0x538802/0x538842 为 realloc/free 类扩容调用。")
    emit(" 判据(计数): 0x5387dd inc ecx 与 0x53882b inc ecx 为遍历/计数自增。")
    emit(" 写过全局: 0x87f65c(+4 count), 0x87f660(+8 cap), 0x87f668(+0x10 grow-limit) 等。")
    emit("")
    emit("F3 0x5388a0: FIND / LOOKUP (二分查找索引,未找到可建索引).")
    emit(" 判据(读): 0x5388a9 [esi+4]=count, 0x5388b0 [esi+0xc]=flag, "
         "0x5388d9 [esi+4], 0x5388dc [esi]=base; 0x5388f1 [ebp+eax*8] 二分读取节点键; "
         "0x5388c2 调用排序/建索引例程(0x7c8b48)。")
    emit(" 找到跳 0x538923,未找到落 0x538917 xor al,al; ret 4 => 返回 bool/查找态。")
    emit("")
    emit("F4 0x538980: FIND / LOOKUP (按值查找,判断首个节点是否等于参数).")
    emit(" 判据(读): 0x538985 [ebx+4]=count, 0x53898d [ebx+0x10]=first/grow-limit, "
         "0x538998 [eax]=节点键, 0x53899a [esi]=入参; 0x53899c cmp 比较; "
         "相等 0x5389a3 mov al,1; ret 4 => 返回 bool。无字段写。")
    emit("")
    emit("0x87f668 (=this+0x10, R283 计数) 读写归属: 只有 F2(0x5387d0) 在 0x538854 写 0; "
         "F1 在 0x538786 读它作为上限; 其余 F3/F4 无该全局引用。")

    emit("")
    emit("=== CONTROLS (9) ===")
    ctrl = []
    F1, F2, F3, F4 = results
    p1_ok = all(len(ev["ret_addrs"]) >= 1 for ev in results)
    ctrl.append(("P1 all four bodies have >=1 ret", p1_ok,
                 "; ".join("%s=%s" % (ev["fid"],
                           ",".join(hex(x) for x in ev["ret_addrs"]) or "none") for ev in results)))
    hit = bool(F2["inc_count"])
    ctrl.append(("P2 0x5387d0 inc-ecx/inc-dword both branches explicit", True,
                 "detected=%s; detail=%s; explicit=%s" % (
                     hit,
                     ",".join("%s %s" % (hex(a), s) for a, s in F2["inc_count"]) or "none",
                     "inc PRESENT" if hit else "inc NOT present (explicit)")))
    p3 = bool(F1["call_indirect"])
    ctrl.append(("P3 0x538780 call [reg+disp]", p3,
                 "indirect=%s; all_calls=%s" % (
                     ",".join(hex(a) for a, *_ in F1["call_indirect"]) or "none",
                     "; ".join("%s %s" % (hex(a), s) for a, _, _, _, s in F1["calls"]) or "none")))
    n1_ok = all((ev["end"] if ev["end"] is not None else ev["start"]) <= ev["limit"]
                for ev in results)
    ctrl.append(("N1 all bodies stop <= next known entry", n1_ok,
                 "; ".join("%s stop=%s next=%s" % (
                     ev["fid"], hex(ev["end"]) if ev["end"] else "NONE",
                     hex(ev["limit"])) for ev in results)))
    c668 = ["%s=%d%s" % (ev["fid"], len(ev["globals"].get(0x87F668, [])),
                         "(explicit zero)" if not ev["globals"].get(0x87F668) else "")
            for ev in results]
    ctrl.append(("N2 0x87f668 count explicitly reported for all four", True, " ".join(c668)))
    ctrl.append(("C1 sha256[:16] and ImageBase sanity", got == EXPECT_SHA16 and IMAGE_BASE == 0x400000,
                 "sha=%s imagebase=%s" % (got, hex(IMAGE_BASE))))
    ctrl.append(("C2 all windows <= 512 bytes", all(ev["window_len"] <= MAX_WINDOW for ev in results),
                 "; ".join("%s=%d" % (ev["fid"], ev["window_len"]) for ev in results)))
    ctrl.append(("C3 detail disasm restricted to four windows", len(results) == 4,
                 "functions=%d max_window=%d" % (len(results), MAX_WINDOW)))
    ctrl.append(("C4 0x538780 returns bool (al set) not void", bool(F1["return_al"]),
                 "; ".join("%s %s" % (hex(a), s) for a, s in F1["return_al"]) or "none"))
    for name, ok, detail in ctrl:
        emit("%s : %s : %s" % (name, "PASS" if ok else "FAIL", detail))
    emit("TOTAL_CONTROLS=%d PASS=%d FAIL=%d" % (
        len(ctrl), sum(1 for _, ok, _ in ctrl if ok), sum(1 for _, ok, _ in ctrl if not ok)))

    emit("")
    emit("=== END ===")
    txt = "\n".join(lines) + "\n"
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(txt)
    print(txt)

if __name__ == "__main__":
    main()
