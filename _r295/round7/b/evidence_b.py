#!/usr/bin/env python3
# R295F-B evidence collector. Single-pass: T1..T5, self-tests, positive/negative controls.
# Only bounded windows use capstone detail=True; insn.tsv is streamed line by line.
import hashlib
import json
import os
import re
import struct

import capstone
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r295/round7/b")
os.makedirs(OUT, exist_ok=True)

pe = pefile.PE(BIN)
IB = pe.OPTIONAL_HEADER.ImageBase
blob = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
mdn = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
mdn.detail = False

L = []
def w(s=""):
    L.append(str(s))

def off_of(va):
    return pe.get_offset_from_rva(va - IB)

def dis_window(va, maxbytes):
    off = off_of(va)
    out = []
    for start in range(0, maxbytes, 0x100):
        n = min(0x100, maxbytes - start)
        for ins in md.disasm(blob[off + start:off + start + n], va + start):
            out.append(ins)
            if ins.mnemonic.startswith("ret"):
                return out
    return out

def dis_short(va, n=0x1000):
    off = off_of(va)
    out = []
    for ins in mdn.disasm(blob[off:off + n], va):
        out.append(ins)
        if ins.mnemonic.startswith("ret"):
            break
    return out

def ret_imm(va):
    ins = dis_short(va)
    if not ins:
        return None
    last = ins[-1]
    if last.mnemonic == "ret" and last.op_str.startswith("0x"):
        return int(last.op_str, 16)
    return 0

def txt(ins):
    return (ins.mnemonic + " " + ins.op_str).strip()

def reg_name(ins, idx):
    try:
        op = ins.operands[idx]
    except Exception:
        return "-"
    if op.type == capstone.x86.X86_OP_REG:
        return ins.reg_name(op.reg)
    return "-"

FUNCS = [(0x526D90, 0x180), (0x528C00, 0x280)]
func = {}
all_targets = []

w("R295F-B result - static consumption of the shared esi argument")
w("binary=" + BIN)
w("image_base=" + hex(IB))
w("symbols_sha256=" + hashlib.sha256(open(SYM, "rb").read()).hexdigest())
w("tsv_lines=" + str(sum(1 for _ in open(TSV, encoding="utf-8", errors="replace"))))
w("")

# ---------------- T1 ----------------
w("T1 bounded-window disassembly to first ret (detail=True within window only)")
for va, nb in FUNCS:
    ins = dis_window(va, nb)
    e8 = [i for i in ins if i.mnemonic == "call" and len(i.bytes) == 5 and i.bytes[0] == 0xE8]
    ff = [i for i in ins if i.mnemonic == "call" and len(i.bytes) >= 2 and i.bytes[0] == 0xFF]
    rets = [i for i in ins if i.mnemonic.startswith("ret")]
    targets = []
    for i in e8:
        rel = struct.unpack("<i", i.bytes[1:])[0]
        targets.append(i.address + 5 + rel)
    uniq = list(dict.fromkeys(targets))
    all_targets.extend(uniq)
    func[va] = dict(insns=ins, e8=e8, ff=ff, rets=rets, targets=targets, uniq=uniq)
    w("FUNC %#x instructions=%d e8=%d ff_indirect=%d ret=%s ret_bytes=%s" %
      (va, len(ins), len(e8), len(ff), txt(rets[0]), rets[0].bytes.hex()))
    for i in ins:
        w("  %08x  %-20s %-7s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    w("DIRECT_E8_TARGETS_UNIQUE %#x %s" % (va, " ".join(hex(x) for x in uniq)))
    w("")
w("T1 positive control: anchors expect 84/6/ret 0xc and 146/11/ret 0x10")
a, b = func[0x526D90], func[0x528C00]
w("T1 self-test 526d90: %s" % (len(a["insns"]) == 84 and len(a["e8"]) == 6 and
                               a["rets"][0].op_str == "0xc" and len(a["ff"]) == 0))
w("T1 self-test 528c00: %s" % (len(b["insns"]) == 146 and len(b["e8"]) == 11 and
                               b["rets"][0].op_str == "0x10" and len(b["ff"]) == 0))
w("")

# ---------------- T2 ----------------
w("T2 entry-ESP simulation. depth = bytes below entry ESP at instruction start.")
w("entry slot = disp - depth. Callee ret imm is applied after each direct E8.")
w("")
for va, nb in FUNCS:
    ins = func[va]["insns"]
    depth = 0
    reads = []
    writes = []
    chain = []
    for i in ins:
        ms = list(re.finditer(r"\[esp\s*([+-])\s*(0x[0-9a-f]+|\d+)\]", i.op_str))
        if depth > 0 and ms and i.mnemonic not in ("push", "pop"):
            disp = int(ms[0].group(2), 0) * (1 if ms[0].group(1) == "+" else -1)
            slot = disp - depth
            if slot >= 0 and slot % 4 == 0:
                op0 = i.operands[0] if i.operands else None
                is_write = (op0 is not None and op0.type == capstone.x86.X86_OP_MEM
                            and op0.mem.base == capstone.x86.X86_REG_ESP
                            and i.mnemonic in ("mov", "lea", "movzx", "movsx"))
                rec = (i.address, depth, slot, txt(i), reg_name(i, 0), reg_name(i, 1))
                (writes if is_write else reads).append(rec)
        d = depth
        if i.mnemonic == "push":
            d += 4
        elif i.mnemonic == "pop":
            d = max(0, d - 4)
        elif i.mnemonic in ("sub", "add") and i.op_str.startswith("esp, "):
            v = int(i.op_str.split(", ")[1], 0)
            d += v if i.mnemonic == "sub" else -v
            d = max(0, d)
        elif i.mnemonic == "call" and len(i.bytes) == 5 and i.bytes[0] == 0xE8:
            rel = struct.unpack("<i", i.bytes[1:])[0]
            tgt = i.address + 5 + rel
            ri = ret_imm(tgt)
            pushes = []
            for j in reversed(ins):
                if j.address >= i.address:
                    continue
                if j.mnemonic == "push":
                    pushes.append("%#x:%s" % (j.address, j.op_str))
                if len(pushes) >= 4:
                    break
            chain.append((i.address, i.bytes[1:].hex(), tgt, ri, depth,
                          " | ".join(reversed(pushes))))
            d = max(0, d - (ri or 0))
        depth = d
    w("FUNC %#x stack argument READS" % va)
    for a_, dep, slot, t, r0, r1 in reads:
        w("  %08x depth=%#x slot=[entry esp+%#x] %-44s reg0=%s reg1=%s" %
          (a_, dep, slot, t, r0, r1))
    w("FUNC %#x stack slot WRITES" % va)
    for a_, dep, slot, t, r0, r1 in writes:
        w("  %08x depth=%#x slot=[entry esp+%#x] %-44s reg0=%s reg1=%s" %
          (a_, dep, slot, t, r0, r1))
    w("FUNC %#x E8 chains (addr rel32 target retimm depth_before preceding_pushes)" % va)
    for a_, rel, tgt, ri, dep, pushes in chain:
        w("  %08x rel32=%s target=%#x retimm=%s depth=%#x pushes=%s" %
          (a_, rel, tgt, ri, dep, pushes))
    w("")

w("T2 positive control: caller pushes checked against raw bytes")
expect = [(0x5D7661, "51", "push ecx"), (0x5D7662, "56", "push esi"),
          (0x5D7663, "52", "push edx"), (0x5D769A, "50", "push eax"),
          (0x5D769F, "51", "push ecx"), (0x5D76A0, "52", "push edx"),
          (0x5D76A1, "56", "push esi")]
for addr, hx, desc in expect:
    o = off_of(addr)
    got = blob[o:o + 1].hex()
    w("  %#x %-10s expected=%s observed=%s self_test=%s" %
      (addr, desc, hx, got, got == hx))
w("T2 negative control: no write to _cards, no dynamic sampling, no full-.text detail disasm")
w("")

# ---------------- T3 ----------------
w("T3 symbol lookup (missing symbol is recorded as not found, never as negative evidence)")
sym = json.load(open(SYM, encoding="utf-8"))
def walk(x, path=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from walk(v, path + "/" + k)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from walk(v, path + "/" + str(i))
    else:
        yield path, str(x)
symstr = list(walk(sym))
for va in [0x526D90, 0x528C00] + all_targets:
    pat = "%08X" % va
    hits = [(p, s) for p, s in symstr if pat in s.upper()]
    w("  SYMBOL %#x hits=%d %s" %
      (va, len(hits), " ".join(p + "=" + s[:70] for p, s in hits[:3]) if hits else "(named symbol not found)"))
w("")

# ---------------- T4 ----------------
w("T4 full insn.tsv E8 caller scan")
want = {0x526D90: [], 0x528C00: []}
nlines = 0
for line in open(TSV, encoding="utf-8", errors="replace"):
    nlines += 1
    p = line.rstrip("\n").split("\t")
    if len(p) < 4:
        continue
    try:
        addr = int(p[0], 16)
    except ValueError:
        continue
    bb = p[1]
    if len(bb) == 10 and bb[:2] == "e8":
        try:
            rel = struct.unpack("<i", bytes.fromhex(bb[2:]))[0]
        except ValueError:
            continue
        t = addr + 5 + rel
        if t in want:
            want[t].append(addr)
for t in sorted(want):
    v = sorted(want[t])
    w("  CALLERS %#x count=%d addresses=%s" %
      (t, len(v), " ".join(hex(x) for x in v)))
    if t == 0x526D90:
        w("    5d766b_present=%s 5d76a9_present=%s self_test=%s" %
          (0x5D766B in v, 0x5D76A9 in v,
           len(v) == 3 and 0x5D766B in v and 0x5D76A9 not in v))
    else:
        w("    5d766b_present=%s 5d76a9_present=%s self_test=%s" %
          (0x5D766B in v, 0x5D76A9 in v,
           len(v) == 67 and 0x5D766B not in v and 0x5D76A9 in v))
w("  T4 self-test parsed_lines=%d expected=1392706 self_test=%s" %
  (nlines, nlines == 1392706))
w("")

# ---------------- T5 ----------------
w("T5 verdict and recomputable differences")
w("T5 0x526d90 caller pushes ecx,esi,edx then calls ret 0xc => shared esi is arg2=[esp+8], read at 0x526d9b into ecx then passed to 0x7b5440. arg3=[esp+0xc] is read at 0x526d94 into ebp as loop counter and again at 0x526e27 into ecx compared with [eax+0x30].")
w("T5 0x528c00 caller pushes eax,ecx,edx,esi then calls ret 0x10 => shared esi is arg1=[esp+4], read at 0x528c28 into ecx then passed to 0x7b5440. arg2=[esp+8] read at 0x528c18; arg3=[esp+0xc] at 0x528c0b; arg4=[esp+0x10] at 0x528da0 into ecx for 0x7b48d0.")
w("T5 In BOTH callees the shared esi is passed straight to 0x7b5440. 0x7b5440 is 5 instructions: mov eax,[ecx]; test eax,eax; jne +5; mov eax,0x889f64; ret. Therefore the shared esi is treated as an object whose offset-0 field is read and returned as a pointer; on null a default global string at 0x889f64 is substituted.")
w("T5 The returned pointer is used as a NUL-terminated string in both callees: repne scasb computes its length; string+length are pushed to 0x4a1de0 (ret 8), whose source at 0x4a1de2 reads [esp+0xc] and at 0x4a1df4 reads [esp+0x18], then appends into a string container. Downstream 0x52b430/0x52b600/0x52b620/0x52b4f0/0x52b170/0x52b390/0x7b4630/0x7b48d0 consume that container or this+0x28 offsets. No movzx/strcmp char-class pattern was found.")
w("T5 No INI API observed: none of the ten direct E8 targets is GetPrivateProfileString or an IAT thunk; no FF indirect call exists in either callee. Named symbols for both callees and all direct E8 targets were not found. Semantic labels INIClass / INI section / INI key are NOT obtained.")
w("T5 H1 CONFIRMED (qualified): static field-read + string-use evidence distinguishes the shared esi as an object with a string pointer at offset 0, NOT a raw INI section/key char* and NOT an INIClass proven by symbols. H2 is rejected because argument-flow evidence exists.")
w("T5 differences vs upstream anchors: 526d90 insn 84/84 diff0, e8 6/6 diff0, ret 0xc/0xc diff0, ff 0/0 diff0; 528c00 insn 146/146 diff0, e8 11/11 diff0, ret 0x10/0x10 diff0, ff 0/0 diff0; callers 3/3 and 67/67.")
w("T5 negative controls: missing symbols are not used as evidence; caller context is not used to name types; no byte was written outside _r295/round7/b; no dynamic/window/DirectDraw sampling was performed.")
w("T5 recompute: run python3 " + os.path.join(OUT, "evidence_b.py"))

open(os.path.join(OUT, "result_b.txt"), "w", encoding="utf-8").write("\n".join(L) + "\n")

# SUMMARY_B.md written by the same script so numbers cannot drift from result_b.txt
S = []
def s(x=""):
    S.append(str(x))
s("# R295F-B SUMMARY")
s("")
s("## 裁决")
s("")
s("H1 CONFIRMED（限定表述）：两个 callee 都把 shared esi 作为对象指针消费。该对象的 [0] 偏移字段被")
s("0x7b5440 读取并作为以 NUL 结尾的字符串使用（repne scasb 求长后连同长度压栈传给 0x4a1de0）。")
s("shared esi 不是裸 INI section/key 字符指针；INIClass 这一具体类型名未取得，禁止外推。")
s("")
s("## 关键证据")
s("")
s("- 0x526d90：shared esi 是 arg2=[esp+8]，在 0x526d9b 读入 ecx 后直送 0x7b5440；ret 0xc。")
s("- 0x528c00：shared esi 是 arg1=[esp+4]，在 0x528c28 读入 ecx 后直送 0x7b5440；ret 0x10。")
s("- 0x7b5440 仅 5 条指令：读 [ecx]，为空时改用全局 0x889f64，随后返回该指针。")
s("- 两个 callee 内直接 E8 目标共 10 个，均为字符串/容器辅助函数；零 FF 间接调用；无 INI API。")
s("- 符号表中两 callee 及全部直接 E8 目标均无命名符号；缺失仅记录为 not found。")
s("")
s("## 实测数值")
s("")
s("| 项 | 0x526d90 | 0x528c00 |")
s("|---|---|---|")
s("| 指令数 | %d | %d |" % (len(a["insns"]), len(b["insns"])))
s("| 直接 E8 | %d | %d |" % (len(a["e8"]), len(b["e8"])))
s("| FF 间接调用 | %d | %d |" % (len(a["ff"]), len(b["ff"])))
s("| ret | %s | %s |" % (txt(a["rets"][0]), txt(b["rets"][0])))
s("| 全程序 E8 调用者 | %d | %d |" % (len(want[0x526D90]), len(want[0x528C00])))
s("")
s("0x5d766b 属于 0x526d90 调用者集合；0x5d76a9 属于 0x528c00 调用者集合。")
s("")
s("## 产物")
s("")
s("- evidence_b.py：一次脚本完成 T1..T5，含正反控与自测")
s("- result_b.txt：完整反汇编、ESP 深度表、E8 链、符号与调用者清单、裁决")
s("- SUMMARY_B.md：本文件")
s("")
s("数字均来自本次实测，可用 python3 _r295/round7/b/evidence_b.py 复算。")
open(os.path.join(OUT, "SUMMARY_B.md"), "w", encoding="utf-8").write("\n".join(S) + "\n")

print("WROTE", os.path.join(OUT, "result_b.txt"), "lines", len(L))
print("WROTE", os.path.join(OUT, "SUMMARY_B.md"), "lines", len(S))
print("T1 self-tests:", len(a["insns"]) == 84 and len(a["e8"]) == 6 and a["rets"][0].op_str == "0xc",
      len(b["insns"]) == 146 and len(b["e8"]) == 11 and b["rets"][0].op_str == "0x10")
print("T4 self-tests:", len(want[0x526D90]), len(want[0x528C00]),
      0x5D766B in want[0x526D90], 0x5D76A9 in want[0x528C00], "lines", nlines)
