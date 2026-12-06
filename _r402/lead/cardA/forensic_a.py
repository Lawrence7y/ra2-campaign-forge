#!/usr/bin/env python3
"""R402 Card A: static trace of the object passed to 0x408610 from three callers.

Read-only on the PE. Raw byte scan for E8 rel32 to the target; disassembly only
on bounded caller/callee windows (detail=True on those windows only). No runtime
inference and no gamemd.exe launch.
"""
import hashlib
import json
import os
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r402/lead/cardA"
TARGET = 0x408610
CALL_SITES = [0x401837, 0x407C51, 0x7208B8]
ENTRIES = [0x4016F0, 0x407B61, 0x7207F5]
CALLEE_SCAN_END = 0x408810
NEG_BLOCKS = [(0x401000, 0x401300), (0x407B00, 0x407D00), (0x720700, 0x720900)]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def va2off(pe, va):
    for s in pe.sections:
        base = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
            delta = va - base
            if delta < s.SizeOfRawData:
                return s.PointerToRawData + delta
    return None


def disasm(pe, start, end):
    off = va2off(pe, start)
    code = pe.__data__[off:off + (end - start)]
    return list(md.disasm(code, start))


def ins_str(ins):
    return "%08x  %-20s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str)


def dump(insns, lo, hi):
    return [ins_str(i) for i in insns if lo <= i.address < hi]


def snapshot(insns, idx):
    """Walk backwards: constant loads and LEA into registers before the call."""
    regs = {}
    for i in range(idx - 1, -1, -1):
        x = insns[i]
        if x.mnemonic in ("push", "pop", "call", "ret") or x.mnemonic.startswith("j"):
            continue
        ops = x.operands
        if len(ops) == 2 and ops[0].type == CS_OP_REG:
            r = x.reg_name(ops[0].reg)
            if r not in regs:
                if ops[1].type == CS_OP_IMM:
                    regs[r] = {"kind": "imm", "value": hex(ops[1].imm),
                               "at": hex(x.address), "disasm": ins_str(x)}
                elif x.mnemonic == "lea" and ops[1].type == CS_OP_MEM:
                    mo = ops[1].mem
                    regs[r] = {
                        "kind": "lea",
                        "base": x.reg_name(mo.base) if mo.base else None,
                        "index": x.reg_name(mo.index) if mo.index else None,
                        "scale": mo.scale,
                        "disp": mo.disp,
                        "at": hex(x.address), "disasm": ins_str(x),
                    }
                elif ops[1].type == CS_OP_MEM and mo_is_global(ops[1].mem):
                    regs[r] = {"kind": "global",
                               "disp": hex(ops[1].mem.disp & 0xFFFFFFFF),
                               "at": hex(x.address), "disasm": ins_str(x)}
    return regs


def mo_is_global(mo):
    return mo.base == 0 and mo.index == 0


def main():
    data = open(BIN, "rb").read()
    pe = pefile.PE(data=data, fast_load=True)
    sha = hashlib.sha256(data).hexdigest()
    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    text_va = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    raw_lo = text.PointerToRawData
    raw_hi = raw_lo + text.SizeOfRawData
    text_end = text_va + text.Misc_VirtualSize

    evidence = {
        "schema": "r402-cardA-v1",
        "binary": BIN,
        "pe_sha256": sha,
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint +
                           pe.OPTIONAL_HEADER.ImageBase),
        "sections": [{
            "name": s.Name.rstrip(b"\0").decode("latin1"),
            "va": hex(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress),
            "vsize": hex(s.Misc_VirtualSize),
            "raw_ptr": hex(s.PointerToRawData),
            "raw_size": hex(s.SizeOfRawData),
        } for s in pe.sections],
        "text_range": [hex(text_va), hex(text_end)],
        "target": hex(TARGET),
    }

    # Raw E8 rel32 byte scan across .text only; no full-text disassembly.
    xrefs = []
    for i in range(raw_lo, raw_hi - 4):
        if data[i] != 0xE8:
            continue
        rel = int.from_bytes(data[i + 1:i + 5], "little", signed=True)
        va = text_va + (i - raw_lo)
        if va + 5 + rel == TARGET:
            off = va2off(pe, va)
            ins = next(md.disasm(data[off:off + 5], va), None)
            xrefs.append({
                "addr": hex(va),
                "bytes": data[i:i + 5].hex(),
                "rel32": hex(rel & 0xFFFFFFFF),
                "disasm": ins_str(ins) if ins else None,
                "file_offset": hex(i),
            })
    evidence["xrefs"] = {
        "method": "raw E8 rel32 byte scan over .text raw bytes",
        "count": len(xrefs),
        "all": xrefs,
        "expected_sites": [hex(x) for x in CALL_SITES],
        "sites_match_expected": sorted(int(x["addr"], 16) for x in xrefs) ==
                                sorted(CALL_SITES),
    }

    # Per-caller bounded windows.
    evidence["callers"] = {}
    for entry, site in zip(ENTRIES, CALL_SITES):
        key = hex(entry)
        det = disasm(pe, entry, site + 0x90)
        index = {ins.address: k for k, ins in enumerate(det)}
        si = index.get(site)
        if si is None:
            evidence["callers"][key] = {"error": "call site not decoded"}
            continue
        pre = snapshot(det, si)
        pushed = []
        for j in range(si - 1, max(-1, si - 30), -1):
            x = det[j]
            if x.mnemonic == "push":
                opstr = x.op_str
                kind = ("imm" if re.fullmatch(r"0x[0-9a-fA-F]+", opstr) else
                        "reg" if re.fullmatch(r"[a-z0-9]+", opstr) else
                        "mem" if opstr.startswith("[") else "other")
                pushed.append({"addr": hex(x.address), "bytes": x.bytes.hex(),
                               "disasm": ins_str(x), "kind": kind, "op": opstr})
            if x.mnemonic in ("call", "ret"):
                break
        post = [i for i in det if site <= i.address < site + 0x80]
        post_mem = [ins_str(i) for i in post
                    if any(op.type == CS_OP_MEM for op in i.operands)]
        evidence["callers"][key] = {
            "entry": key,
            "call_site": hex(site),
            "call_bytes": det[si].bytes.hex(),
            "call_disasm": ins_str(det[si]),
            "entry_to_call_disasm": dump(det, entry, site + 5),
            "post_call_0x80_disasm": [ins_str(i) for i in post],
            "pre_call_register_snapshot": pre,
            "pre_call_pushes": list(reversed(pushed)),
            "post_call_mem_ops": post_mem,
            "post_call_mem_ops_count": len(post_mem),
        }

    callee = disasm(pe, TARGET, CALLEE_SCAN_END)
    callee_mem = [ins_str(i) for i in callee
                  if any(op.type == CS_OP_MEM for op in i.operands)]
    evidence["callee"] = {
        "range": [hex(TARGET), hex(CALLEE_SCAN_END)],
        "insn_count": len(callee),
        "disasm": [ins_str(i) for i in callee],
        "mem_ops": callee_mem,
    }

    # Controls: bounded-window instruction-pattern counts.
    def wstats(lo, hi):
        sub = disasm(pe, lo, hi)
        return {
            "range": [hex(lo), hex(hi)],
            "insn_count": len(sub),
            "call_count": sum(1 for i in sub if i.mnemonic == "call"),
            "lea_count": sum(1 for i in sub if i.mnemonic == "lea"),
            "push_count": sum(1 for i in sub if i.mnemonic == "push"),
            "rep_movs_count": sum(1 for i in sub
                                  if i.mnemonic.startswith("rep") and
                                  "movs" in i.mnemonic),
            "mem_write_count": sum(1 for i in sub if i.mnemonic in
                                   ("mov", "movzx", "movsx") and
                                   len(i.operands) == 2 and
                                   i.operands[0].type == CS_OP_MEM),
        }
    evidence["controls"] = {
        "positive": {hex(e): wstats(e, s + 0x80)
                     for e, s in zip(ENTRIES, CALL_SITES)},
        "negative_blocks": [wstats(lo, hi) for lo, hi in NEG_BLOCKS],
        "note": "counts are static pattern counts, not runtime proof",
    }

    srcs = {}
    for entry in ENTRIES:
        sn = evidence["callers"].get(hex(entry), {}).get(
            "pre_call_register_snapshot", {})
        srcs[hex(entry)] = {k: v for k, v in sn.items()
                            if k in ("esi", "ecx", "edx", "eax", "ebx", "edi", "ebp")}
    evidence["verdict"] = {
        "sources_per_caller": srcs,
        "sources_identical": len(set(json.dumps(s, sort_keys=True)
                                     for s in srcs.values())) == 1,
    }

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "evidence.json"), "w") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)

    L = [
        "# R402 Card A · 0x408610 传参对象落点追踪（静态取证）", "",
        "## 取证摘要", "",
        "- 二进制：`%s`" % BIN,
        "- SHA256：`%s`" % sha,
        "- 映像基址 `%s`，`.text` `%s`–`%s`" % (
            evidence["image_base"], evidence["text_range"][0],
            evidence["text_range"][1]),
        "- 交叉引用扫描：`.text` 原始字节 E8 rel32 扫描（未整段 disasm），命中 `%d` 处：%s" % (
            evidence["xrefs"]["count"],
            ", ".join(x["addr"] + " (" + x["bytes"] + ")" for x in xrefs)),
        "- 与调度卡预期一致：`%s`" % evidence["xrefs"]["sites_match_expected"],
        "",
        "## 三处上层入口逐条传参证据", "",
    ]
    for entry, site in zip(ENTRIES, CALL_SITES):
        c = evidence["callers"].get(hex(entry), {})
        if "error" in c:
            L += ["### %s → %s：ERROR %s" % (hex(entry), hex(site), c["error"]), ""]
            continue
        L += [
            "### 入口 %s → call %s" % (hex(entry), hex(site)), "",
            "- call 原始字节：`%s`；反汇编：`%s`" % (
                c["call_bytes"], c["call_disasm"]),
            "- call 前寄存器回溯快照：",
            "```json",
            json.dumps(c["pre_call_register_snapshot"], indent=2, ensure_ascii=False),
            "```",
            "- call 前 push 序列（按地址顺序）：",
        ]
        for p in c["pre_call_pushes"]:
            L.append("  - `%s`  kind=%s" % (p["disasm"], p["kind"]))
        L += ["", "#### 入口到 call 的反汇编（detail=True）", "```asm"]
        L += c["entry_to_call_disasm"]
        L += ["```", "", "#### call 后 0x80 反汇编", "```asm"]
        L += c["post_call_0x80_disasm"]
        L += ["```", "", "#### call 后 0x80 内内存操作数（%d 条）" %
              c["post_call_mem_ops_count"]]
        for r in c["post_call_mem_ops"][:60]:
            L.append("- `%s`" % r)
        L.append("")
    L += ["## 被调函数字段写入区 0x408610–0x408810", "",
          "指令数 `%d`，内存操作数（前 120 条）：" % evidence["callee"]["insn_count"]]
    L += ["- `%s`" % x for x in callee_mem[:120]]
    L += ["", "## 正反控（静态模式计数）", "",
          "- 正面窗口：" + json.dumps(evidence["controls"]["positive"]),
          "- 反面窗口：" + json.dumps(evidence["controls"]["negative_blocks"]),
          "", "## 源码/产物", "",
          "- 脚本：`forensic_a.py`",
          "- 完整证据：`evidence.json`",
          "- 裁决依据：见 `evidence.json.verdict`，由上游结合上述逐条地址/字节/反汇编定 H1/H2/H3。", ""]
    with open(os.path.join(OUT, "facts.md"), "w") as f:
        f.write("\n".join(L))

    log = [
        "# R402 Card A commands (one-shot)", "",
        "$ python3 %s" % os.path.join(OUT, "forensic_a.py"),
        "python3: %s" % sys.version.split()[0],
        "pefile: %s  capstone: %s" % (
            pefile.__version__, __import__("capstone").__version__),
        "binary sha256: %s" % sha,
        "PE sections: %s" % json.dumps(evidence["sections"]),
        "method: raw E8 rel32 byte scan over .text raw bytes; bounded detail=True "
        "disassembly on caller windows and callee window only; "
        "no full-text detail disasm; no runtime inference; gamemd.exe NOT launched.",
        "",
    ]
    with open(os.path.join(OUT, "commands.log"), "w") as f:
        f.write("\n".join(log))

    print("SHA256", sha)
    print("IMAGEBASE", evidence["image_base"], "TEXT", evidence["text_range"])
    print("SECTIONS", json.dumps(evidence["sections"]))
    print("XREF_COUNT", evidence["xrefs"]["count"], "MATCH",
          evidence["xrefs"]["sites_match_expected"])
    for x in xrefs:
        print("XREF", x["addr"], x["bytes"], x["file_offset"], x["disasm"])
    for entry in ENTRIES:
        c = evidence["callers"].get(hex(entry), {})
        print("CALLER", hex(entry), "SITE", c.get("call_site"),
              "CALL", c.get("call_disasm"))
        print("  PRE", json.dumps(c.get("pre_call_register_snapshot", {})))
        for p in c.get("pre_call_pushes", []):
            print("  PUSH", p["disasm"], p["kind"])
        for r in c.get("post_call_mem_ops", [])[:20]:
            print("  POST", r)
    print("CALLEE_INSNS", evidence["callee"]["insn_count"])
    for r in callee_mem[:80]:
        print("CALLEE_MEM", r)
    print("CONTROLS", json.dumps(evidence["controls"]))
    print("VERDICT", json.dumps(evidence["verdict"]))
    print("DONE evidence.json facts.md commands.log")


if __name__ == "__main__":
    main()
