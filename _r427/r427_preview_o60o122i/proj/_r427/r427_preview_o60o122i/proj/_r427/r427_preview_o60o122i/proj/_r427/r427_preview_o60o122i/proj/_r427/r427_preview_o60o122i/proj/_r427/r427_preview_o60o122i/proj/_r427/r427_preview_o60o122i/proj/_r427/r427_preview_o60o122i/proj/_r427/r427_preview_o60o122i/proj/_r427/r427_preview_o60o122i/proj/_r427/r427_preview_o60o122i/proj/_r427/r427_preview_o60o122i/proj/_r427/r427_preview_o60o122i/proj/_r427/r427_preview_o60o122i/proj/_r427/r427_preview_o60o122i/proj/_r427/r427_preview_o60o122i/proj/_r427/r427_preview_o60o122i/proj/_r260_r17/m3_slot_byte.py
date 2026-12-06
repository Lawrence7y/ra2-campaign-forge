#!/usr/bin/env python3
"""R260 m3（主会话）：对写表最多的绝对地址槽做「地址+字节序列+交叉引用」逐条实证。
判据自测见 self_test()。
"""
import json, re, subprocess, collections, bisect

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
TOP = [0xabfda0, 0xb2d928, 0xb2d7f0, 0x87f5d8, 0x87f5f0]

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")

def self_test():
    m = LINE.match("  5b2de9:\tc7 06 08 05 7f 00    \tmov    DWORD PTR [esi],0x7f0508")
    assert m and m.group(1) == "5b2de9" and m.group(3) == "mov"
    assert m.group(4).strip() == "DWORD PTR [esi],0x7f0508"
    # 反例：无字节列的行必须被拒
    assert LINE.match("  5b2de9:\t\tmov eax,eax") is None
    assert LINE.match("Disassembly of section .text:") is None
    return True

def main():
    self_test()
    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ins = []
    for line in out.splitlines():
        m = LINE.match(line)
        if m:
            ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
    ins.sort()
    addr = [a for a, _, _, _ in ins]

    def fn_bounds(a):
        i = bisect.bisect_right(addr, a) - 1
        s = i
        while s > 0 and not ins[s - 1][2].startswith("ret"):
            s -= 1
        e = i
        while e < len(ins) - 1 and not ins[e][2].startswith("ret"):
            e += 1
        return s, e

    # 写侧：c7 05 形态
    writes = collections.defaultdict(list)
    for a, by, mn, ops in ins:
        if mn != "mov" or not by.startswith("c7 05 "):
            continue
        if not ops.startswith("DWORD PTR ds:0x") or "," not in ops:
            continue
        tgt, val = ops[len("DWORD PTR ds:"):].split(",", 1)
        try:
            ta = int(tgt, 16); vv = int(val.strip(), 16)
        except ValueError:
            continue
        if vv in T:
            writes[ta].append((a, by, vv))
    print("[W] targets:", len(writes), "sites:", sum(len(v) for v in writes.values()))

    # 读侧：所有提到这些目标地址的操作数
    def refs(t):
        pat = "ds:0x%x" % t
        pat2 = "[0x%x]" % t
        r = []
        for a, by, mn, ops in ins:
            if pat in ops or pat2 in ops:
                r.append((a, mn, ops))
        return r

    report = {"targets": {}}
    for t in TOP:
        ws = writes.get(t, [])
        rs = refs(t)
        ent = {"write_sites": [], "read_sites": len(rs), "reads": [[hex(a), mn, ops] for a, mn, ops in rs[:60]]}
        print("\n=== target 0x%x === writes=%d reads=%d" % (t, len(ws), len(rs)))
        fns = collections.Counter()
        for a, by, vv in ws:
            s, e = fn_bounds(a)
            fns[(hex(ins[s][0]), hex(ins[e][0]))] += 1
            ent["write_sites"].append(dict(site=hex(a), bytes=by, V=hex(vv), name=NAME[vv],
                                           fn=[hex(ins[s][0]), hex(ins[e][0])],
                                           offset_in_fn=a - ins[s][0]))
            print("  W %s  %-24s -> %s %s  fn %s..%s  (+%d)" % (hex(a), by, hex(vv), NAME[vv],
                  hex(ins[s][0]), hex(ins[e][0]), a - ins[s][0]))
        print("  distinct writing functions:", len(fns), "->", list(fns)[:6])
        for a, mn, ops in rs[:20]:
            print("  R %s  %-8s %s" % (hex(a), mn, ops))
        report["targets"][hex(t)] = ent
    json.dump(report, open("_r260_r17/m3_slot_byte.json", "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main()
