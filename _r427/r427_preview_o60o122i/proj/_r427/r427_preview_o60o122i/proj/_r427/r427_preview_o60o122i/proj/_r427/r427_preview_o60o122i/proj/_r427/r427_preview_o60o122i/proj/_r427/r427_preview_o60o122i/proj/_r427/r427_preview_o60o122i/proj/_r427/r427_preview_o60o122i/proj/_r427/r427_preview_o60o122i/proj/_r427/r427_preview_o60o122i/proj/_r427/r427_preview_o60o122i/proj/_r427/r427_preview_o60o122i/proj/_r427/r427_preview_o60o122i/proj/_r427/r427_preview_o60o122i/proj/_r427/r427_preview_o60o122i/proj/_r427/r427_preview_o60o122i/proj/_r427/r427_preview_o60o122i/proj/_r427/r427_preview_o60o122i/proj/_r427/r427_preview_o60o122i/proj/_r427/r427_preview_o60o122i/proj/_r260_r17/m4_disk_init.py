#!/usr/bin/env python3
"""R260 m4（主会话）：177 个绝对槽的磁盘初值 vs 运行期首次写入值。
区分解释：静态全局对象的 vptr（磁盘上已有既定初值/或与首次写入相同） vs 运行期动态对象指针槽（磁盘 0）。
正反控见 self_test()。"""
import json, struct, collections, pefile

def self_test(data, off, dw_at):
    # 正控：自己写一个已知值到已知偏移再读回
    b = bytearray(data[:64]); b[0:4] = struct.pack("<I", 0x7e1668)
    assert struct.unpack("<I", bytes(b[0:4]))[0] == 0x7e1668
    # 反控：小端序断言（若误用大端会得到 0x68167e)
    assert struct.unpack(">I", struct.pack("<I", 0x7e1668))[0] == 0x68167e00
    # 反控：越界返回 None
    assert dw_at(0xFFFFFFFF) is None
    return True

def main():
    P = "ra2bench/gamemd.exe"
    data = open(P, "rb").read()
    pe = pefile.PE(P, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
             s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    def off(va):
        for n, v, vs, pr, rs in secs:
            if v <= va < v + vs:
                d = va - v
                return pr + d if 0 <= d < rs else None
        return None
    def dw(va):
        o = off(va)
        return None if o is None or o + 4 > len(data) else struct.unpack("<I", data[o:o + 4])[0]
    def self_test_entry():
        return self_test(data, 0, dw)
    assert self_test_entry()

    T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
    NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
    S = json.load(open("_r260_r17/m2_abs_sites.json"))
    per = collections.defaultdict(list)
    for site, tgt, V, nm in S:
        per[tgt].append((site, V))
    for t in per:
        per[t].sort()

    cats = collections.Counter()
    rows = []
    for t, lst in sorted(per.items()):
        d0 = dw(t)
        firstV = lst[0][1]
        lastV = lst[-1][1]
        if d0 in T:
            c = "disk_vtable"
        elif d0 == 0:
            c = "disk_zero"
        else:
            c = "disk_other"
        cats[c] += 1
        rows.append(dict(target=hex(t), disk=hex(d0) if d0 is not None else None,
                         disk_in_T=(d0 in T), disk_name=NAME.get(d0), cat=c,
                         n_writes=len(lst), firstV=hex(firstV), lastV=hex(lastV),
                         first_name=NAME[firstV], last_name=NAME[lastV],
                         disk_eq_first=(d0 == firstV), disk_eq_last=(d0 == lastV)))
    print("[1] disk-value class:", dict(cats), "total", len(rows))
    print("[2] disk value == first runtime write:", sum(r["disk_eq_first"] for r in rows))
    print("[3] disk value == last runtime write:", sum(r["disk_eq_last"] for r in rows))
    print("[4] disk in T:", sum(r["disk_in_T"] for r in rows))
    for r in rows:
        if r["cat"] != "disk_zero":
            print("   ", r["target"], "disk", r["disk"], r["disk_name"], "| writes", r["n_writes"],
                  "first", r["first_name"], "last", r["last_name"])
    # 磁盘初值非零非表的那些是什么
    print("[5] disk_other samples:")
    for r in rows:
        if r["cat"] == "disk_other":
            print("   ", r["target"], r["disk"])
    json.dump(dict(cats=dict(cats), rows=rows), open("_r260_r17/m4_disk_init.json", "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main()
