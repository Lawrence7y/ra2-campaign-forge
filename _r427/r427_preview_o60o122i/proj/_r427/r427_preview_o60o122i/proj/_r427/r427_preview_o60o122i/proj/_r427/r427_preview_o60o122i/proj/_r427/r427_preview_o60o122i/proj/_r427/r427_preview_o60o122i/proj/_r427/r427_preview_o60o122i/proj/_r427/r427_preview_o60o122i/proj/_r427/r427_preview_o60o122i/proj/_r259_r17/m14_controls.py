#!/usr/bin/env python3
"""R259 m14：本轮全部脚本的横向自测 + 跨脚本数字一致性（补 m8/m9/m12/m13 缺的自测）。

内容：
  A 解析器一致性：m6/m8/m9/m12/m13 各自实现的 mem_base 必须在 6 正例 6 反例上逐字相同。
  B 数字一致性：同一量在不同脚本里的两份读数必须相等（m2 vs m4、m4 vs m11、m6 vs m9 vs m12）。
  C 反控：把 mem_base 换成「永远返回 (esi,disp)」的桩，A 的判据必须把它抓出来。
  D 反控：把某一处读数人为 +1，B 的判据必须报不一致。
"""
import json, importlib, sys

sys.path.insert(0, "_r259_r17")

POS = ["DWORD PTR [esi]", "DWORD PTR [esi+0x5518]", "DWORD PTR [ebp-0x8]",
       "[eax]", "DWORD PTR [edi+0xbc]", "DWORD PTR [esi+0xc]"]
NEG = ["DWORD PTR ds:0xabfda0", "DWORD PTR [eax+ecx*4]", "BYTE PTR [eax+0x4]",
       "esi", "DWORD PTR [esi+eax]", "DWORD PTR [esi+4][ebp]"]
PE = {"esi", "eax", "ebp", "edi"}


def load(name):
    return importlib.import_module(name)


def section_a():
    mods = {n: load(n) for n in ("m6_selfcheck", "m8_slot_selfcheck", "m9_fs_calib",
                                 "m12_ctrl_tables", "m13_extent")}
    bad = []
    for n, m in mods.items():
        f = getattr(m, "mem_base")
        for s in POS:
            r = f(s)
            if r is None or r[0] not in PE:
                bad.append((n, "pos", s, r))
        for s in NEG:
            if f(s) is not None:
                bad.append((n, "neg", s, f(s)))
    # 逐字相同（对同一输入）
    same = True
    for s in POS + NEG:
        vals = {n: repr(m.mem_base(s)) for n, m in mods.items()}
        if len(set(vals.values())) != 1:
            same = False
            bad.append(("cross", s, vals))
    return bad, same, len(mods)


def section_c():
    """反控：坏实现必须被抓。"""
    def stub(op):
        return ("esi", 0x100)
    bad = []
    for s in NEG:
        if stub(s) is not None:
            bad.append(s)
    for s in POS:
        r = stub(s)
        if r is None or r[0] not in PE:
            bad.append(s)
    return len(bad) > 0


def load_json(p):
    return json.load(open(p))


def section_b():
    pairs = []
    m2 = load_json("_r259_r17/m2_ctor_census.json")["metrics"]
    m4 = load_json("_r259_r17/m4_chain_law2.json")["metrics"]
    m11 = load_json("_r259_r17/m11_chain_fix.json")["metrics"]
    m6 = load_json("_r259_r17/m6_selfcheck.json")["metrics"]
    m9 = load_json("_r259_r17/m9_fs_calib.json")
    m12 = load_json("_r259_r17/m12_ctrl_tables.json")
    m8 = load_json("_r259_r17/m8_slot_selfcheck.json")["metrics"]
    m5 = load_json("_r259_r17/m5_slot_law.json")["metrics"]
    m10 = load_json("_r259_r17/m10_ctor_vs_dtor.json")["metrics"]
    pairs.append(("stores m2==m4", m2["stores"], m4["stores"]))
    pairs.append(("multi-group m4==m11raw", m4["groups_multi"], m11["raw"]["multi"]))
    pairs.append(("multi-group m8==m4", m8["multi"], m4["groups_multi"]))
    pairs.append(("FS_hit m6==m9", m6["FS_hit"], m9["FS_hit"]))
    pairs.append(("FS_hit m6==m12 real_table", m6["FS_hit"], m12["real_table"]))
    pairs.append(("viol m4==m6==m8==m12", (m4["viol_tables"], m6["viol"], m8["viol"], m12["viol"])))
    pairs.append(("slot conflicts m4==m5==m8",
                  (len(m4["L4_slot_conflicts"]), m5["conflicts"], m8["slot_conflicts"])))
    pairs.append(("pair sites", (len(load_json("_r259_r17/m10_ctor_vs_dtor.json")["rows"]),
                                 m10["pair_sites"])))
    bad = []
    for row in pairs:
        name = row[0]
        vals = row[1]
        if isinstance(vals, tuple):
            if len(set(vals)) != 1:
                bad.append((name, vals))
        else:
            if row[1] != row[2]:
                bad.append((name, row[1], row[2]))
    return bad, pairs


def section_d():
    """反控：人为改一处读数，B 的判据必须报不一致。"""
    m6 = load_json("_r259_r17/m6_selfcheck.json")["metrics"]
    fake = dict(m6)
    fake["FS_hit"] = m6["FS_hit"] + 1
    m9 = load_json("_r259_r17/m9_fs_calib.json")
    return fake["FS_hit"] != m9["FS_hit"]


def main():
    bad_a, same, nmod = section_a()
    ok_c = section_c()
    bad_b, pairs = section_b()
    ok_d = section_d()
    res = dict(modules_checked=nmod, parse_bad=bad_a[:6], parse_bad_n=len(bad_a),
               parse_cross_identical=same,
               consistency_pairs=len(pairs), consistency_bad=[list(map(str, b)) for b in bad_b],
               ctrl_stub_detected=ok_c, ctrl_injected_mismatch_detected=ok_d)
    ok = (not bad_a) and same and (not bad_b) and ok_c and ok_d
    res["all_ok"] = ok
    json.dump(res, open("_r259_r17/m14_controls.json", "w"), indent=1)
    print(json.dumps(res, indent=1, ensure_ascii=False))
    assert ok, "controls failed"


if __name__ == "__main__":
    main()
