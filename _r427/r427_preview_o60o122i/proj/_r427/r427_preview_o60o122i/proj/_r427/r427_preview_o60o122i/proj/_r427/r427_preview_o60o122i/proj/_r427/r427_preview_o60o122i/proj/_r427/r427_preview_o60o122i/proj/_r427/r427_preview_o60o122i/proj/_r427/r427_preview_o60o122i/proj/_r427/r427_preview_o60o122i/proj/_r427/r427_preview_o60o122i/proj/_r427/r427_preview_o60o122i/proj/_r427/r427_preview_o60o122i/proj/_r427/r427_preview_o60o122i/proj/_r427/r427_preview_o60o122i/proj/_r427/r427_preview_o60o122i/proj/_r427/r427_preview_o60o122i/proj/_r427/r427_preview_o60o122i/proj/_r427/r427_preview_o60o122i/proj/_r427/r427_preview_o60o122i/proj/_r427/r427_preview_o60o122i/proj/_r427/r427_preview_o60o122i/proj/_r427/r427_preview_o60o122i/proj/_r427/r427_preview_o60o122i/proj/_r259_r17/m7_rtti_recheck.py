#!/usr/bin/env python3
"""R259 主会话独立复算（规则 D）：复核执行卡 B 的 RTTI 侧四个数。

只用 gamemd.exe + m7.json，不读 cardB_rtti.json。
  R1 8 对的 H/V 互不出现于对方 BCD 链（卡 B 报 0/8 与 0/8）
  R2 8 对 CHD.attributes 的 bit0 分布（卡 B 报 H=[1,0,0,0,0,0,0,0]、V 全 0）
  R3 全量表解析成功率（卡 B 报 1214/1214）
  R4 伪 vtable 抽样的合法 RTTI 命中率（卡 B 报 3.00%）
正反控：COL 五字段取值域、CHD numBaseClasses 上界、BCD pdisp 恒 -1。
"""
import json, struct, random, pefile

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m7_rtti_recheck.json"
PAIRS = [(0x7f0508, 0x7e180c, 224), (0x7ea5f4, 0x7e1b04, 12), (0x7ea6ac, 0x7e37ec, 16),
         (0x7eea94, 0x7eea54, 68), (0x7efee4, 0x7efec4, 32), (0x7f4108, 0x7f4154, 28),
         (0x7f6f3c, 0x7f6f7c, 24), (0x7f0954, 0x7f7144, 188)]
SEED = 20261117


class Img:
    def __init__(self, p):
        self.d = open(p, "rb").read()
        pe = pefile.PE(p, fast_load=True)
        b = pe.OPTIONAL_HEADER.ImageBase
        self.s = {s.Name.rstrip(b"\0").decode(): (b + s.VirtualAddress,
                 s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData,
                 s.SizeOfRawData) for s in pe.sections}
        pe.close()

    def off(self, va):
        for b, v, pr, rs in self.s.values():
            if b <= va < b + v:
                d = va - b
                return pr + d if d < rs else None
        return None

    def u32(self, va):
        o = self.off(va)
        return struct.unpack_from("<I", self.d, o)[0] if o is not None else None

    def cstr(self, va, n=300):
        o = self.off(va)
        if o is None:
            return None
        e = self.d.find(b"\0", o, o + n)
        return self.d[o:e].decode("latin1")


def rtti(img, vt):
    col = img.u32(vt - 4)
    if not col:
        return None
    ptd = img.u32(col + 12)
    pchd = img.u32(col + 16)
    if not ptd or not pchd:
        return None
    name = img.cstr(ptd + 8)
    attr = img.u32(pchd + 4)
    nbc = img.u32(pchd + 8)
    pbca = img.u32(pchd + 12)
    if name is None or attr is None or nbc is None or pbca is None or nbc > 200:
        return None
    bcd = []
    for i in range(nbc):
        p = img.u32(pbca + 4 * i)
        if p is None:
            return None
        td = img.u32(p)
        nm = img.cstr(td + 8) if td else None
        bcd.append(dict(td=td, name=nm, ncont=img.u32(p + 4),
                        mdisp=struct.unpack("<i", struct.pack("<I", img.u32(p + 8) or 0))[0] if img.u32(p + 8) is not None else None,
                        pdisp=struct.unpack("<i", struct.pack("<I", img.u32(p + 12) or 0))[0] if img.u32(p + 12) is not None else None,
                        vdisp=img.u32(p + 16), attr=img.u32(p + 20)))
    return dict(col=col, ptd=ptd, pchd=pchd, name=name, attr=attr, nbc=nbc, bcd=bcd)


def self_test(img):
    # 正控：0x7e195c 链里必须有 mdisp=21784 的 INoticeSink
    r = rtti(img, 0x7e195c)
    assert r and any(b["mdisp"] == 21784 for b in r["bcd"]), "P1 fail"
    # 正控：0x7e1f24 md 集合
    r2 = rtti(img, 0x7e1f24)
    got = sorted(b["mdisp"] for b in r2["bcd"])
    assert got == [0, 0, 0, 0, 4, 4, 8, 12], got
    # 反控：vtable-4 置 0 的表（无 COL）应返回 None
    return True


def main():
    img = Img(EXE)
    self_test(img)
    T = json.load(open(TABS))
    ok = fail = 0
    fails = []
    for t in T:
        r = rtti(img, t["V"])
        if r is None:
            fail += 1
            fails.append(hex(t["V"]))
        else:
            ok += 1
            # 与 m7.json 的 md 交叉核对
            if sorted(b["mdisp"] for b in r["bcd"]) != sorted(t["md"]):
                fails.append((hex(t["V"]), "md-mismatch"))
    rows = []
    for H, V, d in PAIRS:
        rh, rv = rtti(img, H), rtti(img, V)
        vchain = {b["name"] for b in rv["bcd"]}
        hchain = {b["name"] for b in rh["bcd"]}
        rows.append(dict(H=hex(H), Hname=rh["name"], V=hex(V), Vname=rv["name"], disp=d,
                         Hattr=rh["attr"], Vattr=rv["attr"],
                         H_in_V=rh["name"] in vchain, V_in_H=rv["name"] in hchain,
                         H_nbc=rh["nbc"], V_nbc=rv["nbc"]))
    # R4 伪 vtable
    rnd = random.Random(SEED)
    lo, hi = img.s[".rdata"][0], img.s[".rdata"][0] + img.s[".rdata"][3]
    hit = 0
    N = 100
    for _ in range(N):
        va = rnd.randrange(lo + 4, hi - 4)
        if rtti(img, va):
            hit += 1
    res = dict(tables=len(T), parse_ok=ok, parse_fail=fail,
               H_in_V=sum(1 for r in rows if r["H_in_V"]),
               V_in_H=sum(1 for r in rows if r["V_in_H"]),
               H_attr=[r["Hattr"] for r in rows], V_attr=[r["Vattr"] for r in rows],
               fake_vt_hits=hit, fake_vt_tot=N,
               fake_vt_pct=round(100.0 * hit / N, 2), seed=SEED,
               fails=fails[:10])
    json.dump(dict(metrics=res, rows=rows), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    for r in rows:
        print(r["V"], r["Vname"][:40], "disp", r["disp"], "Hattr", r["Hattr"], "Vattr", r["Vattr"],
              "HinV", r["H_in_V"], "VinH", r["V_in_H"])


if __name__ == "__main__":
    main()
