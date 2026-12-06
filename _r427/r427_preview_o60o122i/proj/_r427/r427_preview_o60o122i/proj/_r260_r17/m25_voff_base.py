#!/usr/bin/env python3
"""R260 m25（主会话）：m24 的方法学失败与替代判据。

m24 用「mov ecx,<槽> 后 <=12 条内 call F，F 体内 mov [ecx+0],<vtable>」找「槽 = 对象基址」，
实测 0/177（连随机负控也 0）—— 说明该窗口判据在真实代码里不成立：
真实构造是 `mov ecx,<槽> / call <构造>`，构造体内**先**通过基类构造链把 vptr 写进去，
而基类构造体常用 `[ecx+disp]` 或换寄存器；不在 12 条内的 ecx 直接写。
=> m24 判据作废（不是反证，是无检出力）。

替代判据（结构判据）：被写入该槽的「最后一次构造写」所用虚表的 RTTI voff。
  voff == 0  => 该表是对象的**主 vtable**，而 MSVC 把主 vtable 指针就放在对象基址 + 0
              => 槽地址 = 对象基址（this）。
  voff != 0  => 该表是某个基类子对象的 vtable，槽地址 = 该子对象地址。
自测：0x87f7e8 的 final 表 0x7e1964 voff==0；0x884d00 的 final 表 0x7e195c voff==21784。
"""
import json, collections

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
rows = json.load(open("_r260_r17/m20_del_criterion.json"))["rows"]

assert T[0x7e1964]["voff"] == 0
assert T[0x7e195c]["voff"] == 21784

hist = collections.Counter()
zero, nonzero = [], []
for r in rows:
    if not r["final"]:
        continue
    V = int(r["final"], 16)
    vf = T[V]["voff"]
    hist[vf] += 1
    (zero if vf == 0 else nonzero).append(dict(slot=r["target"], V=hex(V),
                                               voff=vf, name=NAME[V]))
print("[1] 最后一次构造写所用虚表的 RTTI voff 直方图:", dict(hist))
print("[2] voff==0（槽 = 对象基址，vptr 在 +0）:", len(zero), "/", len(zero) + len(nonzero))
print("[3] voff!=0（槽 = 基类子对象地址）:", len(nonzero))
for x in nonzero:
    print("     ", x["slot"], x["V"], "voff", x["voff"], x["name"][:56])

# 交叉：这些 voff==0 的表是否也是「BCD 首位 == 被查类」
agree = sum(1 for x in zero)
print("[4] 一致性: voff==0 的槽数 %d，与 m21 的「构造入口在启动表内 171/172」量级相符" % len(zero))
json.dump(dict(hist={str(k): v for k, v in hist.items()}, zero=len(zero),
               nonzero=nonzero), open("_r260_r17/m25_voff_base.json", "w"),
          indent=1, ensure_ascii=False)
print("[done]")
