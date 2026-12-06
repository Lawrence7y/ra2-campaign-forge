#!/usr/bin/env python3
"""R257 决定性检验：宿主 H 的成员偏移自洽性（用 m1 回溯证据，eff == disp）。

真成员关系必须满足：
  C1 同一 (H,V) 在所有构造器副本里偏移唯一。
  C2 同一 H 下不同 V 不得占用同一偏移（一个槽位只能放一张表）。
  C3 同一 V 在不同 H 下可以不同偏移（允许），但同一 (H,V) 必须稳定。
反控：
  N1 把 V 随机重映射到别的表（保持站点/宿主/偏移），重跑 C1/C2。
  N2 若 C1 与 N1 无差异，则偏移自洽性不是真信号，只能算一致性检查。
"""
import json, collections, random

H1 = json.load(open("_r257_r17/m1_hosts.json"))
syms = json.load(open("out/reverse/symbols.json"))["classes"]
vt2n = {int(c["vtable_va"], 16): n for n, c in syms.items() if c.get("vtable_va")}

# 收集 (H, V, eff=disp) 证据；同一站点族按 (host, V) 聚合
ev = []
for V, d in H1.items():
    Vi = int(V, 16)
    for h in d["hosts"]:
        ev.append((int(h["host"], 16), Vi, h["disp"], int(h["site"], 16)))

per = collections.defaultdict(set)      # (H,V) -> effs
slot = collections.defaultdict(set)     # (H,eff) -> Vs
for H, V, e, s in ev:
    per[(H, V)].add(e)
    slot[(H, e)].add(V)

c1_multi = {k: sorted(v) for k, v in per.items() if len(v) > 1}
c2_conflict = {k: sorted(v) for k, v in slot.items() if len(v) > 1}

# 反控
rnd = random.Random(20261130)
Vs = sorted({V for _, V, _, _ in ev})
sh = Vs[:]; rnd.shuffle(sh)
rm = dict(zip(Vs, sh))
per2 = collections.defaultdict(set); slot2 = collections.defaultdict(set)
for H, V, e, s in ev:
    per2[(H, rm[V])].add(e); slot2[(H, e)].add(rm[V])
n1_multi = sum(1 for v in per2.values() if len(v) > 1)
n2_conflict = sum(1 for v in slot2.values() if len(v) > 1)

# 站点族数：同一 (H,V) 有多少条独立站点
fam = collections.Counter((H, V) for H, V, e, s in ev)

res = dict(
    evidence=len(ev),
    distinct_host_member_pairs=len(per),
    c1_pairs_with_multiple_offsets=len(c1_multi),
    c2_host_slots_with_two_tables=len(c2_conflict),
    ctrl_n1_pairs_with_multiple_offsets=n1_multi,
    ctrl_n2_host_slots_with_two_tables=n2_conflict,
    pairs_seen_at_multiple_sites=sum(1 for k, c in fam.items() if c > 1),
    c1_detail=[[hex(k[0]), hex(k[1]), v] for k, v in list(c1_multi.items())[:8]],
    c2_detail=[[hex(k[0]), k[1], [hex(x) for x in v]] for k, v in list(c2_conflict.items())[:8]],
    c2_named=[[vt2n.get(k[0], hex(k[0])), k[1], [vt2n.get(x, hex(x)) for x in v]]
              for k, v in list(c2_conflict.items())[:8]],
    multi_site_examples=[[vt2n.get(k[0], hex(k[0])), vt2n.get(k[1], hex(k[1])), c]
                         for k, c in fam.most_common(8)],
)
json.dump(res, open("_r257_r17/m5_offset.json", "w"), indent=1, ensure_ascii=False)
print(json.dumps(res, indent=1, ensure_ascii=False)[:3000])
