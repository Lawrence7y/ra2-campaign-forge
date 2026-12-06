#!/usr/bin/env python3
"""R257 决定性检验：宿主-成员配对的跨站点一致性 + 反控 + 双实现比对。"""
import json, collections, random

H1 = json.load(open("_r257_r17/m1_hosts.json"))
H3 = json.load(open("_r257_r17/m3_evidence.json"))
SEED = 20261130

fam = collections.defaultdict(set)
for V, d in H3.items():
    for h in d.get("tops", []):
        if h["eff"] > 0:
            fam[(h["host"], V)].add(h["eff"])

multi = {k: sorted(v) for k, v in fam.items() if len(v) > 1}
res = dict(pairs_total=len(fam), pairs_multi_eff=len(multi),
           multi_detail=[[k[0], k[1], v] for k, v in list(multi.items())[:10]])

rnd = random.Random(SEED)
keys = list(H3)
sh = keys[:]; rnd.shuffle(sh)
remap = dict(zip(keys, sh))
fak = collections.defaultdict(set)
for V, d in H3.items():
    for h in d.get("tops", []):
        if h["eff"] > 0:
            fak[(h["host"], remap[V])].add(h["eff"])
res["ctrl_shuffled_pairs"] = len(fak)
res["ctrl_shuffled_multi"] = sum(1 for v in fak.values() if len(v) > 1)

agree = disagree = only1 = only3 = 0
for V, d in H1.items():
    s1 = {h["host"] for h in d["hosts"]}
    s3 = {h["host"] for h in H3.get(V, {}).get("tops", [])}
    if not s1 and not s3:
        continue
    if s1 == s3 or (s1 & s3):
        agree += 1
    elif s1 and s3:
        disagree += 1
    elif s1:
        only1 += 1
    else:
        only3 += 1
res["impl_compare"] = dict(agree=agree, disagree=disagree, only_m1=only1, only_m3=only3)

# 表级：m1 找到 41 张，m3 找到几张
res["m1_tables_with_host"] = sum(1 for d in H1.values() if d["hosts"])
res["m3_tables_with_pos"] = sum(1 for V, d in H3.items() if any(h["eff"] > 0 for h in d.get("tops", [])))
res["m3_tables_total_viol"] = len(H3)
json.dump(res, open("_r257_r17/m4_consistency.json", "w"), indent=1, ensure_ascii=False)
print(json.dumps(res, indent=1, ensure_ascii=False)[:2500])
