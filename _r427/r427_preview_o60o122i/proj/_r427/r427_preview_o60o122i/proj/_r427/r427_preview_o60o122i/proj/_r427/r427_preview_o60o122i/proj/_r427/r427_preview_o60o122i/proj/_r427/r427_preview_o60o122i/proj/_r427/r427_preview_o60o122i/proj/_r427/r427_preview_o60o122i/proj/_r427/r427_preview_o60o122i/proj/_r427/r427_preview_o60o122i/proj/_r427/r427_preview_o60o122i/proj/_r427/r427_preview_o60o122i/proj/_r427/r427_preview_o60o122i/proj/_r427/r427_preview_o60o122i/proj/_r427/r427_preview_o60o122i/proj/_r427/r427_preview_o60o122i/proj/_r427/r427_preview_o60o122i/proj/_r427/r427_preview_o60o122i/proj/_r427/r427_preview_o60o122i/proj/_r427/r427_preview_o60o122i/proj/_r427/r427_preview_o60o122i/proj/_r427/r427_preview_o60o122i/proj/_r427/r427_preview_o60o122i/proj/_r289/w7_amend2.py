import os,hashlib
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
TS='20261202T051500'
# --- R14_COMMON 2.357 J/K amendment ---
p='lead/next_re_20261117_r14/R14_COMMON.md'
d=open(p,'rb').read(); assert d.count(b'\r')==1081
with open('R17_LEAD_BASELINE/R14_COMMON.md.r289amend_'+TS+'.bak','xb') as f: f.write(d)
s=d.decode('utf8')
old="""**J 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL，另有 m39/m40/m45/m46 明细；全部复用 _r281_lead/insn.tsv，未重扫 .text、未开 detail。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立复算得 487 直接解引用 / 187 ecx 传递，与我方 355 / 174 口径差异已定位为窗口与去重口径，结论一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 返回索引 -1 形态、三全局定性、0x7c8d20 折叠 strcmp 全部对上）。#1066 deepseek/audit 本轮判为 running，未回收（见看板 R289 记录）。"""
assert old in s
new="""**J 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL、m48_audit_recalc.py 15 PASS / 0 FAIL，另有 m39/m40/m45/m46 明细；全部复用 _r281_lead/insn.tsv，未重扫 .text、未开 detail。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立复算得 487 直接解引用 / 187 ecx 传递，与我方 355 / 174 口径差异已定位为窗口与去重口径，结论一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 返回索引 -1 形态、三全局定性、0x7c8d20 折叠 strcmp 全部对上）、#1066 deepseek-v4.1-flash/audit R289_C_AUDIT 24 轮 11.6 分钟（预算 2 分钟，OVERTIME 如实记录）：A1/A2/A3/A4/A6 CONFIRMED，A5 CONFIRMED 但限定 TechnoClass 作用域，A7 PARTIAL（0x7018c0 无调用者）；反控 2 判「0 处直接解引用」不成立并给出 0x6f9f42 → 0x6f9f48 读 House+0x1ec 的闭环硬例；反控 3 指出 0x69712e 为 byte 写且 0x697135 写 +0x21d ⇒ 该类同偏移是字节语义。审计 0 条 REFUTED、0 条与本方冲突。

**J2 审计复算采纳的五条订正（m48 逐条复算）.** ① 0x6f4623 是 mov ecx,0xa8ec78（b9 78 ec a8 00），call 只在 0x6f462c ff 52 10，0x6f4628 89 74 24 10 传 &this；② 0x7018c0 全语料 0 个 call/jmp 指向，且全镜像 4 字节对齐扫描无任何指针等于 0x7018c0 ⇒ 只能按 +0x21c/+0x41a 字段配对做软归属；③ 0x6f9f42 8b 8e 1c 02 00 00 → 0x6f9f48 8a 81 ec 01 00 00 是「+0x21c 所指对象的 +0x1ec」与 A6 标志闭环；④ 0x69712e 是 byte 写、0x697135 写 +0x21d；⑤ 0x4f54a0 返回 this（0x4f652f 8b c5、0x4f6537 c2 04 00 ret 4），0x52d9de / 0x685231 两处 0xa83d4c 清零前均有 33 db。结论作用域据此限定为「TechnoClass 的 +0x21c 是 HouseClass*」，不外推到全语料。"""
s=s.replace(old,new)
open(p,'wb').write(s.encode('utf8'))
d2=open(p,'rb').read(); print("R14_COMMON CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2))); assert d2.count(b'\r')==1081

# --- LEDGER §1410 item 10 amendment ---
p2='lead/GOAL_THREE_TARGETS_20261018.md'
d3=open(p2,'rb').read(); assert d3.count(b'\r')==337
with open('R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.r289amend_'+TS+'.bak','xb') as f: f.write(d3)
s2=d3.decode('utf8')
old2="10. **未取得.** ① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名（置 1 条件已见 [esp+0x10]==0）；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。"
assert old2 in s2
new2="""10. **跨家族审计 #1066 与复算.** 审计 24 轮 11.6 min（预算 2 min，OVERTIME 记实）：A1/A2/A3/A4/A6 CONFIRMED、A5 CONFIRMED（限定 TechnoClass 作用域）、A7 PARTIAL，反控 1 成立（9 个对象写站点中 4 硬归属 + 1 软归属、4 处不可归属）、反控 2 判「0 处直接解引用」不成立并给 0x6f9f42 → 0x6f9f48 硬例、反控 3 指出 0x69712e 为 byte 写且 0x697135 写 +0x21d。主会话 m48_audit_recalc.py 15 PASS / 0 FAIL 采纳五条订正：0x6f4623 是 mov ecx,0xa8ec78（call 在 0x6f462c ff 52 10，0x6f4628 传 &this）；0x7018c0 无任何 call/jmp 与指针引用（软归属）；0x6f9f48 读 House+0x1ec 闭环；0x69712e/0x697135 字节语义；0x4f54a0 返回 this（0x4f652f 8b c5 / 0x4f6537 c2 04 00）且 0xa83d4c 两处清零前有 33 db。审计 0 条 REFUTED、0 条与本方冲突；结论作用域限定为 TechnoClass。

11. **未取得.** ① 0x68ace9 的 [0xa8022c]+idx*4 索引来源（审计称来自 0x50c170 返回、-1 取 0，待独立复核）；② HouseClass +0x1ec 业务名（0x6880ad 置 1、0x6881b1 对后续 House 清 0）；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。"""
s2=s2.replace(old2,new2)
open(p2,'wb').write(s2.encode('utf8'))
d4=open(p2,'rb').read(); print("LEDGER CR=%d LF=%d bytes=%d"%(d4.count(b'\r'),d4.count(b'\n'),len(d4))); assert d4.count(b'\r')==337
