import os,hashlib
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
TS='20261202T051500'
# amended LEAD_LOCK tail: replace the J/K lines of the SM section with audit-aware text
p='lead/LEAD_LOCK'
d=open(p,'rb').read(); print("before CR=%d LF=%d"%(d.count(b'\r'),d.count(b'\n')))
assert d.count(b'\r')==137
bak='R17_LEAD_BASELINE/LEAD_LOCK.r289amend_'+TS+'.bak'
with open(bak,'xb') as f: f.write(d)
print("BAK",bak,sha(bak)[:16])
old_j="**J · 对齐反控.** +0x218 引用 416、+0x220 引用 70、+0x21a / +0x21b 引 0、+0x21d / +0x21e 各 1。"
assert old_j in d.decode('utf8')
s=d.decode('utf8').replace(old_j, """**J · 对齐反控.** +0x218 引用 416、+0x220 引用 70、+0x21a / +0x21b 引 0、+0x21d / +0x21e 各 1。""")
tail_old="""**K · 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39 / m40 / m45 / m46 为明细。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 的差异已定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全对上、主体类 vptr 如实报不确定）。#1066 deepseek/audit 发起后长期 running，轮末未回收，结论未采纳。

**L · 未取得.** ① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
"""
tail_new="""**K · 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39 / m40 / m45 / m46 为明细。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 的差异已定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全对上、主体类 vptr 如实报不确定）、#1066 deepseek-v4.1-flash/audit R289_C_AUDIT 24 轮 11.6 min（预算 2 min，记 OVERTIME）：A1/A2/A3/A4/A6 CONFIRMED、A5 CONFIRMED 但限定 TechnoClass 作用域、A7 PARTIAL（0x7018c0 无调用者）；反控 1 成立（9 个对象写站点中 4 硬归属 TechnoClass + 1 软归属，4 处不可归属）、反控 2 判「0 处直接解引用」不成立并给出 0x6f9f42 → 0x6f9f48 读 House+0x1ec 的闭环硬例、反控 3 指出 0x69712e 是 byte 写且 0x697135 写 +0x21d ⇒ +0x21c 在该类为字节/位域。

**L · 审计复算（_r289/m48_audit_recalc.py 15 PASS / 0 FAIL）.** 采纳的订正：① A2 的 0x6f4623 是 mov ecx,0xa8ec78（b9 78 ec a8 00），call 只在 0x6f462c ff 52 10，且 0x6f4628 89 74 24 10 传的是 &this（VectorClass::Add 取指针的指针）；② A7 的软归属成立：全语料 0 个 call/jmp 指向 0x7018c0，且全镜像无任何 4 字节指针等于 0x7018c0（逐段枚举 4 字节对齐扫描，命中 0）；③ 审计新线索 0x6f9f42 8b 8e 1c 02 00 00 → 0x6f9f48 8a 81 ec 01 00 00 证「+0x21c 指向对象的 +0x1ec」与 A6 的 House 标志闭环；④ 0x69712e 是 byte 写且 0x697135 写 +0x21d ⇒ 该类同偏移是字节语义；⑤ 0x4f54a0 返回 this（0x4f652f 8b c5、0x4f6537 c2 04 00 ret 4）；⑥ 0xa83d4c 的 4 写者中 0x52d9de / 0x685231 前均有 33 db（写 0 清零）。未被采纳的：无（审计 0 条 REFUTED 且 0 条与我方冲突）。作用域订正已写入：本结论表述为「TechnoClass 的 +0x21c 是 HouseClass*」，不外推到全语料。

**M · 未取得.** ① 0x68ace9 的 [0xa8022c]+idx*4 索引来源（审计指 0x50c170 返回、-1 时取 0，待独立复核）；② HouseClass +0x1ec 业务名（0x6880ad 置 1、0x6881b1 对后续 House 清 0 已见）；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
"""
assert tail_old in s
s=s.replace(tail_old,tail_new)
open(p,'wb').write(s.encode('utf8'))
d2=open(p,'rb').read(); print("after CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2)))
assert d2.count(b'\r')==137
