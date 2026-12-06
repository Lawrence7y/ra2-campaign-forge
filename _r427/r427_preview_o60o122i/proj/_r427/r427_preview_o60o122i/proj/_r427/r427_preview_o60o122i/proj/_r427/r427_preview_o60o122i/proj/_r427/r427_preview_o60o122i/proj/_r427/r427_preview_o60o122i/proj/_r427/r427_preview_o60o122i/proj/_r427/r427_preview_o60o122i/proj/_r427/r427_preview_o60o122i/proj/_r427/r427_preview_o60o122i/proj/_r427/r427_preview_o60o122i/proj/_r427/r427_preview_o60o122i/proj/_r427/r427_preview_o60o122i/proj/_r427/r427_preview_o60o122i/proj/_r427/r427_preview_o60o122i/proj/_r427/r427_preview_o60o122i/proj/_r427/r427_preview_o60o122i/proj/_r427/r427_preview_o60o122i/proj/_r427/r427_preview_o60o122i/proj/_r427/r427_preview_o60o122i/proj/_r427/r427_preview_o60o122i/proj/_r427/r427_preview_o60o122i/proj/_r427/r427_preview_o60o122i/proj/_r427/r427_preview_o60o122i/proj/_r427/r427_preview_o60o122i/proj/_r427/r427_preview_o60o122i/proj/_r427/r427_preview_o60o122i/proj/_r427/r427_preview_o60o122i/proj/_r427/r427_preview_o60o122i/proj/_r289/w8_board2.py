import os,hashlib
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
d=open(p,'rb').read(); print("before CR=%d LF=%d"%(d.count(b'\r'),d.count(b'\n')))
assert d.count(b'\r')==0
with open('R17_LEAD_BASELINE/STATUS_BOARD.md.r289amend_20261202T051500.bak','xb') as f: f.write(d)
s=d.decode('utf8')
old="- 子代理：#1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 差异定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全部对上，主体类 vptr 如实报不确定）。#1066 deepseek/audit R289_C_AUDIT 发起后长期 running（turns 0），轮末未回收、结论未采纳，如实记录。"
assert old in s
new="""- 子代理：#1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 差异定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全部对上，主体类 vptr 如实报不确定）、#1066 deepseek-v4.1-flash/audit R289_C_AUDIT 24 轮 11.6 min（预算 2 min，OVERTIME 如实记录）。
- 跨家族审计 #1066 与复算：A1/A2/A3/A4/A6 CONFIRMED、A5 CONFIRMED（限定 TechnoClass 作用域）、A7 PARTIAL（0x7018c0 全语料 0 call/jmp、全镜像 0 指针引用，仅能字段配对软归属）；反控 1 成立（9 个对象写站点中 4 硬归属 + 1 软归属、4 处不可归属）、反控 2 判「0 处直接解引用」不成立并给 0x6f9f42 8b 8e 1c 02 00 00 → 0x6f9f48 8a 81 ec 01 00 00 读 House+0x1ec 的闭环硬例、反控 3 指出 0x69712e 为 byte 写且 0x697135 写 +0x21d ⇒ 该类同偏移是字节语义。主会话 _r289/m48_audit_recalc.py 15 PASS / 0 FAIL 逐条复算并采纳五条订正：0x6f4623 是 mov ecx,0xa8ec78（call 在 0x6f462c ff 52 10、0x6f4628 传 &this）；0x7018c0 软归属；0x6f9f48 House+0x1ec 闭环；0x69712e/0x697135 字节语义；0x4f54a0 返回 this（0x4f652f 8b c5、0x4f6537 c2 04 00）且 0xa83d4c 两处清零前有 33 db。审计 0 条 REFUTED、0 条与本方冲突；结论作用域据此限定为「TechnoClass 的 +0x21c 是 HouseClass*」。"""
s=s.replace(old,new)
open(p,'wb').write(s.encode('utf8'))
d2=open(p,'rb').read(); print("after CR=%d LF=%d"%(d2.count(b'\r'),d2.count(b'\n'))); assert d2.count(b'\r')==0
