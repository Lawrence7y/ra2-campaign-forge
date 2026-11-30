import hashlib, time
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
old=open(p,'rb').read()
assert old.count(b'\r')==0
s=old.decode('utf-8')
OLD=("**子代理与并发.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡：全文件扫描 + 正反控 + 结论，与主会话独立判据一致，主会话已复算）；"
     "#913 hy4/exec（B 卡：.data 影子区 0x80f0e0/0x80f2f0 读写面）本轮收口时仍未结束，结果**不并入本轮任何断言**，顺延 R274。"
     "并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。")
NEW=("**子代理与并发.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡：全文件扫描 + 正反控 + 结论，与主会话独立判据一致，已复算）；"
     "#913 hy4/exec 45 轮 27.68 分 **OVERTIME**（预算 8 分，B 卡：影子区 0x80f0e0..0x812000 读写面）。"
     "**规则 D 复算后方向采纳、数字不采纳**：该卡指令数口径自相矛盾（先 1150117、后 155215，而 R272 全段实测 1394444）故「0 命中」只作下界；"
     "且两次把该区间当作 .data，实际是 .rdata 尾部（.data 从 0x812000 起）。"
     "主会话改用字节级判据定案：.text 内任意对齐 dword 取值落 [0x80f0e0,0x812000) 共 30 处、4 字节对齐 8 处、"
     "前 1 字节属 imm32 操作码集的仅 2 处（0x4c3db5 mov ecx,0x80ffff；0x79b19e mov eax,0x80ff00），"
     "两值均不落 0x14 槽边界且 0x80ffff 全文件 445 处 ⇒ 常量非表指针。"
     "⇒ R272 未取得 (b) 由「无静态精确引用」升级为「无静态引用」（计算型跨节间接访问仍不可静态排除）。并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。")
assert OLD in s, 'anchor not found'
s2=s.replace(OLD,NEW)
new=s2.encode('utf-8')
assert new.count(b'\r')==0
bak='R17_LEAD_BASELINE/STATUS_BOARD.md.before_r273_amend_'+time.strftime('%Y%m%d_%H%M%S')+'.bak'
open(bak,'xb').write(old)
open(p,'wb').write(new)
rb=open(p,'rb').read()
print('BAK',bak)
print('CR',rb.count(b'\r'),'lines',rb.count(b'\n'),'bytes',len(rb))
assert rb.count(b'\r')==0 and rb.count(b'\n')<=300
print('OK')
