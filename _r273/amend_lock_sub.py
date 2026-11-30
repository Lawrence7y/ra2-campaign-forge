import hashlib, time
p='lead/LEAD_LOCK'
old=open(p,'rb').read()
s=old.decode('utf-8')
OLD=("**子代理.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡：全文件扫描 + 正反控 + 结论「不被静态引用」，与主会话独立判据一致）；"
     "#913 hy4/exec B 卡（.data 影子区读写面）在本轮收口时仍未结束，结果不并入本轮任何断言，顺延至 R274。并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。")
NEW=("**子代理.** #912 hy4/exec 21 轮 5.77 分 未超时（A 卡，与主会话独立判据一致，已复算）；"
     "#913 hy4/exec 45 轮 27.68 分 **OVERTIME**（预算 8 分，B 卡：影子区 0x80f0e0..0x812000）。"
     "**规则 D 复算：方向采纳、数字不采纳**——该卡指令数先 1150117 后 155215（R272 全段实测 1394444），"
     "故「0 命中」只作下界；且把区间误当 .data（实际 .rdata 尾部，.data 从 0x812000 起）。"
     "主会话改字节级判据定案：任意对齐 30 处 / 4 字节对齐 8 处 / imm32 前导仅 2 处"
     "（0x4c3db5 mov ecx,0x80ffff；0x79b19e mov eax,0x80ff00），两值均不落 0x14 槽边界、"
     "0x80ffff 全文件 445 处 ⇒ 常量。R272 未取得 (b) 升级为「无静态引用」（计算型跨节访问仍不可排除）。"
     "并发峰值 2 ≤ MAX_SUBAGENTS（派单时 3~4）。")
assert OLD in s
new=s.replace(OLD,NEW).encode('utf-8')
bak='R17_LEAD_BASELINE/LEAD_LOCK.before_r273_amend_'+time.strftime('%Y%m%d_%H%M%S')+'.bak'
open(bak,'xb').write(old)
open(p,'wb').write(new)
rb=open(p,'rb').read()
print('BAK',bak); print('CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'bytes',len(rb))
assert rb.count(b'\r')==137
print('OK CR=137')
