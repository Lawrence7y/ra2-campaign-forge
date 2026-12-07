#!/usr/bin/env python3
"""R513 four-piece append with wx backup + sha/CR/LF assertions + readback."""
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge/'
BASE=ROOT+'lead/next_re_20261117_r14/'
LEAD=ROOT+'lead/'
BK=ROOT+'R17_LEAD_BASELINE/'
TARGETS=[
 (BASE+'R14_COMMON.md',
  '\n## 2.801\n\nR513 静态主攻：0xb077b0 函数内唯一写 0x69e67a mov edx 指针但全段 17 引用非唯一写，H1 链表头前提否证；0xb077b8 上界 cmp+jge、0xb077bc 失败路径写 ebp 非常量；四消费函数共享 24 字节 stride 加 8。0x6d407e 默认路径首 ret 0x6d4b48、门控在路径体外，edx 来自 mov ecx,[0x887314]/mov edx,[ecx]/call [edx+0x60]；0x4f4480 三层入站 26/22/101。主会话复算 45/45 加 23/23 PASS，订正 B 卡栈槽读取数 0 为实测 7。\n',1081,22472),
 (LEAD+'GOAL_THREE_TARGETS_20261018.md',
  '\n## §1847\n\nR513 业务推进（gamemd.exe 静态）：四全局 0xb077b0/0xb077b4/0xb077b8/0xb077bc 角色定性、写点与失败路径极性；0x6d407e 默认路径与 0x6d455e [edx+0x60] 虚调用对象；0x4f4480 三层 E8 调用链上溯。未改 EXE、FACT_INDEX、check_disc.py 或判据；动态项仍留 win-main。\n',337,54092),
 (LEAD+'LEAD_LOCK',
  '\n## AEX · R17 第 513 轮（2026-12-07）· 四全局角色与 0x6d407e 默认路径实证\n\n本轮两张免费执行卡 2685（24 轮）、2686（44 轮）均无 OVERTIME。主会话 _r513/main_recompute.json 45/45 与 card_claim_recompute.json 23/23 PASS。四件套追加，看板先归档 R414/R415 两段后 254 行，CR 1081/337/137/0/2952 全 OK。0xb077b0 全段非唯一写（17 引用），默认路径实测 7 处栈槽读取订正 B 卡 0。\n',137,14008),
 (BASE+'STATUS_BOARD.md',
  '\n## R513（2026-12-07）0xb077b0 四全局角色与 0x6d407e 默认路径实证\n\n- 任务 2685 HY4-free 执行卡 24 轮 233 秒无 OVERTIME：0xb077b0 函数内唯一写 0x69e67a，全段 17 引用约 12 写否证唯一性；0xb077b8 上界 cmp+jge；0xb077bc 失败路径写 ebp 非常量；四消费函数 24 字节 stride 加 8。\n- 任务 2686 HY4-free 执行卡 44 轮 277 秒无 OVERTIME：0x6d407e 默认路径首 ret 0x6d4b48，门控在路径体外互斥；edx 来自 mov ecx,[0x887314]/mov edx,[ecx]/call [edx+0x60]，vtable 静态候选 0；0x4f4480 L1=26/L2=22/L3=101。\n- 主会话复算 45/45 加 23/23 PASS；订正 B 卡 stack_rw_count 0 为实测 7（0x6d407e/411a/445d/4565/457b/4758/490b）；ret 严格 4 含边界 5 口径并存。归档 R414/R415，看板 254 行，CR 1081/337/137/0/2952 OK。\n',0,254),
]

def append(full, text, cr, exp_lf):
    name=os.path.basename(full)
    old=open(full,'rb').read()
    assert old.count(b'\r')==cr, (name,'old cr',old.count(b'\r'))
    assert old.count(b'\n')==exp_lf, (name,'old lf',old.count(b'\n'),exp_lf)
    h=hashlib.sha256(old).hexdigest()
    n=1
    while os.path.exists(f'{BK}{name}.r513append{n}.bak'): n+=1
    bp=f'{BK}{name}.r513append{n}.bak'
    fd=os.open(bp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,old); os.close(fd)
    assert hashlib.sha256(open(bp,'rb').read()).hexdigest()==h,(bp,'backup hash')
    new=old+text.encode('utf-8'); assert new.count(b'\r')==cr, (name,'new cr')
    assert new.startswith(old)
    fd=os.open(full,os.O_WRONLY|os.O_TRUNC); os.write(fd,new); os.close(fd)
    got=open(full,'rb').read(); assert got==new,(name,'readback')
    return {'file':full.replace(ROOT,''),'old_cr':cr,'new_cr':got.count(b'\r'),
            'old_lines':old.count(b'\n'),'new_lines':got.count(b'\n'),
            'backup':bp,'sha256_old':h,'sha256_new':hashlib.sha256(got).hexdigest()}

out=[append(*t) for t in TARGETS]
json.dump(out,open(ROOT+'_r513/fourpiece.json','w'),indent=2)
for r in out: print(r['file'],'CR',r['old_cr'],'->',r['new_cr'],'lines',r['old_lines'],'->',r['new_lines'])
