#!/usr/bin/env python3
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge/'
BASE=ROOT+'lead/next_re_20261117_r14/'
LEAD=ROOT+'lead/'
BK=ROOT+'R17_LEAD_BASELINE/'
TARGETS=[
 (LEAD+'GOAL_THREE_TARGETS_20261018.md','\n## §1846\n\nR512 业务推进（gamemd.exe 静态）：0x69e580 状态机逐块读写与字段角色、0x69e7xx/0x69e8xx 的 24 字节 stride 消费链、0x6d3d10 第四字节参门控与 0x887314 消费、0x4f4480 两层 E8 调用者链。未改 EXE、FACT_INDEX、check_disc.py 或判据；动态项仍留 win-main。\n',337),
 (LEAD+'LEAD_LOCK','\n## AEW · R17 第 512 轮（2026-12-07）· 0x69e580 逐块实证与 0x6d3d10 门控消费链\n\n本轮两张免费执行卡 2681（81 轮 OVERTIME、自测失败，核心块级结论经主会话复算采信）与 2682（31 轮成功）、一张免费审计卡 2683（15 轮成功，结论经主会话复算，ret 与读写极性错误剔除）。主会话 _r512/main_recompute.json 16/16 PASS。四件套追加，看板先归档 R412/R413 两段。\n',137),
 (BASE+'STATUS_BOARD.md','\n## R512（2026-12-07）0x69e580 逐块实证与 0x6d3d10 门控消费链\n\n- 任务 2681 HY4-free 执行卡 81 轮 OVERTIME（请 80），缺 summary/evidence、E8 与错锚负控自测失败；2682 HY4-free 执行卡 31 轮正常交付；2683 HY4-free 审计卡 15 轮正常交付。\n- 主会话复算 16/16 PASS：0x69e580 五 ret、11 目标块、三全局函数内 5/3/3；四消费函数 6 对 lea 构成 24 字节 stride 加 8；0x6d3f7c je 门控来自 esp+0x10c，0x6d4556..5e 消费 0x887314；E8 入站 5/0/54/0/0/1/26/3，错锚与 deadbeef 全 0。\n- 剔除：A 卡 E8 全 0 与负控错位锚点；审计 C 的 ret=4、gate_chain 为 null、读写极性反转。动态项留 win-main。\n',0),
]
def append(full, text, cr):
    name=os.path.basename(full)
    old=open(full,'rb').read()
    assert old.count(b'\r')==cr, (name,'old cr',old.count(b'\r'))
    if name=='STATUS_BOARD.md':
        assert old.count(b'\n')==256, old.count(b'\n')
    if name=='GOAL_THREE_TARGETS_20261018.md':
        assert b'## \xc2\xa71845' in old or b'## \xc2\xa7' in old
    if name=='LEAD_LOCK':
        assert b'## AEV ' in old
    n=1
    while os.path.exists(f'{BK}{name}.r512append{n}.bak'): n+=1
    bp=f'{BK}{name}.r512append{n}.bak'
    h=hashlib.sha256(old).hexdigest()
    fd=os.open(bp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,old); os.close(fd)
    assert hashlib.sha256(open(bp,'rb').read()).hexdigest()==h
    new=old+text.encode('utf-8')
    assert new.count(b'\r')==cr, (name,'new cr',new.count(b'\r'))
    assert new.startswith(old)
    fd=os.open(full,os.O_WRONLY|os.O_TRUNC); os.write(fd,new); os.close(fd)
    got=open(full,'rb').read()
    assert got==new
    return {'file':full.replace(ROOT,''),'old_cr':old.count(b'\r'),'new_cr':got.count(b'\r'),
            'old_bytes':len(old),'new_bytes':len(got),'old_lines':old.count(b'\n'),'new_lines':got.count(b'\n'),
            'backup':bp,'sha256_new':hashlib.sha256(got).hexdigest()}
out=[append(*t) for t in TARGETS]
json.dump(out,open(ROOT+'_r512/fourpiece_rest.json','w'),indent=2)
for r in out: print(r['file'],'CR',r['old_cr'],'->',r['new_cr'],'lines',r['old_lines'],'->',r['new_lines'])
