import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p):
    b=p if isinstance(p,bytes) else open(p,'rb').read()
    return hashlib.sha256(b).hexdigest()
def repl(path,tag,old,new):
    src=open(path,'rb').read(); oldsha=sha(src)
    cr=src.count(b'\r')
    assert cr=={ 'lead/next_re_20261117_r14/R14_COMMON.md':1081,'lead/GOAL_THREE_TARGETS_20261018.md':337,'lead/LEAD_LOCK':137,'lead/next_re_20261117_r14/STATUS_BOARD.md':0}[path],(path,cr)
    bak=os.path.join(BASE,os.path.basename(path)+'.'+tag+'.bak')
    with open(bak,'xb') as f:f.write(src)
    assert sha(bak)==oldsha
    t=src.decode('utf8')
    assert t.count(old)==1,(path,'old count',t.count(old))
    t=t.replace(old,new)
    with open(path,'wb') as f:f.write(t.encode('utf8'))
    back=open(path,'rb').read()
    assert back.count(b'\r')==cr
    print(path,oldsha[:8],'->',sha(path)[:8],'CR',cr)
repl('lead/next_re_20261117_r14/R14_COMMON.md','r293bi_fix2_common',
'- 子代理：#1329 hy4flash-free/exec 申请80轮，产物 _r293/r293bi/cardA/cardA.txt 与 summary.json；#1330 deepseek/audit 50轮上限，仅 PREFLIGHT，PARTIAL。无 OVERTIME 记录，未启动 gamemd.exe，无孤儿进程。运行期 edx 值、间接调用目标与虚表触发仍需 win-main。',
'- 子代理：#1329 hy4flash-free/exec 申请80轮实跑8轮（3.92分），产物 _r293/r293bi/cardA/cardA.txt 与 summary.json；#1330 deepseek/audit 50轮上限实跑34轮（14.65分）交付304行 5 PASS/0 FAIL，产物 _r293/r293bj/audit.txt，含订正：R295 构造器 0x555da0 的三个直接调用者实测 0x544f74/0x54508f/0x68c4e2，旧证据所写 0x543264/0x543487/0x68dca2 错误（0x543487 实为 jmp 0x543569）。未启动 gamemd.exe，无孤儿进程。运行期 edx 值、间接调用目标与虚表触发仍需 win-main。')
repl('lead/GOAL_THREE_TARGETS_20261018.md','r293bi_fix2_ledger',
'- 复算：规则 D D1..D6 全 PASS；审计 C1..C5 由主会话复算全 PASS，并订正 R297 卡 0x5d8719 字节串为 c746140a000000。子代理 #1329 申请80轮交付执行产物，#1330 审计仅 PREFLIGHT（PARTIAL）。未启动 gamemd.exe，无 detail 全段扫描，无孤儿。',
'- 复算：规则 D D1..D6 全 PASS；审计 C1..C5 由主会话复算全 PASS，并订正 R297 卡 0x5d8719 字节串为 c746140a000000；审计另订正 R295 构造器 0x555da0 三调用者为 0x544f74/0x54508f/0x68c4e2（旧证据 0x543264/0x543487/0x68dca2 错误），已由主会话独立 E8 解码确认。子代理 #1329 申请80轮实跑8轮、#1330 审计50轮上限实跑34轮交付304行5/0。未启动 gamemd.exe，无 detail 全段扫描，无孤儿。')
repl('lead/LEAD_LOCK','r293bi_fix2_lock',
'ZZ short: R293BI confirms the indirect allocator at 0x5d79d0 stays register-derived and finds three non-element +0x28 writes; container-traceable +0x28 writes remain zero. Evidence _r293/r293bi/cardA/cardA.txt and lead recalc.',
'ZZ short: R293BI confirms the indirect allocator at 0x5d79d0 stays register-derived and finds three non-element +0x28 writes; container-traceable +0x28 writes remain zero. Free exec card 1329 ran 8/80 turns; audit 1330 ran 34/50 turns, 5/5 PASS plus corrected R295 constructor call sites to 0x544f74/0x54508f/0x68c4e2. Evidence _r293/r293bi/cardA/cardA.txt, _r293/r293bj/audit.txt.')
repl('lead/next_re_20261117_r14/STATUS_BOARD.md','r293bi_fix2_board',
'- 子代理 #1329 hy4flash-free 申请80轮、#1330 deepseek 审计 PARTIAL（仅 PREFLIGHT）。四件套 2.424/§1477/ZZ/本条；开局看板 260 行先归档最早两段降到 245 行，CR 1081/337/137/0/2952 全绿，无孤儿。',
'- 子代理 #1329 hy4flash-free 申请80轮实跑8轮、#1330 deepseek 审计50轮上限实跑34轮交付304行5/0，订正 R295 构造器调用者为 0x544f74/0x54508f/0x68c4e2。四件套 2.424/§1477/ZZ/本条；开局看板 260 行先归档最早两段降到 245 行，CR 1081/337/137/0/2952 全绿，无孤儿。')
