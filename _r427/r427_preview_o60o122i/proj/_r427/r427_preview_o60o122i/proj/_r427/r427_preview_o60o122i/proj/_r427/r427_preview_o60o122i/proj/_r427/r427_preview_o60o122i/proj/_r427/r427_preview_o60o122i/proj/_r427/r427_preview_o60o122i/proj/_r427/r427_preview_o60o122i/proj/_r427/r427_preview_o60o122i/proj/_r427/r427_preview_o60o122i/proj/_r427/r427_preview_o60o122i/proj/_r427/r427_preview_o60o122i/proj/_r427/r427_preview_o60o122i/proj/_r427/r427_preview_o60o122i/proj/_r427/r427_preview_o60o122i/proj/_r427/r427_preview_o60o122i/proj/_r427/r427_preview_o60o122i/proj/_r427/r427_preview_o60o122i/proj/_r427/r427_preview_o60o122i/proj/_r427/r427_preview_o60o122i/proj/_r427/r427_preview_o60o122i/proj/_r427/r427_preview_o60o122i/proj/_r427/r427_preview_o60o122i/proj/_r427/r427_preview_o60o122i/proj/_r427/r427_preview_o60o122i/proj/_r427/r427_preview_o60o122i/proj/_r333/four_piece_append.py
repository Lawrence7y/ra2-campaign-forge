#!/usr/bin/env python3
# R333 four-piece append with exclusive backup, old sha and CR assertion, one-shot write and readback.
import hashlib, os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
targets=[
 (ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',1081,'\n## 2.620\n\nR333 static closure. Q1 H2: the 0x1c allocation path through 0x7cd93c does not transfer its EAX return to ECX at the 0x7cd87a call to 0x7d1386, so no known object family is established. Q2 H1: decoded writers and helper-body references tie globals 0x87c584 and 0xb78b9c to the 0x7c9442 and 0x7c946e helper family; 0xb782c4 has only a weaker call-path push. Lead rule D 28/28 positive and 5/5 negative. Tasks 2082, 2083 and 2084 used 63, 39 and 24 turns, all 80 requested with no OVERTIME.\n'),
 (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337,'\n## §1667\n\nR333 static evidence appended: _r333/EVIDENCE_R333.md records the 0x1c allocator-chain Q1 H2 verdict and the retry-callback global-provenance Q2 H1 verdict, with corpus and PE anchors. No gate or FACT_INDEX edit.\n'),
 (ROOT+'/lead/LEAD_LOCK',137,'\n## XZ · R17 第 333 轮（2026-12-05）· 静态分配链与全局来源收口\n- 问题一：0x7cd872 的 push 0x1c 与 call 0x7cd93c 是否把定长记录指针传入 0x7d1386。裁定 H2：0x7cd93c 严格体 0x7cd93c..0x7cd95f 共 9 行且调用含 0x1c 尺寸类的分配器链，但 0x7cd879 pop ecx 是 cdecl 清参，ECX 为 0x1c 而非返回值，0x7cd874 至 0x7cd87a 无返回值到 ECX 的传递。\n- 问题二：0x87c584、0xb78b9c、0xb782c4 是否有静态写者或调用路径接入 0x7c9442 家族。裁定 H1：0x87c584 与 0xb78b9c 各有 1 写者且均在 0x7c946e 严格体内被引用，0xb782c4 在 0x7c943a 调用前的 5 行窗口被 push；PE 指针值均非 helper 指针，依据为解码引用。\n- 调度说明：免费 HY4 执行卡 2082 用 63 轮、2083 用 39 轮，审计卡 2084 用 24 轮，均申请 80 轮且无 OVERTIME。主会话独立复算 28/28 正控与 5/5 负控，纠正执行卡 A 的前驱 ret 标签 0x7cd930 为 0x7cd93b，严格体行数与裁定不变。证据 _r333/EVIDENCE_R333.md。\n'),
 (ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',0,'\n## R333（2026-12-05）静态收口\n- 主攻：Q1 H2 定长 0x1c 分配链无 ECX 指针传递；Q2 H1 全局 0x87c584 与 0xb78b9c 有写者并接入 0x7c946e 体，0xb782c4 有较弱 call-path 证据。\n- 调度：任务 2082、2083、2084 分别用 63、39、24 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 28/28 正控、5/5 负控；执行卡 A 前驱 ret 标签已纠正。\n- 产物：_r333/EVIDENCE_R333.md；无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。\n')]

os.makedirs(BASE,exist_ok=True)
for path,exp_cr,addition in targets:
    data=open(path,'rb').read()
    cr=data.count(b'\r')
    if cr!=exp_cr:
        print('ABORT unexpected CR',path,cr,exp_cr); sys.exit(1)
    old=hashlib.sha256(data).hexdigest()
    tag=os.path.basename(path)+'.R333'
    bak=os.path.join(BASE,tag)
    n=0
    while True:
        cand=bak if n==0 else bak+'.'+str(n)
        try:
            fd=os.open(cand,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
            os.write(fd,data); os.close(fd); break
        except FileExistsError:
            n+=1
    assert hashlib.sha256(open(cand,'rb').read()).hexdigest()==old
    new=data+addition.encode('utf-8')
    tmp=path+'.r333tmp'
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,path)
    out=open(path,'rb').read()
    assert out==new
    ncr=out.count(b'\r')
    if ncr!=exp_cr:
        print('ABORT post CR',path,ncr,exp_cr); sys.exit(1)
    print('APPEND_OK',path,'old_sha',old,'new_bytes',len(out),'cr',ncr,'backup',cand)

board=open(ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md','rb').read()
nlines=board.count(b'\n')+(0 if board.endswith(b'\n') else 1)
print('BOARD_LINES',nlines)
if nlines>300:
    print('ABORT board over 300'); sys.exit(1)
