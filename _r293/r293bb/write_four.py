#!/usr/bin/env python3
# R293AZ/BA/BB four-piece write: board archive check, wx backups, sha/CR assertions, one-shot writes, readback.
import os, hashlib, datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
LEAD=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
TAG='R293AZBA'
files={
 'R14':os.path.join(LEAD,'R14_COMMON.md'),
 'LED':os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
 'LOCK':os.path.join(ROOT,'lead','LEAD_LOCK'),
 'BOARD':os.path.join(LEAD,'STATUS_BOARD.md'),
 'ARCHIVE':os.path.join(LEAD,'BOARD_ARCHIVE.md'),
}
def sha(p):
    with open(p,'rb') as f: return hashlib.sha256(f.read()).hexdigest()
def cr(p):
    with open(p,'rb') as f: return f.read().count(b'\r')
old={k:(sha(p),cr(p)) for k,p in files.items()}
print('OLD',{k:(v[0][:12],v[1]) for k,v in old.items()})
assert old['R14'][1]==1081 and old['LED'][1]==337 and old['LOCK'][1]==137 and old['BOARD'][1]==0 and old['ARCHIVE'][1]==2952,'CR base mismatch'
with open(files['BOARD'],'rb') as f: blines=f.readlines()
assert len(blines)<=300,'board lines over limit'
arch_block=b''
new_board=b''.join(blines)
if len(blines)>=260:
    hdr=[i for i,l in enumerate(blines) if l.startswith(b'## ')]
    assert len(hdr)>=4,'not enough board sections to archive'
    cut=hdr[2]
    arch_block=b''.join(blines[:cut]); new_board=b''.join(blines[cut:])
    print('ARCHIVED_LINES',cut,'NEW_BOARD_LINES',new_board.count(b'\n'))
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for k,p in files.items():
    bp=os.path.join(BASE,f'{ts}_{TAG}_{k}_{old[k][0][:12]}.bak')
    with open(bp,'xb') as bf: bf.write(open(p,'rb').read())
    assert sha(bp)==old[k][0],'backup sha mismatch'
    print('BAK',os.path.basename(bp),'OK')

r14_add='''\n\n## 2.422 · R293AZ/BA/BB 0x7e1964 虚表身份与构造写入闭环\n- RTTI 身份闭合：独立 pefile/struct 解析在 .rdata/.data 扫描 1216 个 COL，唯一 COL 0x7fab38 的 pVFTable 恰为 0x7e1964（COL 指针存于 0x7e1960），TypeDescriptor 0x816c90 名称字面 2e3f41564d6f757365436c6173734040 = .?AVMouseClass@@；近邻 0x7e1900..0x7e1b00 共 7 COL，0x7e195c 同为 MouseClass。symbols.json 精确 vtable_va 0x7e1964 亦为 MouseClass/vfunc_count=55，但其 col_va=0x7fa9b8 为同类另一 vftable 的 COL。此前「对象类型 UNDETERMINED」就此收口为 RTTI_NAMED=MouseClass。\n- 构造写链：imm32 0x7e1964 字面在 .text 恰 4 处，有效 C7 写 0x40d1b2（全局 0x87f7e8）、0x40d295（[ebx]）、0x5bda4a（[esi]）、0x5be0ad（[ebp]）；0x5bda4a 所在函数内 [esi+0x5568]=eax（898668550000，0x5bda62）与 [esi+0x5518]=0x7e195c（c786185500005c197e00，0x5bda68）给出对象大小下界 >=0x556c 并证实双 vptr 布局。\n- 表本体与调用面：0x7e1964 起 55 连续 .text 指针槽，slot 0x48=0x5bda80、slot 0x60=0x565bc0，停止槽 0x7e1a40=0x7faba0 在 .text 外。insn.tsv 中 call [reg+0x48/0x58/0x60/0x70] 合计 1342（0x48=929、0x58=79、0x60=234、0x70=100），间接调用存在但运行期槽值仍不可由静态证明；0x5be130 mov edx,[ebp] → 0x5be135 call [edx+0x60] 字节 8b55008bcdff5260 再核实。\n- 子代理：free 1321 实跑4轮、1322 实跑15轮（各申请80轮，无 OVERTIME）；规则 D 主会话独立复算 11/11 PASS，包含与卡 B 不同口径的 TD 名字面→TD→COL→pVFTable 反向链、symbols.json 字典结构修正；无孤儿。证据 _r293/r293az/cardA/EVIDENCE_R293AZ.md、_r293/r293ba/cardB/EVIDENCE_R293BA.md、_r293/r293bb/lead_recalc.txt。\n'''.encode('utf-8')
led_add='''\n\n## §1475 · R293AZ/BA/BB 0x7e1964 RTTI 命名与构造写链\n- 独立 RTTI 链：COL 0x7fab38 的 pVFTable=0x7e1964、TypeDescriptor 0x816c90 名 .?AVMouseClass@@，1216 COL 中恰 1 精确命中；symbols.json 同名同 55 vfunc 但 col_va=0x7fa9b8 是同类另一个 vftable 的 COL，不能混用。\n- 0x5bda4a 构造函数写 [esi]=0x7e1964，并在 0x5bda62 写 [esi+0x5568]、0x5bda68 写 [esi+0x5518]=0x7e195c；imm32 0x7e1964 在 .text 共 4 写点，0x5be0ad 写后 call [edx+0x60] 链字节 8b55008bcdff5260；55 槽 vs 1342 间接 call 的所有静态数字实测。free 1321/1322（4/15 轮，无 OVERTIME），规则 D 复算 11/11 PASS。证据 _r293/r293az/、_r293/r293ba/、_r293/r293bb/lead_recalc.txt。\n'''.encode('utf-8')
lock_add='''\nTR · R293AZ/BA/BB 收口. 0x7e1964 虚表身份由独立 RTTI 链闭合：1216 COL 中 0x7fab38 的 pVFTable=0x7e1964、TD 0x816c90 名 .?AVMouseClass@@，symbols.json 同名同 55 vfunc（col_va=0x7fa9b8 为同类另一 vftable，勿混）。构造写链四写点 0x40d1b2/0x40d295/0x5bda4a/0x5be0ad；0x5bda62 [esi+0x5568]、0x5bda68 [esi+0x5518]=0x7e195c 给对象下界 >=0x556c；0x7e1964 起 55 槽，slot 0x48=0x5bda80、0x60=0x565bc0；call [reg+0x48/0x58/0x60/0x70] 1342（929/79/234/100）。运行期槽值仍须 win-main。free 1321实跑4轮、1322实跑15轮（申请80轮无OVERTIME），规则D独立复算11/11 PASS，无孤儿。证据 _r293/r293az/cardA/EVIDENCE_R293AZ.md、_r293/r293ba/cardB/EVIDENCE_R293BA.md、_r293/r293bb/lead_recalc.txt。\n'''.encode('utf-8')
board_add='''## R293AZ · 0x7e1964 RTTI 命名与构造写链\n- 取证：1216 COL 唯一命中 COL 0x7fab38（pVFTable=0x7e1964）→ TD 0x816c90 → .?AVMouseClass@@；symbols.json 同名同 55 vfunc，col_va=0x7fa9b8 为同类另一 vftable。\n- 取证：imm32 0x7e1964 四写点 0x40d1b2/0x40d295/0x5bda4a/0x5be0ad；0x5bda62 [esi+0x5568] 与 0x5bda68 [esi+0x5518]=0x7e195c 证对象下界 >=0x556c；55 槽表及 1342 条 call [reg+0x48/0x58/0x60/0x70] 实测。\n- 子代理：free 1321实跑4轮、1322实跑15轮（申请80轮无OVERTIME）；规则D主会话独立复算11/11 PASS（TD 名→COL→pVFTable 反向链），无孤儿。\n- 写入：四件套 2.422/§1475/TR/R293AZ，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293az/cardA/EVIDENCE_R293AZ.md、_r293/r293ba/cardB/EVIDENCE_R293BA.md、_r293/r293bb/lead_recalc.txt。\n'''.encode('utf-8')
for k,p in files.items():
    with open(p,'rb') as f: cur=f.read()
    if k=='BOARD': nxt=new_board+board_add
    elif k=='ARCHIVE': nxt=cur+arch_block
    elif k=='R14': nxt=cur+r14_add
    elif k=='LED': nxt=cur+led_add
    else: nxt=cur+lock_add
    with open(p,'wb') as f: f.write(nxt)
chk={
 'R14':(sha(files['R14'])!=old['R14'][0],cr(files['R14'])==1081,b'## 2.422' in open(files['R14'],'rb').read()),
 'LED':(sha(files['LED'])!=old['LED'][0],cr(files['LED'])==337,b'1475' in open(files['LED'],'rb').read()),
 'LOCK':(sha(files['LOCK'])!=old['LOCK'][0],cr(files['LOCK'])==137,b'R293AZ/BA/BB' in open(files['LOCK'],'rb').read()),
 'BOARD':(sha(files['BOARD'])!=old['BOARD'][0],cr(files['BOARD'])==0,open(files['BOARD'],'rb').read().count(b'\n')<=300),
 'ARCHIVE':(sha(files['ARCHIVE'])!=old['ARCHIVE'][0],cr(files['ARCHIVE'])==2952,True),
}
print('CHECK',chk)
assert all(all(v) for v in chk.values()),'readback fail'
print('BOARD_LINES_FINAL',open(files['BOARD'],'rb').read().count(b'\n'))
print('ALL_OK')
