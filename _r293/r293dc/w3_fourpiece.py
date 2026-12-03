import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
TS='20261203T122000'
def sha(b): return hashlib.sha256(b).hexdigest()
def rd(p): return open(p,'rb').read()
def wxbak(p,tag):
    src=rd(p); old=sha(src)
    b=os.path.join(BASE,os.path.basename(p)+'.r293dc_'+tag+'_'+TS+'.bak')
    assert not os.path.exists(b)
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(rd(b))==old
    return src,old
def append(p,tag,text,expect_cr):
    src,old=wxbak(p,tag)
    assert src.count(b'\r')==expect_cr,(p,'CR',src.count(b'\r'))
    assert src.endswith(b'\n')
    nd=src+text.encode('utf-8')
    assert nd.count(b'\r')==expect_cr,(p,'CR after',nd.count(b'\r'))
    open(p,'wb').write(nd)
    back=rd(p); assert sha(back)==sha(nd)
    print('%-28s %s -> %s CR=%d LF=%d'%(os.path.basename(p),old[:8],sha(back)[:8],back.count(b'\r'),back.count(b'\n')))
    return back

# 1 R14_COMMON
p=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
t1=("\n## 2.434 · R293DC 七个 MultiplayerGameMode Initializer 虚表与函数体\n"
"- 静态本体两问闭合。Q1 H1：symbols.json 七条 Initializer 条目（基类 0x7eee74，六个子类 0x7eee80/8c/98/a4/b0/bc）vt 两槽与 PE dword 逐条一致，vt-4=COL、COL+12=td、td+8 内联名串，七名逐类匹配，vt 与槽对各 7 无别名；订正 R291B 的 vt-4=CHD 例外仅适用 0x7eed20 DynamicVector 表。\n"
"- Q2：slot0 七体 12 指令/1 次直接 call 结构同构，slot1 六体 20 指令/2 次直接 call 结构同构；严格 8 位十六进制掩码 12 体各异，任意位宽掩码 slot0/slot1 各塌缩为 1 组，组数须连掩码规则引用。七个 slot0 全写基类 vptr 0x7eee74，子类 vptr 安装点不在 12 体内须另证。\n"
"- free 1364 9 轮/3.48 分、1365 11 轮/1.87 分无 OVERTIME；audit 1366 12 轮/5.15 分 A1-A7 全 PASS，R1 由主会话复算确认。主会话 lead_recalc 88/88 PASS。门禁 exit 1、2 FAIL（C16/C16b），C19/C20 重钉 V656 绿；F23/F35 不裁定不回填。\n")
append(p,'common',t1,1081)

# 2 LEDGER
p=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
t2=("\n## §1487 · R293DC Initializer 七虚表字节实证与函数体同构裁定\n"
"- R293DC 把 symbols.json 七个 MultiplayerGameMode Initializer 虚表提升为字节-backed FACT：vt 槽、vt-4=COL、COL+12=td、td+8 内联 RTTI 名七条全等，七个 vt 与槽对各 7 无别名；F01 追加 R293DC 组走 V655→V656 版本目录 + 指针 + 门禁重钉流程，C19/C20 绿。\n"
"- 14 入口函数体：slot0 七体结构同构（基类构造式、写 0x7eee74），slot1 六体结构同构（allocator 0x7c8e17 + 类特异 callee）；卡 B 的 12 组结论依赖严格 8 位十六进制掩码，主会话任意位宽掩码得 1+1 组，两者均如实登记不互相覆盖。子类 vptr 安装点留后续静态轮。\n")
append(p,'ledger',t2,337)

# 3 LEAD_LOCK
p=ROOT+'/lead/LEAD_LOCK'
t3=("\n\n**SR · R293DC 静态本体收口.** 七个 MultiplayerGameMode Initializer 虚表全字节-backed、两两不同：vt 两槽、vt-4=COL、COL+12=td、td+8 内联 RTTI 名七条全等；订正 vt-4=CHD 例外仅适用 0x7eed20 表。14 入口函数体 slot0 七体 12 指令同构、slot1 六体 20 指令同构；严格 8 位掩码 12 体各异、任意位宽掩码 slot0/slot1 各 1 组。七 slot0 全写基类 vptr 0x7eee74，子类 vptr 安装点不在 12 体内须另证。free 1364 9 轮、1365 11 轮无 OVERTIME，audit 1366 12 轮 A1-A7 全 PASS；主会话 88/88 PASS。F01 升 V656 走版本目录+指针+门禁重钉，C19/C20 绿，门禁 exit 1、2 FAIL（C16/C16b）。运行期 vptr/callee 落点留 win-main，F23/F35 禁止预估。证据 _r293/r293dc/EVIDENCE_R293DC.md。\n")
append(p,'lock',t3,137)

# 4 STATUS_BOARD
p=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
t4=("\n## R293DC · Initializer 七虚表与函数体同构\n"
"- Q1 H1：七个 Initializer 虚表（0x7eee74/80/8c/98/a4/b0/bc）vt 两槽与 PE dword 逐条一致，vt-4=COL、COL+12=td、td+8 内联名串七名匹配，vt 与槽对各 7 无别名；订正 vt-4=CHD 例外仅限 0x7eed20。\n"
"- Q2：slot0 七体 12 指令结构同构、slot1 六体 20 指令结构同构；严格 8 位掩码 12 组、任意位宽 1+1 组；七 slot0 全写基类 vptr 0x7eee74，子类 vptr 安装点另证。\n"
"- free 1364 9 轮/3.48 分、1365 11 轮/1.87 分、audit 1366 12 轮/5.15 分均无 OVERTIME；主会话 lead_recalc 88/88 PASS。F01 升 V656，门禁 C19/C20 绿、exit 1、2 FAIL（C16/C16b），C11 12 claims-none；F23/F35 不裁定不回填。\n"
"- 证据 _r293/r293dc/EVIDENCE_R293DC.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。\n")
b4=append(p,'board',t4,0)
lines=b4.count(b'\n')
print('BOARD_LINES',lines)
assert lines<=300,lines
print('FOURPIECE DONE')
