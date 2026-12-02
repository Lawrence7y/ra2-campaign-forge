import os,hashlib,re
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

FIXES=[
 # (file, old_substring, new_substring, expected_count)
 ('lead/next_re_20261117_r14/R14_COMMON.md',
  '0x559F9F（getter 的另一个调用者，位于 SUN.EXE 相关宿主 0x559F60）把 getter 结果写 [ebp+0x1B8]，同一函数 0x559F86 此前把 0x681140 结果写 [ebp+0x120]、0x559F99 把 0x681120 结果写 [ebp+0x1A8] ⇒ 三个属性成组落到该对象的相邻字段。',
  '0x559F9F（getter 的另一个调用者，宿主 0x559ED0 共 115 条，唯一字面量 0x820DAC 即 SAVEGAME.NET；0x559F60 是宿主内的一条 call 指令，不是函数入口）把 getter 结果写 [ebp+0x1B8]，同一函数 0x559F86 此前把 0x681140 结果写 [ebp+0x120]、0x559F99 把 0x681120 结果写 [ebp+0x1A8] ⇒ 三个属性成组落到该对象的相邻字段；该宿主另调 0x67FD20（内部 0x67FD84 call 0x681840）载入 SAVEGAME.NET，但全程不写 0xa8b238。',
  1),
 ('lead/next_re_20261117_r14/STATUS_BOARD.md',
  '0x559F9F（宿主 0x559F60，SUN.EXE 段）把三个属性成组写入 [ebp+0x120]/[ebp+0x1A8]/[ebp+0x1B8]。',
  '0x559F9F（宿主 0x559ED0，115 条，唯一字面量 SAVEGAME.NET；0x559F60 是宿主内的一条 call 指令而非函数入口）把三个属性成组写入 [ebp+0x120]/[ebp+0x1A8]/[ebp+0x1B8]。',
  1),
 ('lead/LEAD_LOCK',
  '旁证 0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ 0 作「无」判据，与 mode0「空/未选」一致。复算 m10 23/0、m11 15/0。',
  '旁证 0x43E174 mov eax,[ebp+0x3F0] / test / je / fld [ebp+0x3EC] ⇒ 0 作「无」判据，与 mode0「空/未选」一致。getter 另一调用者 0x559F9F 的宿主为 0x559ED0（115 条，唯一字面量 0x820DAC = SAVEGAME.NET；0x559F60 是宿主内 call 指令非入口），该宿主经 0x559F22 call 0x67FD20（内含 0x67FD84 call 0x681840）载入但不写 0xa8b238。复算 m10 23/0、m11 15/0、m12 29/0。',
  1),
 ('lead/GOAL_THREE_TARGETS_20261018.md',
  'm11_adjudicate 15 PASS / 0 FAIL（执行顺序、edi 写、id 0x66 双目标、序列化双写出、L2 否证）。',
  'm11_adjudicate 15 PASS / 0 FAIL（执行顺序、edi 写、id 0x66 双目标、序列化双写出、L2 否证）；m12_audit_recalc 29 PASS / 0 FAIL（属性表 / 唯一性 / 往返 / 边界 / 第二载入路径 / NullDlg 三分支 / 0xa8db30 读者普查 / 0 判据全项复算）。',
  1),
]

for path,old,new,cnt in FIXES:
    src=open(path,'rb').read(); h0=sha(path); cr0=src.count(b'\r')
    b=os.path.join(BASE,os.path.basename(path)+'.r293b_fix.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==h0
    t=src.decode('utf-8')
    n=t.count(old)
    assert n==cnt,(path,n,cnt)
    t=t.replace(old,new)
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read()
    assert back.count(b'\r')==cr0,(path,back.count(b'\r'),cr0)
    print('%-58s %s -> %s CR=%d bytes %d->%d'%(os.path.basename(path),h0[:8],sha(path)[:8],back.count(b'\r'),len(src),len(back)))
PY
