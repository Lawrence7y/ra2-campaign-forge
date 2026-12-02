#!/usr/bin/env python3
"""R293AF 四件套追加：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, pathlib, sys, time
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
FILES = {
 'r14': (ROOT/'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
 'led': (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'lock': (ROOT/'lead/LEAD_LOCK', 137),
 'board': (ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
ADD = {
 'r14': "\n## 2.406\n\nR293AF 静态本体：0x42d170 入口 0x42d175 mov ebx,ecx 与 0x42d182 lea esi,[ebx+0x74]，0x42d18e ff500c call [eax+0xc] 是 this+0x74 内嵌 3 元素步长 0x18 数组；0x42d204 ff9284000000 call [edx+0x84] 前置 edx=[edi]，edi 来自 0x42d1ef [esp+0x24]。审计订正：0x42d1d2/0x42d1e9 的 8b08 读的是 caller-owned 栈出参结构首 dword，非 callee 返回对象；0x42d1ce 实为 mov edx,[esp+0x2c]。0x42c1c0/0x42a624 基于 ecx+0x4c 的三数组循环增量为 4（83c504/83c604），0x42d191 add esi,0x18 属另一循环。0x87f810 引用恰 2 处、0x87e8b8 的 28 条 mov ecx,imm 无写链；主会话 84 PASS/0 FAIL。free 卡 1256/1257 实跑 6/5 轮，审计 1258 实跑 36 轮并 OVERTIME；两处实质订正由主会话复算采纳。证据 _r293/r293af/EVIDENCE_R293AF.md。\n",
 'led': "\n## §1459\n\nR293AF：0x42d170 两处 ff /2 前置对象链静态收敛：第一处 esi=[ebx+0x74] 由 caller-provided this 起的 3×0x18 数组；第二处 edx=[edi]，edi 来自两次 0x583180 调用的 caller 栈出参 [esp+0x24]（0x42d1be/0x42d1d5 lea eax）。0x583180 六处 ret 只 1 处 eax=ecx，其余返回第 1 出参指针并写 [eax]，返回对象说法 REFUTED（已复算）。0x42c1c0/0x42a624 的 [ecx+0x4c] 三数组步长为 4，非 0x18。0x87f810 引用 2 处；0x87e8b8 28 条引用无写链。free 卡 1256/1257 实跑 6/5 轮、审计 1258 实跑 36 轮 OVERTIME；主会话 84 PASS/0 FAIL。证据 _r293/r293af/EVIDENCE_R293AF.md。\n",
 'lock': "\nZZ short: R293AF resolves 0x42d170 two ff /2 object chains: esi=[this+0x74] 3-element stride 0x18 array; edx=[edi] from caller stack out-param via 0x583180 (not callee return object). 0x42c1c0/0x42a624 [ecx+0x4c] arrays stride 4. 0x87f810 two refs, 0x87e8b8 28 refs no write chain. free 1256/1257 ran 6/5 turns, audit 1258 ran 36 turns OVERTIME, lead recalc 84 PASS. Evidence _r293/r293af/EVIDENCE_R293AF.md.\n",
 'board': "## R293AF · 静态本体 + 跨家族审计\n\n- 主攻：0x42d170 两处 ff /2 前置对象：0x42d18e 的 esi=this+0x74 3 元素步长 0x18 数组，0x42d204 的 edx=[edi]，edi 来自 caller 栈出参 [esp+0x24]（0x583180 两次调用）。审计订正：0x42d1d2/0x42d1e9 读 caller 栈出参首 dword，非返回对象；0x42c1c0/0x42a624 [ecx+0x4c] 三数组步长为 4，0x18 属 0x42d182 另一循环。0x87f810 引用 2 处、0x87e8b8 的 28 条 mov ecx,imm 无写链。\n- 子代理：free 1256/1257 实跑 6/5 轮无 OVERTIME，审计 1258 实跑 36 轮 OVERTIME（14.93' vs 8'）；C2/C5 CONFIRMED，C3/C4 两处实质订正由主会话复算采纳。lead_recalc 84 PASS/0 FAIL。四件套 CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293af/EVIDENCE_R293AF.md。\n",
}
stamp = time.strftime('%Y%m%dT%H%M%S')
results=[]
for key,(path,cr) in FILES.items():
    old = path.read_bytes()
    assert old.count(b'\r') == cr, (key,'old cr',old.count(b'\r'))
    sha = hashlib.sha256(old).hexdigest()
    bak = BASE / ('%s_%s_R293AF_%s.bak' % (stamp, key.upper(), sha[:12]))
    with bak.open('xb') as fh: fh.write(old)
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == sha, ('backup sha',key)
    add = ADD[key].encode()
    if key == 'lock': add = add.replace(b'\n', b'\r\n')  # LEAD_LOCK uses CRLF; preserve CR invariant
    new = old + add
    if key == 'board':
        assert new.count(b'\n') <= 300, ('board lines', new.count(b'\n'))
    path.write_bytes(new)
    back = path.read_bytes()
    assert back == new, ('writeback',key)
    assert back.count(b'\r') == cr, ('new cr',key,back.count(b'\r'))
    results.append({'key':key,'old_sha':sha,'backup':str(bak),'new_sha':hashlib.sha256(back).hexdigest(),
                    'cr':back.count(b'\r'),'lines':back.count(b'\n'),'bytes':len(back)})
print(__import__('json').dumps(results,indent=2))
