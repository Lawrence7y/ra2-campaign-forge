#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F 项「部分失联」逐条定性（只读台账层，不碰 gamemd.exe）。

输入以 _r137/r137a_evidchain.py 的口径为准：FACT_INDEX.tsv 第 4 列拆 entry、
win 路径转 posix、os.stat 判现盘存活。本脚本只读，不写 R17 五件套 / FACT_INDEX / _r137。
每张表用一条命令输出全部证据（脚本内一次性解析并逐行输出审计视图）。

分档规则（保守口径，先定义再统计）：
  仍可核验  = 全部失链仅 VERDICT/PROGRESS/HANDOFF 类旁证，且权威五件套/在盘 REPORT /
              可运行脚本仍带同一结论或可机械复算；或失链是 LEDGER SECTION 但所有
              对应数字/限定均可在 BOARD_ARCHIVE/R14_COMMON/GOAL/LEAD_LOCK/REPORT 中定位。
  需重建    = 失链含 LEDGER SECTION / DELIVERY_SUMMARY / PANEL / SECTION 等一手承载文本，
              现存文本只有二手转述或量值提示、但不能逐项机械复核（需重开任务重建该文件/证据）。
  不可核验  = 失链同时含 PANEL 或 DELIVERY_SUMMARY 这类一手来源与 LEDGER SECTION，
              或现存材料对结论的核心限定/例外本身来自失联旁证，无法从现盘机械复核。
注意：三档描述的是「证据链能否在现盘机械复核」，不是事实真假。
"""
import collections
import io
import json
import os
import re
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
FIX = os.path.join(ROOT, 'lead/next_re_20261117_r14/R17_R104_FACTINDEX_V532/FACT_INDEX.tsv')
R137A = os.path.join(ROOT, '_r137/r137a_evidchain.json')
OUT = os.path.join(ROOT, '_ext/f_partial_triage')
TSV = os.path.join(OUT, 'TRIAGE.tsv')
REPORT = os.path.join(OUT, 'REPORT.md')

AUTH = ('R14_COMMON.md', 'BOARD_ARCHIVE.md', 'STATUS_BOARD.md',
        'LEAD_LOCK', 'GOAL_THREE_TARGETS_20261018.md')
LEDGER = {'R17_LEDGER_1062', 'R17_LEDGER_1063', 'R17_LEDGER_1063R',
          'R17_LEDGER_1064', 'R17_LEDGER_1065'}
PANELISH = {'COVERAGE/PANEL.md', 'R17_DELIVERY/DELIVERY_SUMMARY.md'}

# 在盘交叉承载（手工逐条核对后的结论，每条 basis 引用可见文本/脚本/TSV）
# 规则: verdict = 仍可核验 / 需重建 / 不可核验
CROSS = {
 'F04': ('仍可核验', 'BOARD_ARCHIVE 第14/15轮段在盘且含 0x5A6510/0x5A66D4/0x5A691C 调用链纠正；失 SECTION.md(事项1) 为 ledger 旁证'),
 'F06': ('需重建', 'BOARD_ARCHIVE 第16轮段与 §2.10(a′) 在盘，但 117B/2×ret0x14/3call 细目原在 LEDGER_1064 SECTION.md(事项2)，现只能二手转述'),
 'F07': ('需重建', '§2.10(a′) 与 BOARD_ARCHIVE 第16轮段在盘给出 a′ 限定，但 A/B 两路径逐字节细目原在 LEDGER_1064 SECTION.md(事项3)'),
 'F08': ('需重建', 'R14_COMMON §2.9/§2.10 在盘保留不可拆引用规则，a–e 作为整体来自 LEDGER_1064 SECTION.md(事项4)，已失无法逐项复核'),
 'F09': ('不可核验', '三条负面结果中两条在 LEDGER_1065/1063 SECTION.md 已失，仅 BOARD_ARCHIVE 第16轮段与 §2.9二 在盘；核心计数 86/0/0/24/57/5 无法逐项复核'),
 'F10': ('不可核验', '1439 公共工具与 0x5A5020 无到达路径的核心计数在 LEDGER_1065 SECTION.md 已失，BOARD_ARCHIVE 第16轮段仅存转述'),
 'F11': ('仍可核验', 'BOARD_ARCHIVE 第15轮段在盘且有 BOTH397/32/383 与 403/26/377 双口径；失 LEDGER_1062 SECTION.md(事项3) 为 ledger 旁证'),
 'F12': ('需重建', 'BOARD_ARCHIVE 第14/15轮段在盘，但事项4 对应 LEDGER_1062 SECTION.md 已失，该事项具体结果不能机械复核'),
 'F13': ('需重建', 'R14_COMMON §2.8规则A/§2.10三 与 BOARD_ARCHIVE 第16轮段在盘，事项3/5 的两份 SECTION 已失，流程结论缺一手记录'),
 'F14': ('仍可核验', 'reconcile.tsv / reconcile_final.tsv / reverse_map.tsv / REPORT.md / GOAL §1054 均现盘，可直接重数；失 SECTION.md(事项5) 为旁证'),
 'F15': ('仍可核验', 'BOARD_ARCHIVE 第16轮段与 SUPERSEDED.md 在盘；失 SECTION 事项4 为 ledger 旁证，不影响「已证」核心链'),
 'F16': ('需重建', 'BOARD_BA + §2.9三在盘，但 LEDGER_1063R SECTION.md(事项2) 失（双引用同一失文件），对应事项2 细目不可复算'),
 'F18': ('需重建', 'CASES.tsv / §2.6四 在盘，GATE_BEHAV/PROGRESS.md 第二/三步已失（目录仅剩 CASES.tsv），步骤流程需重建'),
 'F19': ('不可核验', '8 条引用中唯一失的 VERDICT.md(B1) 是 B1 一手裁定，其余 REPORT/VERDICT/missing_entries.md 在盘不能替代 B1'),
 'F22': ('不可核验', 'PANEL.md(M69/M102) 与 DELIVERY_SUMMARY.md(§1) 两个一手来源均失，仅 §12.6/§16.1 判据在盘'),
 'F24': ('需重建', 'DELIVERY_SUMMARY §3 失但 31 条链在盘（R14_COMMON/GOAL/mev675.py/多个 REPORT 与 tsv/快照清单），主体数值可复算；R136 另证正文 86.19% 错、需修订'),
 'F25': ('不可核验', 'strict_panel.py 在盘，但 PANEL.md 界向更正(M58) 与 DELIVERY_SUMMARY §1 两个一手来源均失'),
 'F27': ('需重建', 'LEAD_LOCK / BOARD_ARCHIVE 第99–104轮段 / GOAL N9 段 / lead_byte_checks.tsv 在盘，HANDOFF_R16.md(R15 技术条) 已失，该段一手交接不可复核'),
 'F28': ('不可核验', 'R14_COMMON §8.1/§13.5 与 LEAD_LOCK 在盘，但 VERDICT §2 与 PANEL M72 正向记录两路一手裁定均失'),
 'F29': ('需重建', 'R14_COMMON §13.3 / LEAD_LOCK / VERDICT / REPORT 在盘，PANEL M71 披露已失；R137 已登记正文四处作用域未改，需重建披露语境'),
 'F34': ('需重建', 'LEAD_LOCK 方法论硬约束段在盘，PANEL M98/M102 已失；方法论约束主体可由 LEAD_LOCK 复核，披露语境需重建'),
 'F36': ('需重建', 'R14_COMMON §2.6来源段/§2.7 在盘，PANEL M103 段失，一手来源说明不可逐字复核'),
 'F39': ('需重建', 'R14_COMMON §8.3 与 BOARD_ARCHIVE R14-R17 在盘，HANDOFF_R14_R3 五 已失，该条来源需重建'),
 'F43': ('需重建', 'R14_COMMON §8.1 族内随机段在盘，VERDICT §4 失，裁定细节不可机械复核'),
 'F44': ('需重建', 'R14_COMMON §8.1 循环论证段在盘，VERDICT §4 失，裁定细节不可机械复核'),
 'F45': ('需重建', 'R14_COMMON §8.1 模板前缀不是类名段在盘，VERDICT §3 失，裁定细节不可机械复核'),
 'F46': ('不可核验', 'R14_COMMON §8.1 差分检验段在盘，但 VERDICT §4 与 §3 两份裁定同时失，正反两路一手证据不可复核'),
 'F47': ('需重建', 'R14_COMMON §8.1 判据自证段在盘，VERDICT §3 失，裁定细节不可机械复核'),
 'F48': ('需重建', 'R14_COMMON §8.1 错源㉖在盘，VERDICT §1/§2 失，裁定细节不可机械复核'),
 'F49': ('仍可核验', 'R14_COMMON §8.3 新增坑与另一份 VERDICT.md 在盘；失 HANDOFF_R14_R3 九为旁证，不影响主体链'),
 'F51': ('不可核验', 'GOAL N9 三条方法论修正段在盘，但 VERDICT(A5/N2) 是唯一裁定载体且已失，无在盘替代'),
 'F52': ('不可核验', 'R14_COMMON §13.3/§13.5 判据在盘，但 VERDICT §2 失；「要判释放，必须找」的裁定条件依赖失联正文'),
}

# 每条一句结论（REPORT 用；与 CROSS 的 verdict 同步）
# 在盘锚点：{fid: (文件 basename 片段, 需出现的字面串列表)}
# 只用于 TABLE A 机械抽查（至少一处在盘文件含该串），不替代逐条语义复核。
ANCHORS = {
 'F04': ('BOARD_ARCHIVE', ['0x5A6510', '0x5A66D4', '0x5A691C']),
 'F06': ('BOARD_ARCHIVE', ['0x5657A0', '0x47C620']),
 'F07': ('R14_COMMON', ['F6 D8', '24 F9']),
 'F08': ('R14_COMMON', ['a–e', 'D-53', '§2.10']),
 'F09': ('BOARD_ARCHIVE', ['0x1AC', '0x449440']),
 'F10': ('R14_COMMON', ['1439', '0x5657A0']),
 'F11': ('BOARD_ARCHIVE', ['RTTI', 'COVERAGE_ONLY']),
 'F12': ('BOARD_ARCHIVE', ['R17 第 14 轮', 'R17 第 15 轮']),
 'F13': ('R14_COMMON', ['§2.10']),
 'F14': ('GOAL_THREE_TARGETS', ['§1054', '§1060', '§1062']),
 'F15': ('BOARD_ARCHIVE', ['SUPERSEDED']),
 'F16': ('BOARD_ARCHIVE', ['R17 第 15 轮', 'R17 第 16 轮']),
 'F18': ('R14_COMMON', ['§2.6']),
 'F19': ('R14_COMMON', ['2.9']),
 'F22': ('R14_COMMON', ['12.6', '16.1']),
 'F24': ('R14_COMMON', ['1654', '16.1']),
 'F25': ('R14_COMMON', ['strict_panel']),
 'F27': ('LEAD_LOCK', ['99']),
 'F28': ('R14_COMMON', ['㉓', '§13.5']),
 'F29': ('R14_COMMON', ['§13.3']),
 'F34': ('LEAD_LOCK', ['方法论硬约束']),
 'F36': ('R14_COMMON', ['2.6', '2.7']),
 'F39': ('R14_COMMON', ['同源不得双计']),
 'F43': ('R14_COMMON', ['族内随机']),
 'F44': ('R14_COMMON', ['循环论证']),
 'F45': ('R14_COMMON', ['模板前缀']),
 'F46': ('R14_COMMON', ['差分检验']),
 'F47': ('R14_COMMON', ['判据自证', '恰命中']),
 'F48': ('R14_COMMON', ['26']),
 'F49': ('R14_COMMON', ['新增坑']),
 'F51': ('GOAL_THREE_TARGETS', ['N9']),
 'F52': ('R14_COMMON', ['要判', '释放', '§13.5']),
}

ONE_LINER = {
 'F04':'BOARD 第14/15轮段在盘可复核调用链数字，LEDGER_1062 事项1 失为旁证。',
 'F06':'117B/ret/call 细目随 LEDGER_1064 事项2 失，仅 BOARD/§2.10 转述 ⇒ 需重建。',
 'F07':'A/B 两路径逐字节细目随 LEDGER_1064 事项3 失，a′ 限定仍在盘 ⇒ 需重建。',
 'F08':'a–e 整体来源 LEDGER_1064 事项4 失，不可拆引用链无法逐项复核 ⇒ 需重建。',
 'F09':'三条负面两条随 LEDGER_1065/1063 失，86 个派发点分解不可逐项复核 ⇒ 不可核验。',
 'F10':'1439 与 0x5A5020 无到达路径核心计数随 LEDGER_1065 失 ⇒ 不可核验。',
 'F11':'BOARD 第15轮段在盘有双口径数字，LEDGER_1062 事项3 失为旁证 ⇒ 仍可核验。',
 'F12':'BOARD 第14/15轮段在盘，但 LEDGER_1062 事项4 失，事项细目需重建。',
 'F13':'事项3/5 两份 SECTION 失，§2.8/§2.10 与 BOARD 在盘但流程一手记录需重建。',
 'F14':'reconcile/reverse_map/REPORT 与 GOAL §1054 在盘可重数，SECTION 事项5 失为旁证 ⇒ 仍可核验。',
 'F15':'BOARD 第16轮段与 SUPERSEDED 在盘，SECTION 事项4 失为旁证 ⇒ 仍可核验。',
 'F16':'LEDGER_1063R 事项2 双引用同一失文件，对应细目不可复算 ⇒ 需重建。',
 'F18':'CASES.tsv 与 §2.6四在盘，PROGRESS 第二/三步失 ⇒ 需重建。',
 'F19':'唯一失的是 VERDICT(B1) 一手裁定，其余 7 条在盘不可替代 ⇒ 不可核验。',
 'F22':'PANEL M69/M102 与 DELIVERY §1 两一手同失，仅判据在盘 ⇒ 不可核验。',
 'F24':'31 条在盘链可复算主体数值，DELIVERY §3 失为旁证；86.19% 正文错另卡修订 ⇒ 需重建。',
 'F25':'PANEL M58 与 DELIVERY §1 两一手同失，strict_panel.py 在盘不足复核 ⇒ 不可核验。',
 'F27':'LEAD_LOCK/BOARD/GOAL/lead_byte_checks.tsv 在盘，HANDOFF_R16 失需重建该段。',
 'F28':'VERDICT §2 与 PANEL M72 两路一手裁定同失 ⇒ 不可核验。',
 'F29':'PANEL M71 披露失但 R14_COMMON/LEAD_LOCK/VERDICT/REPORT 在盘，披露语境需重建。',
 'F34':'LEAD_LOCK 方法论约束在盘，PANEL M98/M102 披露失需重建语境。',
 'F36':'R14_COMMON §2.6/§2.7 在盘，PANEL M103 来源段失需重建。',
 'F39':'R14_COMMON §8.3 与 BOARD R14-R17 在盘，HANDOFF_R14_R3 五失需重建。',
 'F43':'§8.1 族内随机段在盘，VERDICT §4 失需重建裁定。',
 'F44':'§8.1 循环论证段在盘，VERDICT §4 失需重建裁定。',
 'F45':'§8.1 模板前缀段在盘，VERDICT §3 失需重建裁定。',
 'F46':'VERDICT §4 与 §3 两份裁定同失，正反两路一手证据缺 ⇒ 不可核验。',
 'F47':'§8.1 判据自证段在盘，VERDICT §3 失需重建裁定。',
 'F48':'§8.1 错源㉖在盘，VERDICT §1/§2 失需重建裁定。',
 'F49':'§8.3 新增坑与另一份 VERDICT 在盘，HANDOFF 九失为旁证 ⇒ 仍可核验。',
 'F51':'VERDICT(A5/N2) 唯一裁定载体失，GOAL N9 在盘不能替代 ⇒ 不可核验。',
 'F52':'§13.3/§13.5 判据在盘，VERDICT §2 裁定失 ⇒ 不可核验。',
}

fail = 0
RES = []  # chk 计数用


def chk(name, cond, detail=''):
    global fail
    ok = bool(cond)
    if not ok:
        fail += 1
    RES.append((name, ok))


def parse_entry(e):
    e = e.strip()
    i = e.find('(')
    if i < 0 or not e.endswith(')'):
        return e, ''
    return e[:i], e[i + 1:-1]


def relpath(p):
    return p.replace('\\', '/').strip()


def lost_class(rel):
    parts = rel.split('/')
    if any(x in LEDGER for x in parts) and parts[-1] == 'SECTION.md':
        return 'ledger'
    if rel.endswith('COVERAGE/PANEL.md') or rel.endswith('R17_DELIVERY/DELIVERY_SUMMARY.md'):
        return 'firsthand'
    if parts[-1] == 'VERDICT.md':
        return 'verdict'
    if parts[-1] == 'PROGRESS.md' or parts[-1].startswith('HANDOFF'):
        return 'progress'
    return 'other'


def load_live_texts():
    """当前在盘的权威文本 + 审计 REPORT，供 locator hint 与数值抽查。"""
    texts = {}
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, 'lead/next_re_20261117_r14')):
        dirnames[:] = [d for d in dirnames if not d.startswith('_audit')]
        for fn in filenames:
            if fn.endswith(('.md', '.tsv', '.py')) and os.path.getsize(os.path.join(dirpath, fn)) < 2_000_000:
                with io.open(os.path.join(dirpath, fn), encoding='utf-8', errors='replace') as f:
                    texts[os.path.relpath(os.path.join(dirpath, fn), ROOT)] = f.read()
    gp = os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md')
    lp = os.path.join(ROOT, 'lead/LEAD_LOCK')
    for p in (gp, lp):
        if os.path.exists(p):
            texts[os.path.relpath(p, ROOT)] = io.open(p, encoding='utf-8', errors='replace').read()
    return texts


def main():
    r137 = json.load(io.open(R137A, encoding='utf-8'))
    part = set(r137['facts_part_dead'])
    chk('T0 part_dead==32', len(part) == 32, len(part))
    chk('T1 all_dead exactly F23/F35', r137['facts_all_dead'] == ['F23', 'F35'], r137['facts_all_dead'])
    chk('T2 missing all 16 in snapshot', len(r137['missing_in_snapshot']) == 16 and r137['missing_not_in_snapshot'] == [], (len(r137['missing_in_snapshot']), len(r137['missing_not_in_snapshot'])))
    chk('T3 CROSS covers part_dead', set(CROSS) == part, (sorted(set(CROSS) - part), sorted(part - set(CROSS))))

    rows = [l.rstrip('\n').split('\t') for l in io.open(FIX, encoding='utf-8')]
    chk('T4 header', rows[0] == ['fact_id', 'statement', 'grade', 'evidence_paths', 'limitations'], rows[0])
    body = [r for r in rows[1:] if len(r) >= 5 and r[0].strip()]
    chk('T5 rows==54', len(body) == 54, len(body))

    facts = {}
    for r in body:
        if r[0] not in part:
            continue
        es = []
        for raw in r[3].split(';'):
            if not raw.strip():
                continue
            p, loc = parse_entry(raw)
            rel = relpath(p)
            es.append({'raw': raw.strip(), 'rel': rel, 'loc': loc,
                       'alive': os.path.exists(os.path.join(ROOT, rel))})
        facts[r[0]] = {'fid': r[0], 'statement': r[1], 'grade': r[2],
                       'limitations': r[4], 'entries': es}
    chk('T6 parsed part facts==32', len(facts) == 32, len(facts))

    # 权威门：失链分类 + 在盘路径计数（一张表一次输出全部逐条证据）
    texts = load_live_texts()
    audit_lines = []
    triage = []

    def anchor_hit(fid):
        frag, needles = ANCHORS.get(fid, ('', []))
        hits = [n for n in needles if any(frag in k and n in v for k, v in texts.items())]
        return '%d/%d(%s)' % (len(hits), len(needles), ','.join(hits) if hits else '-')
    for fid in sorted(facts):
        f = facts[fid]
        dead = [e for e in f['entries'] if not e['alive']]
        alive = [e for e in f['entries'] if e['alive']]
        chk('D-'+fid+' has both', bool(dead) and bool(alive), (len(dead), len(alive)))
        classes = collections.Counter(lost_class(e['rel']) for e in dead)
        verdict, basis = CROSS[fid]
        auth_alive = sum(1 for e in alive if any(a in e['rel'] for a in AUTH))
        report_alive = sum(1 for e in alive if '/REPORT' in e['rel'] or e['rel'].endswith('REPORT.md') or 'REPORT_AUDIT' in e['rel'])
        script_tsv = sum(1 for e in alive if e['rel'].endswith(('.py', '.tsv')))
        hint_hit = 0
        hint_total = 0
        for e in alive:
            if not e['loc'].strip():
                continue
            hint_total += 1
            blob = texts.get(e['rel'], '')
            # 定位符分段（/ 或 、 分隔），至少一段字面出现在该文件
            segs = [s.strip() for s in re.split(r'[/、]', e['loc'].strip()) if len(s.strip()) >= 2]
            if not segs or any(s in blob for s in segs):
                hint_hit += 1
        lost_primary = ';'.join(e['rel']+'('+e['loc']+')' if e['loc'] else e['rel'] for e in dead if lost_class(e['rel']) in ('ledger', 'firsthand', 'verdict'))
        lost_side = ';'.join(e['rel']+'('+e['loc']+')' if e['loc'] else e['rel'] for e in dead if lost_class(e['rel']) not in ('ledger', 'firsthand', 'verdict'))
        alive_paths = ';'.join(e['rel']+'('+e['loc']+')' if e['loc'] else e['rel'] for e in alive)
        triage.append({'fid': fid, 'lost_primary': lost_primary, 'lost_side': lost_side,
                       'alive_paths': alive_paths, 'verdict': verdict, 'basis': basis})
        audit_lines.append('| %s | %s | %s | %d | %d/%d | %d | %d | %d | %s |' %
                           (fid, f['grade'], dict(classes), len(alive), hint_hit, hint_total,
                            auth_alive, report_alive, script_tsv, anchor_hit(fid)))

    # 事实性断言：分档统计先实测
    counts = collections.Counter(t['verdict'] for t in triage)
    chk('V0 three verdicts only', set(counts) <= {'仍可核验', '需重建', '不可核验'}, dict(counts))
    chk('V1 counts sum 32', sum(counts.values()) == 32, dict(counts))
    chk('V2 each verdict has basis', all(t['basis'] and t['lost_primary'] + t['lost_side'] and t['alive_paths'] for t in triage), len(triage))

    # 证据表：每张表一条命令输出全部证据（脚本一次性打印）
    print('\n===== TABLE A: 32 条逐条证据链（失链分类 / 在盘数 / locator 抽查）=====')
    print('| fid | grade | 失链分类 | 在盘 entry | locator 命中 | 五件套 | REPORT | 脚本/TSV | 锚点抽查 |')
    print('|---|---|---|---:|---|---:|---:|---:|---|')
    for l in audit_lines:
        print(l)

    # 写 TSV
    if not os.path.isdir(OUT):
        os.makedirs(OUT)
    cols = ['fid', 'lost_primary', 'lost_side', 'alive_paths', 'verdict', 'basis']
    with io.open(TSV, 'w', encoding='utf-8') as f:
        f.write('\t'.join(cols) + '\n')
        for t in triage:
            vals = [t[c].replace('\t', ' ').replace('\n', ' ') for c in cols]
            f.write('\t'.join(vals) + '\n')
    print('\n===== TABLE B: TRIAGE.tsv 全表（%d 行 + 表头）=====' % len(triage))
    with io.open(TSV, encoding='utf-8') as f:
        for l in f:
            print(l.rstrip())

    # REPORT：数字由 counts 实测填入，不写死
    n_ok = counts.get('仍可核验', 0)
    n_reb = counts.get('需重建', 0)
    n_no = counts.get('不可核验', 0)
    report = []
    report.append('# F 项部分失联逐条定性报告\n')
    report.append('## 口径与范围\n')
    report.append('只读台账层；以 `_r137/r137a_evidchain.py` 的 54 行 / 171 entry / 68 去重路径 / 16 失联路径为基准，逐条复用 `FACT_INDEX.tsv` 第 4 列解析。对象为 `facts_part_dead` 的 **%d** 条（F23/F35 整行失联、20 条全链在位不在本报告范围）。\n' % len(part))
    report.append('分档定义：\n')
    report.append('- **仍可核验**：失的仅为旁证，或失的一手材料内容被现盘五件套/可重数 TSV/脚本/REPORT 完整覆盖，结论可机械复核。\n')
    report.append('- **需重建**：失的是承载细目的 SECTION/VERDICT/PANEL/HANDOFF 等一手文本，现盘只剩二手转述或量值提示，需重开任务重建证据。\n')
    report.append('- **不可核验**：核心裁定或双一手来源同时失联，现盘材料无任何可替代的机械复核路径。\n')
    report.append('注意：本报告判的是「证据链现盘可复核性」，**不判事实真假**。\n')
    report.append('## 三档统计（脚本实测）\n')
    report.append('| 档位 | 条数 | fid |\n|---|---:|---|\n')
    for k in ('仍可核验', '需重建', '不可核验'):
        fs = [t['fid'] for t in triage if t['verdict'] == k]
        report.append('| %s | %d | %s |\n' % (k, len(fs), ' '.join(fs)))
    report.append('合计 **%d** 条（%d+%d+%d=%d）。\n' % (sum(counts.values()), n_ok, n_reb, n_no, sum(counts.values())))
    report.append('## 逐条一句话结论\n')
    for t in triage:
        report.append('- **%s（%s）**：%s\n' % (t['fid'], t['verdict'], ONE_LINER[t['fid']]))
    report.append('## 机械核验边界\n')
    report.append('- locator 提示命中率与锚点抽查见 TABLE A；锚点为逐条选定的字面串，在在盘文件里出现即计，属于弱核对（不替代逐字内容复核）。\n')
    report.append('- 16 条失链 16/16 在 11-22 快照清单有记录（R137 A7），确认「曾存在、现失」而非路径写错。\n')
    report.append('- F24：R136/R137 已证正文「86.19%」数字与方向错，本报告只定性证据链，不修改正文（需单独一卡 + 门禁回归）。\n')
    with io.open(REPORT, 'w', encoding='utf-8') as f:
        f.writelines(report)
    print('\n===== TABLE C: REPORT.md 全文 =====')
    with io.open(REPORT, encoding='utf-8') as f:
        print(f.read())

    print('\n===== TABLE 0: 断言全表 =====')
    for name, ok in RES:
        print(('PASS ' if ok else 'FAIL ') + name)
    print('=== assertions %d, FAIL %d ===' % (len(RES), fail))
    return 0 if fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
