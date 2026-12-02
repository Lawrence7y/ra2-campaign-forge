# -*- coding: utf-8 -*-
"""R293Z cardB probe: C20 realpath/inode static check + R128/R129 natural-trigger.
Read-only on repo source files. All sandbox copies under _r293/r293z/cardB/tmp/.
Emits probe_results.json with full evidence (no estimated numbers).
"""
import os, sys, io, shutil, hashlib, subprocess, json

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
GATE_REL = 'lead/next_re_20261117_r14/check_disc.py'
TMPROOT = os.path.join(ROOT, '_r293', 'r293z', 'cardB', 'tmp')
os.makedirs(TMPROOT, exist_ok=True)

MIRROR = [
    'lead/next_re_20261117_r14',
    'lead/GOAL_THREE_TARGETS_20261018.md',
    '_r160', '_r161', '_r94',
]


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def run_gate(gate_path, label):
    r = subprocess.run([sys.executable, gate_path], capture_output=True, text=True)
    out = r.stdout + r.stderr
    fails = [l.strip() for l in out.split('\n') if l.strip().startswith('FAIL')]
    c20 = [l.strip() for l in out.split('\n') if 'C20' in l]
    c19 = [l.strip() for l in out.split('\n') if 'C19' in l]
    return {'label': label, 'exit': r.returncode, 'fail_lines': fails,
            'c20_lines': c20, 'c19_lines': c19, 'stdout': out}


def mirror_to(dst_root, use_hardlink=True):
    cp = os.link if use_hardlink else shutil.copy2
    for rel in MIRROR:
        src = os.path.join(ROOT, rel)
        dst = os.path.join(dst_root, rel)
        if not os.path.exists(src):
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.isdir(src):
            shutil.copytree(src, dst, symlinks=True, copy_function=cp, dirs_exist_ok=True)
        else:
            if os.path.exists(dst):
                os.remove(dst)
            cp(src, dst)


def fresh(name):
    d = os.path.join(TMPROOT, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    mirror_to(d, use_hardlink=True)
    return d


def detach(path):
    """Replace a hardlink with a private ordinary copy so edits never touch repo source."""
    bak = path + '.bak'
    os.rename(path, bak)
    shutil.copy2(bak, path)
    return path


OLD_LEDGER = "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V654', 'FACT_INDEX.tsv')"
NEW_LEDGER = "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V653', 'FACT_INDEX.tsv')"
R129_LITERAL = 'G2 rename+const-sync is NOT caught'
R129_BROKEN = 'G2 rename-CONST-SYNC-REMOVED is NOT caught'

results = {}

# ---- static ----
gate_abs = os.path.join(ROOT, GATE_REL)
gate_raw = open(gate_abs, 'rb').read()
gate_txt = gate_raw.decode('utf-8')
glines = gate_txt.split('\n')
results['static'] = {
    'gate_sha256': hashlib.sha256(gate_raw).hexdigest(),
    'gate_bytes': len(gate_raw),
    'gate_split_lines': len(glines),
    'gate_effective_lines': len(glines) - 1 if glines and glines[-1] == '' else len(glines),
    'c20_lines': [{'line': i, 'text': l} for i, l in enumerate(glines, 1)
                  if 'C20' in l or '_c20' in l],
    'path_api_lines': [{'line': i, 'text': l} for i, l in enumerate(glines, 1)
                       if any(k in l for k in ('realpath', 'st_ino', 'os.stat', 'normpath', 'abspath'))],
    'realpath_count': sum('realpath' in l for l in glines),
    'st_ino_count': sum('st_ino' in l for l in glines),
    'os_stat_count': sum('os.stat' in l for l in glines),
    'fails_append_lines': [{'line': i, 'text': l.strip()} for i, l in enumerate(glines, 1)
                           if 'fails.append' in l],
}

# ---- live ----
results['experiments'] = []
results['experiments'].append(run_gate(gate_abs, 'LIVE_ORIGINAL'))

# ---- control A: hardlink mirror (C20 still PASS) ----
dA = fresh('mirror_hardlink')
results['experiments'].append(run_gate(os.path.join(dA, GATE_REL), 'MIRROR_HARDLINK_CONTROL'))

# ---- control C1: LEDGER literal -> V653 (expect C20 FAIL, no C16b change) ----
dC1 = fresh('mirror_ledger_mismatch')
gr = detach(os.path.join(dC1, '_r161', 'gate_runner.py'))
t = io.open(gr, encoding='utf-8', newline='').read()
results['ledger_old_present'] = OLD_LEDGER in t
t = t.replace(OLD_LEDGER, NEW_LEDGER)
io.open(gr, 'w', encoding='utf-8', newline='').write(t)
results['experiments'].append(run_gate(os.path.join(dC1, GATE_REL), 'TRIGGER_LEDGER_MISMATCH'))

# ---- control C2: symlink gate_runner.py to identical-content alt (inode differs, content same) ----
dC2 = fresh('mirror_symlink_gate')
gr2 = os.path.join(dC2, '_r161', 'gate_runner.py')
alt = gr2 + '.alt'
os.rename(gr2, alt)
os.symlink(os.path.basename(alt), gr2)
res = run_gate(os.path.join(dC2, GATE_REL), 'CONTROL_SYMLINK_GATE_RUNNER')
res['lstat_inode_symlink'] = os.lstat(gr2).st_ino
res['lstat_inode_alt'] = os.lstat(alt).st_ino
res['stat_inode_followed'] = os.stat(gr2).st_ino
res['inode_differs'] = res['lstat_inode_symlink'] != res['lstat_inode_alt']
results['experiments'].append(res)

# ---- control C3: second ledger version literal (expect C20 FAIL) ----
dC3 = fresh('mirror_ledger2')
gr3 = detach(os.path.join(dC3, '_r161', 'gate_runner.py'))
t3 = io.open(gr3, encoding='utf-8', newline='').read()
t3 = t3.replace(OLD_LEDGER, OLD_LEDGER + "\nLEDGER2 = os.path.join(TIER, 'R17_R131_FACTINDEX_V653', 'FACT_INDEX.tsv')")
io.open(gr3, 'w', encoding='utf-8', newline='').write(t3)
results['experiments'].append(run_gate(os.path.join(dC3, GATE_REL), 'TRIGGER_SECOND_LEDGER_LITERAL'))

# ---- R128: claims-none id31 product carries a self-description line ----
dR128 = fresh('mirror_r128')
p31 = detach(os.path.join(dR128, '_r94', 'falsify_r94.py'))
with io.open(p31, 'a', encoding='utf-8', newline='') as f:
    f.write('\nDISC_RECHECK discipline=31 round=R999 at=2099-01-01T00:00:00+00:00 '
            'anchors=sha256:' + '0' * 64 + ' conclusion=PASS\n')
results['experiments'].append(run_gate(os.path.join(dR128, GATE_REL), 'TRIGGER_R128_SELF_DESC'))

# ---- R129: claims-none id31 check expression no longer holds ----
dR129 = fresh('mirror_r129')
p31b = detach(os.path.join(dR129, '_r94', 'falsify_r94.py'))
t31 = io.open(p31b, encoding='utf-8', newline='').read()
results['r129_literal_found'] = R129_LITERAL in t31
t31 = t31.replace(R129_LITERAL, R129_BROKEN)
io.open(p31b, 'w', encoding='utf-8', newline='').write(t31)
results['experiments'].append(run_gate(os.path.join(dR129, GATE_REL), 'TRIGGER_R129_EXPR_BROKEN'))

# ---- self-check PASS/FAIL counts ----
checks = []
checks.append(('S1 gate sha256 matches direct read',
               results['static']['gate_sha256'] == sha(gate_abs)))
checks.append(('S2 realpath count == 0', results['static']['realpath_count'] == 0))
checks.append(('S3 st_ino count == 0', results['static']['st_ino_count'] == 0))
checks.append(('S4 os.stat count == 0', results['static']['os_stat_count'] == 0))
checks.append(('S5 live exit == 1', results['experiments'][0]['exit'] == 1))
live_fails = results['experiments'][0]['fail_lines']
checks.append(('S6 live FAIL count == 1', len(live_fails) == 1))
checks.append(('S7 live only FAIL is C16b', len(live_fails) == 1 and 'C16b' in live_fails[0]))
by_label = {e['label']: e for e in results['experiments']}
checks.append(('S8 hardlink control C20 ok', any('C20 three-way ledger path: ok' in l for l in by_label['MIRROR_HARDLINK_CONTROL']['c20_lines'])))
checks.append(('S9 ledger-mismatch triggers C20 FAIL', any(l.strip().startswith('FAIL  C20') for l in by_label['TRIGGER_LEDGER_MISMATCH']['fail_lines'])))
checks.append(('S10 symlink inode differs', by_label['CONTROL_SYMLINK_GATE_RUNNER']['inode_differs']))
checks.append(('S11 symlink control C20 still ok', any('C20 three-way ledger path: ok' in l for l in by_label['CONTROL_SYMLINK_GATE_RUNNER']['c20_lines'])))
checks.append(('S12 second literal triggers C20 FAIL', any(l.strip().startswith('FAIL  C20') for l in by_label['TRIGGER_SECOND_LEDGER_LITERAL']['fail_lines'])))
checks.append(('S13 R128 literal present', results['ledger_old_present']))
f128 = by_label['TRIGGER_R128_SELF_DESC']['fail_lines']
checks.append(('S14 R128 triggers C11 R128 FAIL', any('(R128)' in l for l in f128)))
f129 = by_label['TRIGGER_R129_EXPR_BROKEN']['fail_lines']
checks.append(('S15 R129 literal found', results['r129_literal_found']))
checks.append(('S16 R129 triggers C11 R129 FAIL', any('(R129)' in l for l in f129)))
results['selfcheck'] = {
    'pass': sum(1 for _, ok in checks if ok),
    'fail': sum(1 for _, ok in checks if not ok),
    'details': [{'name': n, 'ok': ok} for n, ok in checks],
}

# strip stdout for JSON compactness, keep it in full text log
for e in results['experiments']:
    e['stdout_len'] = len(e.pop('stdout'))

outp = os.path.join(TMPROOT, 'probe_results.json')
json.dump(results, open(outp, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('WROTE', outp)
print('SELFCHECK', results['selfcheck']['pass'], 'PASS /', results['selfcheck']['fail'], 'FAIL')
for d in results['selfcheck']['details']:
    print(' ', 'PASS' if d['ok'] else 'FAIL', d['name'])
print('STATIC sha256', results['static']['gate_sha256'],
      'lines', results['static']['gate_effective_lines'],
      'realpath', results['static']['realpath_count'],
      'st_ino', results['static']['st_ino_count'],
      'os.stat', results['static']['os_stat_count'])
for e in results['experiments']:
    print('EXP', e['label'], 'exit', e['exit'],
          'fails', len(e['fail_lines']),
          'c20_fail', sum(1 for l in e['fail_lines'] if 'C20' in l))
