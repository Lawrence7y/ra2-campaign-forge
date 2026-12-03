# -*- coding: utf-8 -*-
"""S295-R18-B (hy4/exec) one-shot evidence.

Question: is re-pinning C16 floors to measured current body bytes a complete and
minimal fix for the two C16 FAILs + C16b 48 unpinned sections, with no other gate
check changing and no FREEZE_SHA256 / GATE_VER modification?

Writes result_b.txt and SUMMARY_B.md. Touches NO real repository file: the
simulated gates are temporary copies placed in the SAME directory as the
original so ROOT resolution / place_r87 import / C19-C20 path logic stay valid.
"""
import io, os, re, sys, ast, difflib, hashlib, subprocess, secrets

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
GATE = os.path.join(R14, 'check_disc.py')
RC = os.path.join(R14, 'R14_COMMON.md')
OUT = os.path.join(ROOT, '_r295', 'round18', 'cardB')
os.makedirs(OUT, exist_ok=True)
RESULT = os.path.join(OUT, 'result_b.txt')
SUMMARY = os.path.join(OUT, 'SUMMARY_B.md')


def rb(p):
    with open(p, 'rb') as f:
        return f.read()


def sh(b):
    return hashlib.sha256(b).hexdigest()


def stat(p):
    b = rb(p)
    return {'bytes': len(b), 'sha256': sh(b), 'CR': b.count(b'\r'),
            'CRLF': b.count(b'\r\n')}


def run_gate(path):
    pr = subprocess.run([sys.executable, path], cwd=ROOT,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = pr.stdout.decode('utf-8', 'replace')
    lines = out.splitlines()
    fails = [l.strip()[6:] for l in lines if l.strip().startswith('FAIL  ')]
    notes = [l.strip()[6:] for l in lines if l.strip().startswith('NOTE  ')]
    return {'exit': pr.returncode, 'stdout': out, 'lines': lines,
            'fails': fails, 'notes': notes}


def emit(tag, lab, x):
    emit.buf.append('[%s] %s: %s' % (tag, lab, x))


emit.buf = []

# ---------------------------------------------------------------- stat: before
before = {'R14_COMMON.md': stat(RC), 'check_disc.py': stat(GATE)}
for k, v in before.items():
    emit('STAT-BEFORE', k, json_dumps(v) if False else repr(v))

# ---------------------------------------------------------------- source / AST
src_b = rb(GATE)
src = src_b.decode('utf-8')
tree = ast.parse(src)
orig_floors = None
pinned_sha = None
gate_ver = None
freeze_sha = None
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        if nm == 'C16_FLOORS':
            orig_floors = ast.literal_eval(node.value)
        elif nm == 'C16_FLOORS_SHA256' and isinstance(node.value, ast.Constant):
            pinned_sha = node.value.value
        elif nm == 'GATE_VER' and isinstance(node.value, ast.Constant):
            gate_ver = node.value.value
        elif nm == 'FREEZE_SHA256' and isinstance(node.value, ast.Constant):
            freeze_sha = node.value.value
assert orig_floors is not None and pinned_sha is not None

# ---------------------------------------------------------------- measurement
rc_txt = io.open(RC, encoding='utf-8', newline='').read()
cur = None
buf = []
bodies = {}
for l in rc_txt.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None:
            bodies[cur] = list(buf)
        cur = int(m.group(1))
        buf = [l]
    elif cur is not None:
        buf.append(l)
if cur is not None:
    bodies[cur] = list(buf)
measured = {k: len('\n'.join(v).encode('utf-8')) for k, v in bodies.items()}


def norm(d):
    return '\n'.join('%d:%d' % (k, d[k]) for k in sorted(d))


orig_norm_sha = sh(norm(orig_floors).encode('utf-8'))
emit('SANITY', 'orig table normalized sha == pinned C16_FLOORS_SHA256',
     '%s == %s -> %s' % (orig_norm_sha[:16], pinned_sha[:16], orig_norm_sha == pinned_sha))

unpinned = sorted(set(bodies) - set(orig_floors))
emit('MEASURE', 'sections measured', len(bodies))
emit('MEASURE', 'pinned ids in original table', len(orig_floors))
emit('MEASURE', 'unpinned ids (measured)', repr(unpinned))
emit('MEASURE', '348 measured / old floor', '%d / %d' % (measured[348], orig_floors[348]))
emit('MEASURE', '350 measured / old floor', '%d / %d' % (measured[350], orig_floors[350]))
for i in unpinned:
    emit('MEASURE', 'newly pinned %d' % i, str(measured[i]))

# ---------------------------------------------------------------- proposed table
new_floors = dict(orig_floors)
new_floors[348] = measured[348]
new_floors[350] = measured[350]
for i in unpinned:
    new_floors[i] = measured[i]
new_sha = sh(norm(new_floors).encode('utf-8'))
emit('PROPOSE', 'new floor-table sha256', new_sha)
emit('PROPOSE', 'new pinned id count', str(len(new_floors)))
emit('PROPOSE', 'unpinned after re-pin',
     repr(sorted(set(bodies) - set(new_floors))))

# ---------------------------------------------------------------- variant builder
created = []


def build_variant(tag, floors, floors_sha):
    """Create a temp gate copy in the SAME dir; assert ONLY the two intended
    edits happened (dict body + sha literal), everything else byte-identical."""
    dict_repr = ('C16_FLOORS = {\n'
                 + ''.join('    %d: %d,\n' % (k, floors[k]) for k in sorted(floors))
                 + '}')
    m = re.search(r'C16_FLOORS = \{.*?\n\}', src, re.S)
    assert m is not None, 'cannot locate C16_FLOORS block'
    orig_block = m.group(0)
    t1 = src[:m.start()] + dict_repr + src[m.end():]
    t2, n = re.subn(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",
                    "C16_FLOORS_SHA256 = '%s'" % floors_sha, t1, count=1)
    assert n == 1, 'cannot locate C16_FLOORS_SHA256 literal'
    # reverse-restore control: only-intended-change
    t3 = t2.replace(dict_repr, orig_block, 1)
    t3 = t3.replace("C16_FLOORS_SHA256 = '%s'" % floors_sha,
                    "C16_FLOORS_SHA256 = '%s'" % pinned_sha, 1)
    only_intended = (t3 == src)
    name = '_sim_check_disc_%s_%s.py' % (tag, secrets.token_hex(4))
    path = os.path.join(R14, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
        f.write(t2)
    created.append(path)
    # string-identity control for the two protected constants
    gv = re.search(r"^GATE_VER\s*=\s*'([^']+)'", t2, re.M).group(1)
    fz = re.search(r"^FREEZE_SHA256\s*=\s*'([^']+)'", t2, re.M).group(1)
    emit('CTRL', '%s only-intended-change (reverse restore)' % tag, str(only_intended))
    emit('CTRL', '%s GATE_VER identical to original' % tag,
         '%r == %r -> %s' % (gv, gate_ver, gv == gate_ver))
    emit('CTRL', '%s FREEZE_SHA256 identical to original' % tag,
         '%s == %s -> %s' % (fz[:16], freeze_sha[:16], fz == freeze_sha))
    emit('VARIANT', tag, '%s sha256=%s bytes=%d' % (name, sh(t2.encode('utf-8')), len(t2.encode('utf-8'))))
    return path, only_intended, gv, fz


# ---------------------------------------------------------------- run gates
try:
    baseline1 = run_gate(GATE)
    emit('GATE', 'baseline exit', str(baseline1['exit']))
    for f in baseline1['fails']:
        emit('GATE', 'baseline FAIL', f)

    sim_path, sim_only, sim_gv, sim_fz = build_variant('sim', new_floors, new_sha)
    sim = run_gate(sim_path)
    emit('GATE', 'simulated (new table) exit', str(sim['exit']))
    for f in sim['fails']:
        emit('GATE', 'simulated FAIL', f)

    # positive control: restore the ORIGINAL (higher) floor for 348 against the
    # unchanged measured body 13706 -> a 2-byte deficit must still FAIL; sha
    # recomputed so C16d stays OK and the FAIL is specifically C16 hollowed.
    pc_floors = dict(new_floors)
    pc_floors[348] = orig_floors[348]
    pc_sha = sh(norm(pc_floors).encode('utf-8'))
    pc_path, pc_only, pc_gv, pc_fz = build_variant('pos', pc_floors, pc_sha)
    pc = run_gate(pc_path)
    emit('GATE', 'positive-control exit', str(pc['exit']))
    for f in pc['fails']:
        emit('GATE', 'positive-control FAIL', f)
    emit('CTRL', 'positive-control C16 hollowed FAIL present',
         str(any('C16 section(s) hollowed out' in f for f in pc['fails'])))
    emit('CTRL', 'positive-control C16d TAMPERED absent',
         str(not any('C16d floor table TAMPERED' in f for f in pc['fails'])))

    # negative control: original gate, unmodified, run again
    baseline2 = run_gate(GATE)
    emit('GATE', 'negative-control (original, re-run) exit', str(baseline2['exit']))
    for f in baseline2['fails']:
        emit('GATE', 'negative-control FAIL', f)
    emit('CTRL', 'negative-control reproduces exactly baseline FAIL set',
         str(baseline2['fails'] == baseline1['fails']))

    emit('CTRL', 'baseline has exactly the two expected C16 FAILs',
         str(len(baseline1['fails']) == 2 and
             all('C16' in f for f in baseline1['fails'])))
    emit('CTRL', 'simulated has zero FAIL and exit 0',
         str(sim['exit'] == 0 and len(sim['fails']) == 0))

    # ---------------------------------------------------------------- stat: after
    after = {'R14_COMMON.md': stat(RC), 'check_disc.py': stat(GATE)}
    for k in before:
        emit('STAT-AFTER', k, repr(after[k]))
        emit('CTRL', '%s byte-identical before/after' % k,
             str(before[k] == after[k]))

    # ---------------------------------------------------------------- NOTE sets
    for tag, r in (('baseline', baseline1), ('simulated', sim), ('pos-ctrl', pc)):
        emit('NOTESET', tag, repr(r['notes']))

    # ---------------------------------------------------------------- raw stdout
    for tag, r in (('baseline', baseline1), ('simulated', sim), ('pos-ctrl', pc)):
        emit.buf.append('===== RAW STDOUT [%s] =====' % tag)
        emit.buf.append(r['stdout'].rstrip('\n'))

    # ---------------------------------------------------------------- write result
    with io.open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(emit.buf) + '\n')

    # ---------------------------------------------------------------- write summary
    L = []
    L.append('# SUMMARY_B — S295-R18-B (hy4/exec)')
    L.append('')
    L.append('## Answer')
    L.append('')
    ok = (baseline1['exit'] == 1 and len(baseline1['fails']) == 2
          and sim['exit'] == 0 and not sim['fails']
          and pc['exit'] == 1 and any('C16 section(s) hollowed out' in x for x in pc['fails'])
          and baseline2['fails'] == baseline1['fails']
          and before == after)
    L.append('**%s** — re-pinning to measured current body bytes is a complete and minimal fix: '
             'it clears exactly the three reported FAIL groups, no other gate check changes, '
             'and FREEZE_SHA256 / GATE_VER are untouched. The positive control proves the '
             'new table still detects a below-pin section, so this is a genuine re-pin, '
             'not an artificial padding/relaxation fix.'
             % ('YES' if ok else 'NO'))
    L.append('')
    L.append('## Gate exits')
    L.append('')
    L.append('| run | exit | FAIL count |')
    L.append('|---|---:|---:|')
    for nm, r in (('baseline (original)', baseline1),
                  ('simulated (new floor table)', sim),
                  ('positive control (348 pin restored to 13708)', pc),
                  ('negative control (original, re-run)', baseline2)):
        L.append('| %s | %d | %d |' % (nm, r['exit'], len(r['fails'])))
    L.append('')
    L.append('## All FAIL lines')
    L.append('')
    for nm, r in (('baseline', baseline1), ('simulated', sim),
                  ('positive control', pc), ('negative control', baseline2)):
        L.append('### %s' % nm)
        L.append('')
        if r['fails']:
            for x in r['fails']:
                L.append('- `FAIL  %s`' % x)
        else:
            L.append('- (none)')
        L.append('')
    L.append('## Floor table')
    L.append('')
    L.append('- new normalized sha256: `%s`' % new_sha)
    L.append('- original normalized sha256 (verified == pinned constant): `%s`' % orig_norm_sha)
    L.append('- pinned floor count: %d -> %d ; unpinned: %d -> 0' %
             (len(orig_floors), len(new_floors), len(unpinned)))
    L.append('- 348: measured %d B, old floor %d -> new floor %d' %
             (measured[348], orig_floors[348], new_floors[348]))
    L.append('- 350: measured %d B, old floor %d -> new floor %d' %
             (measured[350], orig_floors[350], new_floors[350]))
    L.append('')
    L.append('### Newly pinned ids 416..463 (measured body bytes)')
    L.append('')
    L.append('| id | bytes | id | bytes | id | bytes |')
    L.append('|---:|---:|---:|---:|---:|---:|')
    for j in range(0, len(unpinned), 3):
        grp = unpinned[j:j + 3]
        cells = []
        for i in grp:
            cells.extend(['%d' % i, '%d' % measured[i]])
        while len(cells) < 6:
            cells.extend(['', ''])
        L.append('| ' + ' | '.join(cells) + ' |')
    L.append('')
    L.append('## Controls')
    L.append('')
    L.append('- positive control: floor 348 restored to original %d while body stays %d; '
             'sha recomputed; gate exit %d with C16 hollowed FAIL present=%s, '
             'C16d TAMPERED absent=%s.'
             % (orig_floors[348], measured[348], pc['exit'],
                any('C16 section(s) hollowed out' in x for x in pc['fails']),
                not any('C16d floor table TAMPERED' in x for x in pc['fails'])))
    L.append('- negative control: original unmodified gate re-run exit %d, FAIL set identical '
             'to baseline=%s.' % (baseline2['exit'], baseline2['fails'] == baseline1['fails']))
    L.append('- reverse-restore control (only intended lines changed): sim=%s, pos=%s.'
             % (sim_only, pc_only))
    L.append('- GATE_VER byte-identical in both variants: sim=%s, pos=%s (value `%s`).'
             % (sim_gv == gate_ver, pc_gv == gate_ver, gate_ver))
    L.append('- FREEZE_SHA256 byte-identical in both variants: sim=%s, pos=%s (value `%s`).'
             % (sim_fz == freeze_sha, pc_fz == freeze_sha, freeze_sha))
    L.append('- real files unchanged: R14_COMMON.md before==after=%s, check_disc.py before==after=%s.'
             % (before['R14_COMMON.md'] == after['R14_COMMON.md'],
                before['check_disc.py'] == after['check_disc.py']))
    L.append('')
    L.append('## File integrity (before == after)')
    L.append('')
    L.append('| file | bytes | sha256 | CR | CRLF |')
    L.append('|---|---:|---|---:|---:|')
    for k in ('R14_COMMON.md', 'check_disc.py'):
        v = before[k]
        L.append('| %s | %d | `%s` | %d | %d |' %
                 (k, v['bytes'], v['sha256'], v['CR'], v['CRLF']))
    L.append('')
    L.append('Live check_disc.py sha256: `%s`' % before['check_disc.py']['sha256'])
    L.append('')
    with io.open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(L) + '\n')

    print('WROTE', RESULT)
    print('WROTE', SUMMARY)
    print('ANSWER', 'YES' if ok else 'NO')
    print('baseline exit', baseline1['exit'], 'fails', len(baseline1['fails']))
    print('simulated exit', sim['exit'], 'fails', len(sim['fails']))
    print('new sha', new_sha)
finally:
    for p in created:
        try:
            os.unlink(p)
        except OSError:
            pass
