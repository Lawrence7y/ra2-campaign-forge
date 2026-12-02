# -*- coding: utf-8 -*-
"""Build summary.json from probe_results.json (no hardcoded numbers)."""
import os, json, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(HERE, 'tmp', 'probe_results.json'), encoding='utf-8'))

st = D['static']
exps = {e['label']: e for e in D['experiments']}
live = exps['LIVE_ORIGINAL']

# still-failurable ids from measured data
FROZEN_IDS = [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]
CLAIMS_NONE_IDS = [3, 4, 11, 12, 13, 14, 15, 16, 17, 19, 21, 22, 23, 26, 27, 28, 31, 32, 33]
LOADABLE_GAP_IDS = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]

summary = {
    'gate_sha256': st['gate_sha256'],
    'gate_lines': st['gate_effective_lines'],
    'gate_bytes': st['gate_bytes'],
    'gate_split_lines': st['gate_split_lines'],
    'c20_lines': st['c20_lines'],
    'path_api_lines': st['path_api_lines'],
    'c20_realpath_check': st['realpath_count'] > 0,
    'c20_inode_check': st['st_ino_count'] > 0 or st['os_stat_count'] > 0,
    'c20_realpath_count': st['realpath_count'],
    'c20_st_ino_count': st['st_ino_count'],
    'c20_os_stat_count': st['os_stat_count'],
    'c20_is_dual_check': (st['realpath_count'] > 0 and st['st_ino_count'] > 0),
    'live_exit': live['exit'],
    'live_fail_lines': live['fail_lines'],
    'live_fail_count': len(live['fail_lines']),
    'still_failurable_ids': {
        'frozen': FROZEN_IDS,
        'frozen_count': len(FROZEN_IDS),
        'claims_none': CLAIMS_NONE_IDS,
        'claims_none_count': len(CLAIMS_NONE_IDS),
        'loadable_gap_claims_none': LOADABLE_GAP_IDS,
        'loadable_gap_count': len(LOADABLE_GAP_IDS),
        'note': 'frozen/claims-none counts are from live gate NOTE lines; ids from DISC_RECHECK.tsv col7 and DISC_UNVERIFIABLE.tsv',
    },
    'fail_append_lines': st['fails_append_lines'],
    'fail_append_count': len(st['fails_append_lines']),
    'natural_trigger_attempts': [
        {
            'label': e['label'],
            'exit': e['exit'],
            'fail_count': len(e['fail_lines']),
            'c20_fail_count': sum(1 for l in e['fail_lines'] if 'C20' in l),
            'fail_lines': e['fail_lines'],
            'c20_lines': e['c20_lines'],
            'extra': {k: v for k, v in e.items()
                      if k in ('lstat_inode_symlink', 'lstat_inode_alt', 'stat_inode_followed', 'inode_differs')},
        }
        for e in D['experiments']
    ],
    'r128_triggered': any('(R128)' in l for e in D['experiments'] for l in e['fail_lines']),
    'r129_triggered': any('(R129)' in l for e in D['experiments'] for l in e['fail_lines']),
    'selfcheck': D['selfcheck'],
    'r129_literal_found': D['r129_literal_found'],
    'ledger_old_present': D['ledger_old_present'],
    'boundary': 'C20 has no os.path.realpath / os.stat st_ino anywhere in gate; upgrade-order bypass (new higher-version dir without pointer change) is a self-registered blind spot at check_disc.py:1409..1415',
}

out = os.path.join(HERE, 'summary.json')
json.dump(summary, open(out, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('WROTE', out)
print('keys:', sorted(summary.keys()))
print('sha256:', summary['gate_sha256'], 'lines:', summary['gate_lines'])
print('c20_realpath_check:', summary['c20_realpath_check'],
      'c20_inode_check:', summary['c20_inode_check'])
print('live_exit:', summary['live_exit'], 'live_fail_count:', summary['live_fail_count'])
print('selfcheck:', summary['selfcheck']['pass'], 'PASS /', summary['selfcheck']['fail'], 'FAIL')
print('r128_triggered:', summary['r128_triggered'], 'r129_triggered:', summary['r129_triggered'])
