import io
import os
import hashlib

ROOT = '/home/t628/projects/ra2-campaign-forge'
TARGETS = {
    'R14': (os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'),
            '2b7f502825341bb0888d6bc4f93a2f2cd1cc1d0d52756dfb96131622096358c3', 1081),
    'LOCK': (os.path.join(ROOT, 'lead/LEAD_LOCK'),
             '0ee8ac060d812c978f82b35c4f661a5c17708caf9bbf9432bf88e25b912193e8', 137),
    'LED': (os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
            '1665a7a9ff9bde7c2b1ccf6f928459fc1726e78b99a660e0f27cbec078966532', 337),
    'BRD': (os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md'),
            'f126b68d89769055123c20f0569b9cf5f81ad2404aff81a9344465fe3e753c28', 0),
}


def append(key, text):
    p, sha, cr = TARGETS[key]
    d = open(p, 'rb').read()
    cur = hashlib.sha256(d).hexdigest()
    assert cur == sha, '%s sha mismatch %s != %s' % (key, cur[:16], sha[:16])
    assert d.count(b'\r') == cr, '%s CR %d != %d' % (key, d.count(b'\r'), cr)
    body = d + text.encode('utf-8')
    open(p, 'wb').write(body)
    back = open(p, 'rb').read()
    assert back.startswith(d), '%s prefix changed' % key
    assert hashlib.sha256(back[:len(d)]).hexdigest() == sha, '%s old bytes changed' % key
    assert back.count(b'\r') == cr, '%s CR changed to %d' % (key, back.count(b'\r'))
    print('%-5s bytes %d -> %d (+%d) CR=%d new_sha=%s'
          % (key, len(d), len(back), len(back) - len(d), back.count(b'\r'),
             hashlib.sha256(back).hexdigest()[:16]))
    TARGETS[key] = (p, hashlib.sha256(back).hexdigest(), cr)
    return len(d), len(back)
