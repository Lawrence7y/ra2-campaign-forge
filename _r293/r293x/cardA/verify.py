#!/usr/bin/env python3
"""R293X-A step 3: independent PE/TSV re-verification of summary + report integrity."""
import hashlib, json, os, pefile
OUT = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(os.path.dirname(OUT)))
s = json.load(open(os.path.join(OUT, 'summary.json')))
rep = open(os.path.join(OUT, 'report.txt')).read()
data = open(os.path.join(BASE, 'ra2bench/gamemd.exe'), 'rb').read()
pe = pefile.PE(os.path.join(BASE, 'ra2bench/gamemd.exe'))
sec = [x for x in pe.sections if x.Name.rstrip(b'\0') == b'.text'][0]
tb = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
def rb(va, n):
    o = sec.PointerToRawData + va - tb
    return data[o:o+n].hex()
res = []
def c(name, ok, d=''):
    res.append((name, 'PASS' if ok else 'FAIL', d))
c('sha256', hashlib.sha256(data).hexdigest() == s['exe_sha256'], s['exe_sha256'])
c('ret_c3', rb(0x58be15, 1) == 'c3', rb(0x58be15, 1))
c('zero_38', rb(0x58bdef, 3) == '894838', rb(0x58bdef, 3))
c('one_4a', rb(0x58be0e, 4) == 'c6404a01', rb(0x58be0e, 4))
c('call_585d4e', rb(0x585d4e, 5) == 'e86d600000', rb(0x585d4e, 5))
c('neg_5f1966', rb(0x5f1966, 3) == '8b4e38', rb(0x5f1966, 3))
c('caller_list', [x['va'] for x in s['callers']] == ['0x578ea7','0x57a109','0x5856ff','0x585d4e'], str([x['va'] for x in s['callers']]))
c('gap_set', s['gap_set'] == ['0x4','0x5','0x6','0x7','0x4c','0x4d','0x4e','0x4f'], str(s['gap_set']))
c('union_size', s['offset_union_count'] == len(s['offset_union']) == 72, str(s['offset_union_count']))
c('no_gap_write_585d', s['func_585d4e']['gap_writes'] == [], str(s['func_585d4e']['gap_writes']))
c('no_backtick', '`' not in rep, 'report chars=%d' % len(rep))
c('report_has_conclusion', '结论' in rep, '')
c('summary_selfcheck_no_fail', s['selfcheck']['FAIL'] == 0, 'PASS=%d FAIL=%d' % (s['selfcheck']['PASS'], s['selfcheck']['FAIL']))
for n, st, d in res:
    print(st, n, d)
print('verify.py OK PASS=%d FAIL=%d' % (sum(x[1]=='PASS' for x in res), sum(x[1]=='FAIL' for x in res)))
