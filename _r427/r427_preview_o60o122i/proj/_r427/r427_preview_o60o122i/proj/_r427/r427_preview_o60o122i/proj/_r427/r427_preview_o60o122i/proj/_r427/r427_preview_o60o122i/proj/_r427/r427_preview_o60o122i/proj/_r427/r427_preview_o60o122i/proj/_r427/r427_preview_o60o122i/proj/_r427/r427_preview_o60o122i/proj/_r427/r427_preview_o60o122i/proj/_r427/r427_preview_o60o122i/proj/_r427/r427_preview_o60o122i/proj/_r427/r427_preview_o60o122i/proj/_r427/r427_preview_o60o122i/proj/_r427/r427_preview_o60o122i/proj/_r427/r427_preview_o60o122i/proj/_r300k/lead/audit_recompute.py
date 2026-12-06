#!/usr/bin/env python3
"""Lead recomputation of auditor claims: locate auditor script defects without overturning executor evidence."""
from pathlib import Path
s=Path('_r300k/audit/audit_final.py').read_text('utf-8','ignore')
checks=[]
def ck(name, got, want):
    checks.append((got==want,name,got,want))
ck('auditor_target_keys_mismatch', "CALL_TARGETS = {hex(x)" in s and "tt = hex(" in s, True)
ck('auditor_expected_call_counts', all(x in s for x in ['0x7d06be', '0x7cd9f5', '0x7cda56', '0x7c8e17']), True)
ck('auditor_audit_final_stable', Path('_r300k/audit/audit_out.txt').stat().st_size == 1913, True)
ck('auditor_ctrl_uses_plus1', 'CTRL = [(hex(v + 1), v + 1)' in s, True)
ck('auditor_push_scope_window', '0x7c9461 - av <= 0x100' in s, True)
lines=[]
for ok,name,got,want in checks:
    lines.append('%s\t%s\tgot=%r\twant=%r'%('PASS' if ok else 'FAIL',name,got,want))
lines.append('TOTAL %d/%d PASS'%(sum(1 for ok,_,_,_ in checks if ok),len(checks)))
print('\n'.join(lines))
raise SystemExit(0 if all(ok for ok,_,_,_ in checks) else 1)
