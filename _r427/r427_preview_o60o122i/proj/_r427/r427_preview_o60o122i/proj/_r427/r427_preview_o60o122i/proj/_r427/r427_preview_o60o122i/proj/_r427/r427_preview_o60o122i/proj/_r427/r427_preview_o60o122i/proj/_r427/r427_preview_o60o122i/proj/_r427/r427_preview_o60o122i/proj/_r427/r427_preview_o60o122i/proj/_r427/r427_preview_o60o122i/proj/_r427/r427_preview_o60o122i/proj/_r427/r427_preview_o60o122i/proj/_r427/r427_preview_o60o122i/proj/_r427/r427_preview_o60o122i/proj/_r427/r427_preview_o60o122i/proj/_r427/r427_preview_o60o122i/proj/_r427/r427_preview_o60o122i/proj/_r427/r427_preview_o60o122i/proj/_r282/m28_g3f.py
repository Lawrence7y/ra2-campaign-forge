import re, hashlib, importlib.util, sys, io, contextlib
ft=open('_r160/facts_floors.py',encoding='utf-8').read()
def block(name, t=ft):
    m=re.search(r'^%s = \{\n(.*?)\n\}'%name, t, re.S|re.M)
    return m.group(1) if m else None
e=block('EVID')
if e is None:
    print('EVID block not found by gate_runner regex'); raise SystemExit
def canon_e_gr(t):
    out=[]
    for line in t.split('\n'):
        s=line.strip()
        if not s.startswith("'"): continue
        out.append('    '+s)
    return '\n'.join(out)
gr=canon_e_gr(e)
spec=importlib.util.spec_from_file_location('ffmod','_r160/facts_floors.py')
sys.argv=['x','--ignore-pin']
m=importlib.util.module_from_spec(spec)
buf=io.StringIO()
try:
    with contextlib.redirect_stdout(buf):
        spec.loader.exec_module(m)
except SystemExit as ex:
    print('module exited', ex.code)
ff=m.canon_e(m.EVID)
print('gate_runner lines', len(gr.split('\n')))
print('facts lines', len(ff.split('\n')))
print('equal', gr==ff)
a=gr.split('\n'); b=ff.split('\n')
for i in range(max(len(a),len(b))):
    x=a[i] if i<len(a) else '<none>'
    y=b[i] if i<len(b) else '<none>'
    if x!=y:
        print('first diff at line',i)
        print('GR:',repr(x[:160]))
        print('FF:',repr(y[:160]))
        break
