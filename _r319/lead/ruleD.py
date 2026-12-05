#!/usr/bin/env python3
import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r319/lead_ruleD.json'

b = EXE.read_bytes()
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = {}
for sec in pe.sections:
    name = sec.Name.rstrip(b'\0').decode('ascii', 'replace')
    sections[name] = {
        'va': ib + sec.VirtualAddress,
        'raw': sec.PointerToRawData,
        'raw_size': sec.SizeOfRawData,
        'virt_size': sec.Misc if isinstance(sec.Misc, int) else sec.Misc.VirtualSize,
    }
text = sections['.text']
tva, traw, tsize = text['va'], text['raw'], text['raw_size']
code = b[traw:traw + tsize]

imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('ascii', 'replace')
    for imp in entry.imports:
        name = imp.name.decode('ascii', 'replace') if imp.name else 'ordinal' + str(imp.ordinal)
        if imp.address:
            imports[imp.address] = dll + '.' + name

controls = []


def control(name, ok, detail):
    controls.append({'name': name, 'result': 'PASS' if ok else 'FAIL', 'detail': detail})


def raw_refs(opcode, target):
    out = []
    pos = 0
    while True:
        k = code.find(bytes([opcode]), pos)
        if k < 0:
            break
        if k + 5 <= len(code):
            rel = struct.unpack('<i', code[k + 1:k + 5])[0]
            if tva + k + 5 + rel == target:
                out.append({'addr': hex(tva + k), 'bytes': code[k:k + 5].hex()})
        pos = k + 1
    return out


def token_hits(tok):
    pat = struct.pack('<I', tok)
    out = []
    pos = 0
    while True:
        k = code.find(pat, pos)
        if k < 0:
            break
        out.append(hex(tva + k))
        pos = k + 1
    return out


def disasm_window(start, end):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    seg = b[traw + start - tva:traw + end - tva]
    return [{'addr': hex(i.address), 'bytes': i.bytes.hex(), 'text': i.mnemonic + ' ' + i.op_str}
            for i in md.disasm(seg, start)]


getset = disasm_window(0x7cf762, 0x7cf77f)
subarena = disasm_window(0x7cfeea, 0x7cff75)
size_tokens = token_hits(0x87c584)
e8_threshold_get = raw_refs(0xe8, 0x7cf762)
e9_threshold_get = raw_refs(0xe9, 0x7cf762)
e8_threshold_set = raw_refs(0xe8, 0x7cf768)
e9_threshold_set = raw_refs(0xe9, 0x7cf768)
e8_known_helper = raw_refs(0xe8, 0x7cfe1c)
sub_e8 = raw_refs(0xe8, 0x7cfecd)

control('sha256 anchor', hashlib.sha256(b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(b).hexdigest())
control('text anchor', tva == 0x401000 and traw == 0x1000, str(text))
control('iat VirtualAlloc', imports.get(0x7e1294) == 'KERNEL32.dll.VirtualAlloc', imports.get(0x7e1294))
control('size token count', len(size_tokens) == 5, str(size_tokens))
control('fake token 0x87c585', len(token_hits(0x87c585)) == 0, str(token_hits(0x87c585)))
control('getter bytes', getset[0]['bytes'] == 'a184c58700', getset[0]['bytes'])
control('setter bytes', any(x['bytes'] == 'a384c58700' for x in getset), 'ok')
control('known E8 caller', e8_known_helper == [{'addr': '0x7cfbdf', 'bytes': 'e838020000'}], str(e8_known_helper))
control('subarena E8 caller', sub_e8 == [{'addr': '0x7cfbee', 'bytes': 'e8da020000'}], str(sub_e8))
control('getter no direct E8', len(e8_threshold_get) == 0, str(e8_threshold_get))
control('setter no direct E8', len(e8_threshold_set) == 0, str(e8_threshold_set))
control('getter no direct E9', len(e9_threshold_get) == 0, str(e9_threshold_get))
control('setter no direct E9', len(e9_threshold_set) == 0, str(e9_threshold_set))
control('threshold cmp 0x3f8', any('cmp eax, 0x3f8' in x['text'] for x in getset), 'ok')
control('subarena 0x3f push', any(x['bytes'] == '6a3f' for x in subarena), 'ok')
control('subarena 0x204 imul', any(x['bytes'] == '69c004020000' for x in subarena), 'ok')
control('subarena 0x144 lea', any(x['bytes'] == '8d843044010000' for x in subarena), 'ok')
control('subarena 0x7000 lea', any(x['bytes'] == '8d9700700000' for x in subarena), 'ok')
control('subarena row 0x1000 add', any(x['bytes'] == '0500100000' for x in subarena), 'ok')
control('subarena 0xff0 stores', sum(1 for x in subarena if x['bytes'].startswith('c7')) >= 2, 'ok')

result = {
    'sha256': hashlib.sha256(b).hexdigest(),
    'sections': sections,
    'imports': {hex(k): v for k, v in imports.items() if k in (0x7e1278, 0x7e127c, 0x7e1294, 0x7e12a4)},
    'size_tokens': size_tokens,
    'e8_threshold_get': e8_threshold_get,
    'e9_threshold_get': e9_threshold_get,
    'e8_threshold_set': e8_threshold_set,
    'e9_threshold_set': e9_threshold_set,
    'e8_known_helper': e8_known_helper,
    'sub_e8': sub_e8,
    'getset': getset,
    'subarena': subarena,
    'controls': controls,
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
