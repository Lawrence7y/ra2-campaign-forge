===== R295A STATIC EVIDENCE =====
elapsed_at_start=0 exe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
image_base=0x400000 sections=5 corpus_insns=1392706

--- 1. HOST BOUNDARY ---
host_start=0052c9c4 host_end=0052cb4c insn_count=101
last_ret_addr=0052cb4c last_ret_bytes=c3 mnemonic=ret
prologue_esp_sub_in_body=[]  epilogue_add_esp=[(5425990, '81c4302f0000', 'esp, 0x2f30')]
call_site_addr=0x52caf6 tsv_bytes=e8e5b10a00 pe_bytes=e8e5b10a00 match=True
call_site_row=(5425910, 'e8e5b10a00', 'call', '0x5d7ce0')

--- 2. PUSH IMM32 / STRINGS ---
push 0052c9e6 bytes=6880718800 va=00887180 cstr=None
push 0052cad7 bytes=68085d8200 va=00825d08 cstr='Init Commands\n'
push 0052cae9 bytes=68f05c8200 va=00825cf0 cstr='Game Init Completed.\n'
required 0x825cf0: [{'addr': '0052cae9', 'bytes': '68f05c8200', 'va': '00825cf0', 'cstr': 'Game Init Completed.\n'}]
required 0x825d08: [{'addr': '0052cad7', 'bytes': '68085d8200', 'va': '00825d08', 'cstr': 'Init Commands\n'}]

--- 3. DIRECT INBOUND EDGES ---
target=0052c9c4 count=0 sources=[]
target=0052caf6 count=0 sources=[]
target=005d7ce0 count=1 sources=['0052caf6']
5d7ce0_unique=True

--- 4. GLOBAL WRITES & MODE LOOP ---
global_abs_write_count=7 distinct_vas=7
  0x822724 n=1 at=['0052ca76'] src=['edi']
  0xa8b548 n=1 at=['0052ca7c'] src=['edx']
  0xa8d108 n=1 at=['0052cac8'] src=['eax']
  0xa8d10c n=1 at=['0052cacd'] src=['eax']
  0xa8d57c n=1 at=['0052ca82'] src=['ebx']
  0xa8d580 n=1 at=['0052ca88'] src=['ebx']
  0xa8d588 n=1 at=['0052ca8e'] src=['ebx']
mode_array_writes=3 mode_vas=['0xa8d57c', '0xa8d580', '0xa8d588']
mode_loop={"start": "0052ca99", "end": "0052cab6", "increment_addr": "0052cab8", "increment": "0x70", "base": "00a8d228", "bound": "00a8d5a8", "iterations": 8, "branch": "jl 0x52ca99 @ 0x52cac1"}
call_4068e0_count=2 sites=[('0052cadc', 'e8ff9dedff'), ('0052caee', 'e8ed9dedff')]
call_4068e0_args=[{"call": "0052cadc", "arg_va": "00825d08", "arg_text": "Init Commands\n"}, {"call": "0052caee", "arg_va": "00825cf0", "arg_text": "Game Init Completed.\n"}]

--- 5. CONTROLS ---
POS {"entry": "0052c9c4", "start": "0052c9c4", "end": "0052cb4c", "insns": 101, "callers": [], "strings": [{"addr": "0052cad7", "bytes": "68085d8200", "va": "00825d08", "text": "Init Commands\n"}, {"addr": "0052cae9", "bytes": "68f05c8200", "va": "00825cf0", "text": "Game Init Completed.\n"}], "kind": "positive", "pass": true}
POS {"entry": "0052bb02", "start": "0052bb02", "end": "0052bb94", "insns": 40, "callers": [], "strings": [{"addr": "0052bb02", "bytes": "682c618200", "va": "0082612c", "text": "Bootstrap....."}, {"addr": "0052bb6d", "bytes": "6800618200", "va": "00826100", "text": "Failed to initialize bootstrap mixfiles!\n"}, {"addr": "0052bb7a", "bytes": "68e4608200", "va": "008260e4", "text": " ..Failed to bootstrap!\n"}], "kind": "positive", "pass": true}
POS {"entry": "0052c2c2", "start": "0052c2c2", "end": "0052c409", "insns": 82, "callers": [], "strings": [{"addr": "0052c2c8", "bytes": "686c608200", "va": "0082606c", "text": "GRFXTXT.SHP"}, {"addr": "0052c33a", "bytes": "6858608200", "va": "00826058", "text": "Init Mouse\n"}, {"addr": "0052c39e", "bytes": "6840608200", "va": "00826040", "text": "Init CDROM\n"}, {"addr": "0052c3bb", "bytes": "6824608200", "va": "00826024", "text": "Calling Force_CD_Available\n"}, {"addr": "0052c3e0", "bytes": "6800608200", "va": "00826000", "text": "Failed to find disk (user cancel)!\n"}, {"addr": "0052c3ed", "bytes": "68dc5f8200", "va": "00825fdc", "text": "Failed to initialize CDROM access!\n"}], "kind": "positive", "pass": true}
POS {"entry": "004793bf", "start": "004793bf", "end": "00479486", "insns": 61, "callers": [], "strings": [{"addr": "004793ca", "bytes": "68fcc28100", "va": "0081c2fc", "text": "     Initialized %s\n"}, {"addr": "004793da", "bytes": "68ecc28100", "va": "0081c2ec", "text": "MAPSMD%02d.MIX"}, {"addr": "004793f1", "bytes": "68d4c28100", "va": "0081c2d4", "text": "     Initializing %s\n"}, {"addr": "0047942c", "bytes": "68c4c28100", "va": "0081c2c4", "text": "MAPS%02d.MIX"}, {"addr": "0047943c", "bytes": "68d4c28100", "va": "0081c2d4", "text": "     Initializing %s\n"}, {"addr": "0047946e", "bytes": "68b4c28100", "va": "0081c2b4", "text": "     FAILED!\n"}], "kind": "positive", "pass": true, "init_strings": [["004793ca", "0081c2fc", "     Initialized %s\n"], ["004793f1", "0081c2d4", "     Initializing %s\n"]]}
NEG {"kind": "negative", "entry": "00556090", "start": "00556090", "end": "005564fc", "insns": 340, "callers": ["00556067"], "strings": [], "game_init_strings": [], "pass_": true}
NEG {"kind": "negative", "entry": "00414290", "start": "00414290", "end": "004142d7", "insns": 32, "callers": ["0041c645", "0041c678"], "strings": [], "game_init_strings": [], "pass_": true}

--- 6. VERDICT ---
game_init_strings=['Game Init Completed.\n']
h2_conditions={"game_init_string": true, "zero_direct_inbound": true, "init_phase_call_pair": true}
VERDICT=H2
H1_EXCLUDED_EVIDENCE: host has zero static inbound edges (0), prints Game Init Completed (['Game Init Completed.\n']), and 0x5d7ce0 has exactly one static caller (0x52caf6) -- not a shared registration entry point.

===== ELAPSED 14.412s =====
DONE
