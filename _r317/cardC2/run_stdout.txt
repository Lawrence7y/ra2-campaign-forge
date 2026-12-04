R317C2 STATIC INSTALLER EVIDENCE
invocation: python3 /home/t628/projects/ra2-campaign-forge/_r317/cardC2/evidence.py
target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe

ENVIRONMENT
python: 3.13.5
capstone: 5.0.7
pefile: 2024.8.26
platform: linux

ANCHORS
image_base: 0x400000
known_write_file_offset: 0x3d06d2
known_write_va: 0x7d06d2
setter_file_offset: 0x3d06be
setter_va: 0x7d06be
slot_minus_4_va: 0xb782c4
slot_va: 0xb782c8
text_end: 0x7e038d
text_file_offset: 0x1000
text_raw_size: 0x3e0000
text_rva: 0x1000
text_va: 0x401000
text_virtual_size: 0x3df38d
thunk_file_offset: 0x3d06e8
thunk_va: 0x7d06e8

HASHES
file_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
text_virtual_sha256: bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e

CENSUS
text_instructions_scanned: 1392592
token,value,operand_rows,raw_le_pattern_hits
setter,0x7d06be,0,0
slot,0xb782c8,4,4
slot_minus_4,0xb782c4,3,3
thunk,0x7d06e8,3,0
fake_setter,0x7d06bf,0,0
fake_slot,0xb782c9,0,0
fake_thunk,0x7d06e9,0,0
wrong_address,0x7d06bd,0,0

TOKEN_ROWS
row 1 token=slot_minus_4 value=0xb782c4 class=data_ref
  hit address=0x7c9430 bytes=ff35c482b700 mnemonic=push operands=dword ptr [0xb782c4]
  before:
    address=0x7c9428 bytes=ff157c127e00 mnemonic=call operands=dword ptr [0x7e127c]
    address=0x7c942e bytes=5e mnemonic=pop operands=esi
    address=0x7c942f bytes=c3 mnemonic=ret operands=
  after:
    address=0x7c9436 bytes=ff742408 mnemonic=push operands=dword ptr [esp + 8]
    address=0x7c943a bytes=e803000000 mnemonic=call operands=0x7c9442
    address=0x7c943f bytes=59 mnemonic=pop operands=ecx
row 2 token=thunk value=0x7d06e8 class=call
  hit address=0x7c9461 bytes=e882720000 mnemonic=call operands=0x7d06e8
  before:
    address=0x7c9457 bytes=39442408 mnemonic=cmp operands=dword ptr [esp + 8], eax
    address=0x7c945b bytes=7410 mnemonic=je operands=0x7c946d
    address=0x7c945d bytes=ff742404 mnemonic=push operands=dword ptr [esp + 4]
  after:
    address=0x7c9466 bytes=85c0 mnemonic=test operands=eax, eax
    address=0x7c9468 bytes=59 mnemonic=pop operands=ecx
    address=0x7c9469 bytes=75de mnemonic=jne operands=0x7c9449
row 3 token=slot value=0xb782c8 class=data_ref
  hit address=0x7d06ca bytes=8b35c882b700 mnemonic=mov operands=esi, dword ptr [0xb782c8]
  before:
    address=0x7d06bf bytes=6a09 mnemonic=push operands=9
    address=0x7d06c1 bytes=e82fd3ffff mnemonic=call operands=0x7cd9f5
    address=0x7d06c6 bytes=8b44240c mnemonic=mov operands=eax, dword ptr [esp + 0xc]
  after:
    address=0x7d06d0 bytes=6a09 mnemonic=push operands=9
    address=0x7d06d2 bytes=a3c882b700 mnemonic=mov operands=dword ptr [0xb782c8], eax
    address=0x7d06d7 bytes=e87ad3ffff mnemonic=call operands=0x7cda56
row 4 token=slot value=0xb782c8 class=data_ref
  hit address=0x7d06d2 bytes=a3c882b700 mnemonic=mov operands=dword ptr [0xb782c8], eax
  before:
    address=0x7d06c6 bytes=8b44240c mnemonic=mov operands=eax, dword ptr [esp + 0xc]
    address=0x7d06ca bytes=8b35c882b700 mnemonic=mov operands=esi, dword ptr [0xb782c8]
    address=0x7d06d0 bytes=6a09 mnemonic=push operands=9
  after:
    address=0x7d06d7 bytes=e87ad3ffff mnemonic=call operands=0x7cda56
    address=0x7d06dc bytes=59 mnemonic=pop operands=ecx
    address=0x7d06dd bytes=8bc6 mnemonic=mov operands=eax, esi
row 5 token=slot value=0xb782c8 class=data_ref
  hit address=0x7d06e2 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
  before:
    address=0x7d06df bytes=59 mnemonic=pop operands=ecx
    address=0x7d06e0 bytes=5e mnemonic=pop operands=esi
    address=0x7d06e1 bytes=c3 mnemonic=ret operands=
  after:
    address=0x7d06e7 bytes=c3 mnemonic=ret operands=
    address=0x7d06e8 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
    address=0x7d06ed bytes=85c0 mnemonic=test operands=eax, eax
row 6 token=slot value=0xb782c8 class=data_ref
  hit address=0x7d06e8 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
  before:
    address=0x7d06e1 bytes=c3 mnemonic=ret operands=
    address=0x7d06e2 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
    address=0x7d06e7 bytes=c3 mnemonic=ret operands=
  after:
    address=0x7d06ed bytes=85c0 mnemonic=test operands=eax, eax
    address=0x7d06ef bytes=740f mnemonic=je operands=0x7d0700
    address=0x7d06f1 bytes=ff742404 mnemonic=push operands=dword ptr [esp + 4]
row 7 token=slot_minus_4 value=0xb782c4 class=data_ref
  hit address=0x7d1059 bytes=833dc482b70000 mnemonic=cmp operands=dword ptr [0xb782c4], 0
  before:
    address=0x7d1053 bytes=8bf8 mnemonic=mov operands=edi, eax
    address=0x7d1055 bytes=85ff mnemonic=test operands=edi, edi
    address=0x7d1057 bytes=751d mnemonic=jne operands=0x7d1076
  after:
    address=0x7d1060 bytes=7414 mnemonic=je operands=0x7d1076
    address=0x7d1062 bytes=56 mnemonic=push operands=esi
    address=0x7d1063 bytes=e880f6ffff mnemonic=call operands=0x7d06e8
row 8 token=thunk value=0x7d06e8 class=call
  hit address=0x7d1063 bytes=e880f6ffff mnemonic=call operands=0x7d06e8
  before:
    address=0x7d1059 bytes=833dc482b70000 mnemonic=cmp operands=dword ptr [0xb782c4], 0
    address=0x7d1060 bytes=7414 mnemonic=je operands=0x7d1076
    address=0x7d1062 bytes=56 mnemonic=push operands=esi
  after:
    address=0x7d1068 bytes=85c0 mnemonic=test operands=eax, eax
    address=0x7d106a bytes=59 mnemonic=pop operands=ecx
    address=0x7d106b bytes=0f8504ffffff mnemonic=jne operands=0x7d0f75
row 9 token=slot_minus_4 value=0xb782c4 class=data_ref
  hit address=0x7d33d5 bytes=833dc482b70000 mnemonic=cmp operands=dword ptr [0xb782c4], 0
  before:
    address=0x7d33cf bytes=8bf8 mnemonic=mov operands=edi, eax
    address=0x7d33d1 bytes=85ff mnemonic=test operands=edi, edi
    address=0x7d33d3 bytes=7522 mnemonic=jne operands=0x7d33f7
  after:
    address=0x7d33dc bytes=7419 mnemonic=je operands=0x7d33f7
    address=0x7d33de bytes=56 mnemonic=push operands=esi
    address=0x7d33df bytes=e804d3ffff mnemonic=call operands=0x7d06e8
row 10 token=thunk value=0x7d06e8 class=call
  hit address=0x7d33df bytes=e804d3ffff mnemonic=call operands=0x7d06e8
  before:
    address=0x7d33d5 bytes=833dc482b70000 mnemonic=cmp operands=dword ptr [0xb782c4], 0
    address=0x7d33dc bytes=7419 mnemonic=je operands=0x7d33f7
    address=0x7d33de bytes=56 mnemonic=push operands=esi
  after:
    address=0x7d33e4 bytes=85c0 mnemonic=test operands=eax, eax
    address=0x7d33e6 bytes=59 mnemonic=pop operands=ecx
    address=0x7d33e7 bytes=7414 mnemonic=je operands=0x7d33fd

BODIES
setter start=0x7d06be end=0x7d06e2 count=13 bytes=566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3
  address=0x7d06be bytes=56 mnemonic=push operands=esi
  address=0x7d06bf bytes=6a09 mnemonic=push operands=9
  address=0x7d06c1 bytes=e82fd3ffff mnemonic=call operands=0x7cd9f5
  address=0x7d06c6 bytes=8b44240c mnemonic=mov operands=eax, dword ptr [esp + 0xc]
  address=0x7d06ca bytes=8b35c882b700 mnemonic=mov operands=esi, dword ptr [0xb782c8]
  address=0x7d06d0 bytes=6a09 mnemonic=push operands=9
  address=0x7d06d2 bytes=a3c882b700 mnemonic=mov operands=dword ptr [0xb782c8], eax
  address=0x7d06d7 bytes=e87ad3ffff mnemonic=call operands=0x7cda56
  address=0x7d06dc bytes=59 mnemonic=pop operands=ecx
  address=0x7d06dd bytes=8bc6 mnemonic=mov operands=eax, esi
  address=0x7d06df bytes=59 mnemonic=pop operands=ecx
  address=0x7d06e0 bytes=5e mnemonic=pop operands=esi
  address=0x7d06e1 bytes=c3 mnemonic=ret operands=
thunk start=0x7d06e8 end=0x7d0700 count=11 bytes=a1c882b70085c0740fff742404ffd085c05974046a0158c3
  address=0x7d06e8 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
  address=0x7d06ed bytes=85c0 mnemonic=test operands=eax, eax
  address=0x7d06ef bytes=740f mnemonic=je operands=0x7d0700
  address=0x7d06f1 bytes=ff742404 mnemonic=push operands=dword ptr [esp + 4]
  address=0x7d06f5 bytes=ffd0 mnemonic=call operands=eax
  address=0x7d06f7 bytes=85c0 mnemonic=test operands=eax, eax
  address=0x7d06f9 bytes=59 mnemonic=pop operands=ecx
  address=0x7d06fa bytes=7404 mnemonic=je operands=0x7d0700
  address=0x7d06fc bytes=6a01 mnemonic=push operands=1
  address=0x7d06fe bytes=58 mnemonic=pop operands=eax
  address=0x7d06ff bytes=c3 mnemonic=ret operands=

CALL_EDGES
calls_to_setter count=0
calls_to_thunk count=3
  address=0x7c9461 bytes=e882720000 mnemonic=call operands=0x7d06e8
  before=0x7c9457 39442408 cmp; 0x7c945b 7410 je; 0x7c945d ff742404 push
  address=0x7d1063 bytes=e880f6ffff mnemonic=call operands=0x7d06e8
  before=0x7d1059 833dc482b70000 cmp; 0x7d1060 7414 je; 0x7d1062 56 push
  address=0x7d33df bytes=e804d3ffff mnemonic=call operands=0x7d06e8
  before=0x7d33d5 833dc482b70000 cmp; 0x7d33dc 7419 je; 0x7d33de 56 push
indirect_calls_via_slot count=0
thunk_materializations count=0
setter_or_slot_materializations count=4
  address=0x7d06ca bytes=8b35c882b700 mnemonic=mov operands=esi, dword ptr [0xb782c8]
  address=0x7d06d2 bytes=a3c882b700 mnemonic=mov operands=dword ptr [0xb782c8], eax
  address=0x7d06e2 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]
  address=0x7d06e8 bytes=a1c882b700 mnemonic=mov operands=eax, dword ptr [0xb782c8]

ARGUMENT_ANALYSIS
direct_setter_calls: 0
push_register_immediately_before_setter:
  none
register_loaded_with_thunk_before_setter:
  none
setter_body_contains_thunk_address: False
setter_body_reads_stack_argument: True
setter_body_writes_slot: True
setter_or_slot_materialized_into_register_before_setter:
  none
setter_store_uses_code_immediate: False
setter_store_uses_memory_source: False
source_classification: caller-provided stack argument

CONTROLS
negative_fake_setter: {"actual_operand_rows": 0, "expected_operand_rows": 0, "pass": true, "raw_le_pattern_hits_informational": 0}
negative_fake_slot: {"actual_operand_rows": 0, "expected_operand_rows": 0, "pass": true, "raw_le_pattern_hits_informational": 0}
negative_fake_thunk: {"actual_operand_rows": 0, "expected_operand_rows": 0, "pass": true, "raw_le_pattern_hits_informational": 0}
negative_wrong_address: {"actual_operand_rows": 0, "expected_operand_rows": 0, "pass": true, "raw_le_pattern_hits_informational": 0}
positive_known_write: {"actual_bytes": "a3c882b700", "actual_text_pattern_count": 1, "address": "0x7d06d2", "expected_bytes": "a3c882b700", "expected_text_pattern_count": 1, "pass": true}
positive_thunk_calls: {"actual_count": 3, "expected_count": 3, "pass": true}

ANSWER
indirect_slot_call_count: 0
reason: No static call or lea materializes the setter, slot, or thunk into a register immediately before a setter call; the setter body stores a caller-provided stack argument into the slot.
register_loaded_with_thunk_before_setter_count: 0
setter_argument_source: caller-provided stack argument
setter_body_contains_thunk_address: False
setter_direct_calls: 0
setter_or_slot_materialized_into_register_before_setter_count: 0
statically_identifiable_installer: False
thunk_direct_calls: 3
