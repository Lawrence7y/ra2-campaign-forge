# S360 R360 Card A Summary

verdict=H2
requested_turns=80 actual_turns=not_machine_recorded

## Hashes and inputs

| input | actual sha256 | expected sha256 | match |
|---|---|---|---|
| symbols | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | True |
| tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | True |
| pe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | True |

symbol_class_count=988; TSV physical rows=1392706 expected=1392706; parse failures=0; PE image base=00400000

## Blitter record

name=Blitter kind=V col_va=007FF4C8 type_descriptor_va=0081EFF8 vtable_va=007E5B88 vfunc_count=5
vfuncs=00499CC0,004C9150,004C9150,004C9150,004C9150

## Exact 40-byte dump vt-16..vt+23

| offset | VA | section | file offset | byte |
|---:|---|---|---|---|
| -16 | 007E5B78 | .rdata | 003E5B78 | 60 |
| -15 | 007E5B79 | .rdata | 003E5B79 | 14 |
| -14 | 007E5B7A | .rdata | 003E5B7A | 49 |
| -13 | 007E5B7B | .rdata | 003E5B7B | 00 |
| -12 | 007E5B7C | .rdata | 003E5B7C | 30 |
| -11 | 007E5B7D | .rdata | 003E5B7D | 14 |
| -10 | 007E5B7E | .rdata | 003E5B7E | 49 |
| -9 | 007E5B7F | .rdata | 003E5B7F | 00 |
| -8 | 007E5B80 | .rdata | 003E5B80 | 90 |
| -7 | 007E5B81 | .rdata | 003E5B81 | 14 |
| -6 | 007E5B82 | .rdata | 003E5B82 | 49 |
| -5 | 007E5B83 | .rdata | 003E5B83 | 00 |
| -4 | 007E5B84 | .rdata | 003E5B84 | C8 |
| -3 | 007E5B85 | .rdata | 003E5B85 | F4 |
| -2 | 007E5B86 | .rdata | 003E5B86 | 7F |
| -1 | 007E5B87 | .rdata | 003E5B87 | 00 |
| +0 | 007E5B88 | .rdata | 003E5B88 | C0 |
| +1 | 007E5B89 | .rdata | 003E5B89 | 9C |
| +2 | 007E5B8A | .rdata | 003E5B8A | 49 |
| +3 | 007E5B8B | .rdata | 003E5B8B | 00 |
| +4 | 007E5B8C | .rdata | 003E5B8C | 50 |
| +5 | 007E5B8D | .rdata | 003E5B8D | 91 |
| +6 | 007E5B8E | .rdata | 003E5B8E | 4C |
| +7 | 007E5B8F | .rdata | 003E5B8F | 00 |
| +8 | 007E5B90 | .rdata | 003E5B90 | 50 |
| +9 | 007E5B91 | .rdata | 003E5B91 | 91 |
| +10 | 007E5B92 | .rdata | 003E5B92 | 4C |
| +11 | 007E5B93 | .rdata | 003E5B93 | 00 |
| +12 | 007E5B94 | .rdata | 003E5B94 | 50 |
| +13 | 007E5B95 | .rdata | 003E5B95 | 91 |
| +14 | 007E5B96 | .rdata | 003E5B96 | 4C |
| +15 | 007E5B97 | .rdata | 003E5B97 | 00 |
| +16 | 007E5B98 | .rdata | 003E5B98 | 50 |
| +17 | 007E5B99 | .rdata | 003E5B99 | 91 |
| +18 | 007E5B9A | .rdata | 003E5B9A | 4C |
| +19 | 007E5B9B | .rdata | 003E5B9B | 00 |
| +20 | 007E5B9C | .rdata | 003E5B9C | F8 |
| +21 | 007E5B9D | .rdata | 003E5B9D | F4 |
| +22 | 007E5B9E | .rdata | 003E5B9E | 7F |
| +23 | 007E5B9F | .rdata | 003E5B9F | 00 |

Hexdump:

007E5B78  60 14 49 00 30 14 49 00 90 14 49 00 C8 F4 7F 00
007E5B88  C0 9C 49 00 50 91 4C 00 50 91 4C 00 50 91 4C 00
007E5B98  50 91 4C 00 F8 F4 7F 00

Dword values:

| offset | VA | value |
|---:|---|---|
| -16 | 007E5B78 | 00491460 |
| -12 | 007E5B7C | 00491430 |
| -8 | 007E5B80 | 00491490 |
| -4 | 007E5B84 | 007FF4C8 |
| +0 | 007E5B88 | 00499CC0 |
| +4 | 007E5B8C | 004C9150 |
| +8 | 007E5B90 | 004C9150 |
| +12 | 007E5B94 | 004C9150 |
| +16 | 007E5B98 | 004C9150 |
| +20 | 007E5B9C | 007FF4F8 |

## Offset match tables

| label | offset | expected | actual | match |
|---|---:|---|---|---|
| col_va | vt-16 | 007FF4C8 | 00491460 | False |
| col_va | vt-12 | 007FF4C8 | 00491430 | False |
| col_va | vt-8 | 007FF4C8 | 00491490 | False |
| col_va | vt-4 | 007FF4C8 | 007FF4C8 | True |
| col_va | vt+0 | 007FF4C8 | 00499CC0 | False |
| col_va | vt+4 | 007FF4C8 | 004C9150 | False |
| type_descriptor_va | vt-16 | 0081EFF8 | 00491460 | False |
| type_descriptor_va | vt-12 | 0081EFF8 | 00491430 | False |
| type_descriptor_va | vt-8 | 0081EFF8 | 00491490 | False |
| type_descriptor_va | vt-4 | 0081EFF8 | 007FF4C8 | False |
| type_descriptor_va | vt+0 | 0081EFF8 | 00499CC0 | False |
| type_descriptor_va | vt+4 | 0081EFF8 | 004C9150 | False |

| vfunc | expected | vt+0 | vt+4 | vt+8 | vt+12 | vt+16 | diagonal match |
|---|---|---|---|---|---|---|---|
| vfunc[0] | 00499CC0 | 00499CC0 | 004C9150 | 004C9150 | 004C9150 | 004C9150 | True |
| vfunc[1] | 004C9150 | 00499CC0 | 004C9150 | 004C9150 | 004C9150 | 004C9150 | True |
| vfunc[2] | 004C9150 | 00499CC0 | 004C9150 | 004C9150 | 004C9150 | 004C9150 | True |
| vfunc[3] | 004C9150 | 00499CC0 | 004C9150 | 004C9150 | 004C9150 | 004C9150 | True |
| vfunc[4] | 004C9150 | 00499CC0 | 004C9150 | 004C9150 | 004C9150 | 004C9150 | True |

funcs_ok=True col_at_minus8=False td_at_minus4=False

## Xrefs

Rule: operand text only, exact hex literal token equality with the target VA. strict=1 means one distinct token and no displacement. vfunc[1]..vfunc[4] share one address so their rows repeat.

seven_target_total=58

| target label | VA | count |
|---|---|---|
| vtable_va-8 | 007E5B80 | 0 |
| vtable_va-4 | 007E5B84 | 0 |
| vtable_va | 007E5B88 | 58 |
| vfunc[0] | 00499CC0 | 0 |
| vfunc[1] | 004C9150 | 0 |
| vfunc[2] | 004C9150 | 0 |
| vfunc[3] | 004C9150 | 0 |
| vfunc[4] | 004C9150 | 0 |
| vtable_va+24_fake | 007E5BA0 | 52 |

### vtable_va-8 target=007E5B80 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vtable_va-4 target=007E5B84 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vtable_va target=007E5B88 count=58

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|
| 499ca9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499cc9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499ce9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499d09 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499d29 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499d49 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499d69 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499f29 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499f49 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499f69 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499f89 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499fa9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499fc9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 499fe9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a009 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a029 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a049 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a069 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a089 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a0a9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a0c9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a0e9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a109 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a129 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a149 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a169 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a189 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a1a9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a1c9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a1e9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a224 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a264 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a2a4 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a2e4 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a324 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a364 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a389 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a3a9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a3c9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a3e9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a409 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a444 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a484 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a4c4 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a504 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a544 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a584 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a5c4 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a604 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a644 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a684 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a6c4 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a704 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 49a744 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 7bc649 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 7bc669 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 7bc689 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |
| 7bc6a9 | c706885b7e00 | mov | dword ptr [esi], 0x7e5b88 | 1 |

### vfunc[0] target=00499CC0 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vfunc[1] target=004C9150 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vfunc[2] target=004C9150 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vfunc[3] target=004C9150 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vfunc[4] target=004C9150 count=0

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|

### vtable_va+24_fake target=007E5BA0 count=52

| addr | bytes | mnemonic | operands | strict |
|---|---|---|---|---|
| 499d89 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499da9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499dc9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499de9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499e09 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499e29 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499e49 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499e69 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499e89 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499ea9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499ec9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499ee9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 499f09 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a769 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a789 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a7a9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a7c9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a7e9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a809 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a829 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a849 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a869 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a889 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a8a9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a8c9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a8e9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a909 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a929 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a949 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a969 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a989 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a9a9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a9c9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49a9e9 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aa24 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aa64 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aaa4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aae4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ab24 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ab64 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aba4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49abe4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ac24 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ac64 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49aca4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ace4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ad24 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ad64 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ada4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ade4 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ae24 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |
| 49ae64 | c706a05b7e00 | mov | dword ptr [esi], 0x7e5ba0 | 1 |

## Controls

fake BlitterFake key present=False (must be absent): True
fake col 0080EDE9 unmatched at all tested offsets: True
fake td 0084E719 unmatched at all tested offsets: True
fake threshold: at least 100 operand xrefs to vt+24=007E5BA0; actual=52; unreachable=True
hashes_ok=True rows_ok=True sections_ok=True record_ok=True fakes_ok=True all_controls_ok=True

## Verdict

VERDICT H2
h1=False h2=True h3=False
