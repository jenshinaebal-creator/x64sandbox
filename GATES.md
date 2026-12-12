# Gates: 32-bit PE image support

OWNS: src/pe/**, src/cpu/**, src/runtime/**, src/gui/**, samples32/**, scripts/**, CMakeLists.txt, README.md

Scope: parse, map, and execute PE32 (i386) Windows images alongside the existing PE32+ path, with 32-bit TEB/PEB, stack calling conventions, and API stubs.

- [x] G1: PE32 image maps at a 32-bit base and reaches its entry point
  CHECK: ./build/x64sandbox --headless samples32/hello32.exe
  EXPECT: image base 0x400000
  EVIDENCE: automatic-evidence=v1; definition-sha256=c85e5c88e0b67d92d0c34a71333f2ef64b1765e8266075ad50bf4221aa818d3d; exit=0; EXPECT=matched; output-sha256=a0d6250cdcba4417753b527044956c269f413ea4f099dbd6e3ee8aaa9d288b76; output-bytes=3571; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G2: 32-bit MessageBox + file-drop sample completes with exit 7
  CHECK: ./build/x64sandbox --headless samples32/hello32.exe
  EXPECT: finished=1 faulted=0 exit=7
  EVIDENCE: automatic-evidence=v1; definition-sha256=659d2e61a508f6658b3fdab4163a79428cd21fc373e9eff695551aad50efcf39; exit=0; EXPECT=matched; output-sha256=a0d6250cdcba4417753b527044956c269f413ea4f099dbd6e3ee8aaa9d288b76; output-bytes=3571; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G3: 32-bit arithmetic/string sample completes with exit 15
  CHECK: ./build/x64sandbox --headless samples32/arith32.exe
  EXPECT: finished=1 faulted=0 exit=15
  EVIDENCE: automatic-evidence=v1; definition-sha256=6814c23665416cfb78936a1101419e890c5eb7b9ab648d592b41d6cfeed17a27; exit=0; EXPECT=matched; output-sha256=512200a9b27c7e9409792e57436e16723f56099963e0fcd5758fa102e92fb3aa; output-bytes=3823; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G4: 32-bit thread creation and wait completes with exit 42
  CHECK: ./build/x64sandbox --headless samples32/threads32.exe
  EXPECT: finished=1 faulted=0 exit=42
  EVIDENCE: automatic-evidence=v1; definition-sha256=d8177252f9053bcb78656f7fa33be3a0838bbaac3d3e5ee832ea885ef3d2754a; exit=0; EXPECT=matched; output-sha256=e3ae92b47e73b0ea85f3230af3325c31b4fd19b0db97714af611292261df6528; output-bytes=3454; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G5: 32-bit SSE/x87 arithmetic sample completes with exit 202
  CHECK: ./build/x64sandbox --headless samples32/sse32.exe
  EXPECT: finished=1 faulted=0 exit=202
  EVIDENCE: automatic-evidence=v1; definition-sha256=98ef70d86f9de63c34c2ae6a437f63ce1f198208ba0a648b519c120cd0e0dd8d; exit=0; EXPECT=matched; output-sha256=875fbb8f46b9cfa17dbd3129fa50a74b0e13f8a5246af2e39129f8812fadf34e; output-bytes=3061; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G6: existing PE32+ sample suite still returns its expected exit codes
  CHECK: bash scripts/check-regression.sh
  EXPECT: REGRESSION_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=a4d848e1a524fbb6d09c2b9601560e1e1ba59f12b9450b012ce757468968b840; exit=0; EXPECT=matched; output-sha256=09d38179fd38ff9f178808d341a99031f8250004e90e36b0e03b2ebb9c556055; output-bytes=14; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G7: project builds with no compiler warnings
  CHECK: bash scripts/check-build.sh
  EXPECT: BUILD_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=266391bf1186e95bea2c2f589f48c16e0d5e52674ae88b1a23067c4005372ca5; exit=0; EXPECT=matched; output-sha256=f1442cb880a74e4b1de1d178c5fd94b9f63149191c757d5cd429d653fead95f7; output-bytes=9; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G8: 32-bit TEB/PEB surface reads back the mapped image and zero debug flags
  CHECK: ./build/x64sandbox --headless samples32/peb32.exe
  EXPECT: finished=1 faulted=0 exit=0
  EVIDENCE: automatic-evidence=v1; definition-sha256=70bb226a966603abfa726af02e167763a470708207cf4fb16a9aa704adec8792; exit=0; EXPECT=matched; output-sha256=6d1334fc698236e74d3c27c5ea4c387578588d8609c8cc32f8b70102b9b10088; output-bytes=2755; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G9: full JSON dump contains machine, PE, analysis, UI and registry data
  CHECK: bash scripts/check-full-dump.sh normal
  EXPECT: DUMP_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=7029b82cdb40c1c3536cf900f146463301de815799c18a36898c1afb2b8a17e6; exit=0; EXPECT=matched; output-sha256=30a63c787fbef7c1e9bdb63d29fcbfb546ad6d37be537d316d87ff71e8620c5f; output-bytes=8; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G10: full JSON dump can embed base64 bytes for every memory region
  CHECK: bash scripts/check-full-dump.sh memory
  EXPECT: DUMP_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=2f67494add3ec15b88a5bd50579bdd0706a70111f52eb51f0d14b93da35f1754; exit=0; EXPECT=matched; output-sha256=30a63c787fbef7c1e9bdb63d29fcbfb546ad6d37be537d316d87ff71e8620c5f; output-bytes=8; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries
