# Gates: sandboxed managed .NET runtime

OWNS: src/clr/**, tools/mdinspect/**, samples_managed/**, tests/clr_*.cpp, scripts/check-managed*.sh, scripts/build-managed-fixtures.sh, scripts/check-samples32.sh, docs/managed-surface.md, CMakeLists.txt, src/runtime/**, src/main.cpp, src/gui/**, README.md

Scope: execute managed PE entry tokens in-process in x64sandbox through a CLR subset (metadata, types, heap, IL, BCL shims, P/Invoke, multi-assembly load) and run the CacheSyncSvc target with loud diagnostics and preserved native regressions.

- [x] G0: the gate ledger itself is structurally sound
  CHECK: node "$HOME/.agents/skills/unlazy/scripts/gate-lint.mjs" GATES.md
  EXPECT: LINT OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=2e01e6cb0c2b57862b4f4acfd1b3fed2fbbc2f8a6db901d2d3d3bf8d4170f7fb; exit=0; EXPECT=matched; output-sha256=48630b7361dd44ee870917b12c3d19b9d7bdea738aaca16bb04d4cab83b772d2; output-bytes=8; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G1: metadata reader matches an independent System.Reflection.Metadata parse of the target and fixtures
  CHECK: bash scripts/check-managed-metadata.sh
  EXPECT: MANAGED_METADATA_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=dfdc9ed87d617bc72e75012e9d27bdc7f5eb669f1cc59d7cbb74543ffce135ed; exit=0; EXPECT=matched; output-sha256=68b6d6ebbc6e6a8c6ebc86842a60c9b2700ec1b7a9bbdd9ff3ca05096260f6c6; output-bytes=61; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G2: managed fixtures execute and return their managed exit codes (entry returns 7, arithmetic, arrays, strings, exceptions, generics, structs, IO)
  CHECK: bash scripts/check-managed-runtime.sh
  EXPECT: MANAGED_RUNTIME_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=575b410bb44af1e602e4235bfd4e127f8148c4c12448ff54cdfd81f6bcf910b6; exit=0; EXPECT=matched; output-sha256=1f8c07beb05e8e9f75c7637638baefb044dcea294bfd135a5f89110e23112292; output-bytes=157; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G3: the CacheSyncSvc target executes its managed entry token and exits with the managed result, not STATUS_UNSUCCESSFUL
  CHECK: bash scripts/check-managed-target.sh
  EXPECT: MANAGED_TARGET_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=34a364af759f132744081df6114e7a94079bf4dddc60e6e31f137454c793d1a3; exit=0; EXPECT=matched; output-sha256=deaf322e88b18b76146306e8b524da52a76a804731de5fb2c77e66582bf62117; output-bytes=18; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G4: unsupported opcodes and BCL methods stop with a diagnostic naming the token, name and IL offset; no silent zero
  CHECK: bash scripts/check-managed-diagnostics.sh
  EXPECT: MANAGED_DIAGNOSTICS_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=3ab7f01025a9c03f1cabadb9d339ddf8704cbcacfc5299190f8469c56969a786; exit=0; EXPECT=matched; output-sha256=90acc0175bef284d3db952acbce79334816cb976d96c5326cd3ac8c7fd271197; output-bytes=23; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G5: separate managed assemblies resolve and execute (referenced DLL and Assembly.Load/Invoke of a second managed binary)
  CHECK: bash scripts/check-managed-assemblies.sh
  EXPECT: MANAGED_ASSEMBLIES_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=fc41e5e365a2901dae151361cb5a0f813326cb1a5830d5d4b0629835d08471e0; exit=0; EXPECT=matched; output-sha256=e52143316df88075cf71d366db33eaabcdaaef1c2d0a1374d07303139d92363e; output-bytes=22; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G6: the whole build compiles warning-free
  CHECK: bash scripts/check-build.sh
  EXPECT: BUILD_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=266391bf1186e95bea2c2f589f48c16e0d5e52674ae88b1a23067c4005372ca5; exit=0; EXPECT=matched; output-sha256=f1442cb880a74e4b1de1d178c5fd94b9f63149191c757d5cd429d653fead95f7; output-bytes=9; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G7: the native CPU regression suite stays green
  CHECK: bash scripts/check-cpu.sh
  EXPECT: CPU_TESTS_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=35d30f10a2ae2d8d0a0b2ce1e65eb59462b1889e791db4e219ea3a30a920aef5; exit=0; EXPECT=matched; output-sha256=42fa773aa9a0321fd75365da23bc92345133b4935172a64d91c83d0f43e3ad05; output-bytes=13; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G8: the native x64 sample regression suite stays green
  CHECK: bash scripts/check-regression.sh
  EXPECT: REGRESSION_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=a4d848e1a524fbb6d09c2b9601560e1e1ba59f12b9450b012ce757468968b840; exit=0; EXPECT=matched; output-sha256=09d38179fd38ff9f178808d341a99031f8250004e90e36b0e03b2ebb9c556055; output-bytes=14; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G9: the native PE32 sample gates stay green
  CHECK: bash scripts/check-samples32.sh
  EXPECT: SAMPLES32_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=d172fb61c55d9aeb6ee6adce49847df48b0d047e7ea6571e5b9586cf7c60f8e5; exit=0; EXPECT=matched; output-sha256=e66686fafbb9405fcde3e02dd61f7256144dd728b24189f82581141201577f24; output-bytes=13; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries

- [x] G10: the full managed check suite passes end to end
  CHECK: bash scripts/check-managed.sh
  EXPECT: MANAGED_OK
  EVIDENCE: automatic-evidence=v1; definition-sha256=968f4a05aabc1d22a8799e0fde9bba202e1b148170d64e0b5389aa05ec48e71b; exit=0; EXPECT=matched; output-sha256=1ae412812a7dab338415393c63a7876e56a33fef3fc65ddf312c83a773dfc44a; output-bytes=304; shell=/bin/sh; cwd=/home/pidaras/Projects/CPU_EMU; path=398bdce9d9fd/14 entries
