# ECDAA commit replay — reproducing test

Read `..\FINDINGS.md` first. This folder holds the test, the patches and the evidence.

## Run

Both programs are self-contained. Each run creates a file `NVChip` (the simulated TPM's
non-volatile memory) in the current folder and deletes the previous one.

```powershell
.\ecdaa_replay_test.exe 3
```

```powershell
.\ecdaa_replay_test_patched.exe 3
```

The argument selects the scenario. The process exit code is 0 for the behaviour of a correct TPM,
1 when the rollback was observed, 2 when the test could not run.

| Scenario | What it does |
|---|---|
| 1 | Control: use one commit counter twice without any shutdown |
| 2 | Control: Commit, Sign, Shutdown(STATE), power cycle, Sign again |
| 3 | Commit, Shutdown(STATE), Sign, power cycle, Startup(CLEAR), Sign again; key has `noDA` |
| 4 | Same as 3 with Startup(STATE) |
| 5 | Shutdown(STATE), Commit, power cycle, Startup(CLEAR), Commit again |
| 6 | Same as 3 with a key that is subject to dictionary-attack protection, authorized by password |
| 7 | Same as 3 with a restricted signing key and hash tickets |
| 8 | Related: command audit digest |
| 9 | Related: flushed saved session context |
| 10 | Same as 6, but the key is authorized by a policy session |

Results measured on 2026-12-11 (exit codes, scenario=code):

```
ecdaa_replay_test.exe:         1=0 2=0 3=1 4=1 5=1 6=0 7=1 8=1 9=1 10=1
ecdaa_replay_test_patched.exe: 1=0 2=0 3=0 4=0 5=0 6=0 7=0 8=1 9=0 10=0
```

Scenario 8 stays 1 on the patched build on purpose: no patch is proposed for the audit digest
(see FINDINGS.md).

## What the test does not do

It never computes the private key. It shows that two signatures verify against the same commit
point, which means the TPM used one commit value twice.

The lines marked `[internal]` print variables read directly from the TPM's memory (the test is
linked into the same program as the TPM code). They are there to explain what happens; the verdict
does not depend on them.

## Rebuild

The programs were built with Visual Studio 2026 (MSVC, x64) from:

- the TCG reference code, `github.com/TrustedComputingGroup/TPM`, commit
  `3b1f0e623f244abe2015df9e3ba86de5c9118524`, unmodified;
- wolfSSL 4.6.0 sources as the crypto library (hash, AES, big numbers, ECC);
- the configuration in `build\cfg`, a copy of the reference `TpmConfiguration` with one change:
  `ALG_CAMELLIA` is set to `ALG_NO`, because the wolfSSL back-end of the reference code does not
  support Camellia.

`build\build.bat` builds the unmodified program, `build\build_patched.bat` the patched one.
The `.rsp` files list include folders, defines and source files. All of them contain absolute paths
from the machine and session where they were made, through two folder links (`...\scratchpad\t`
pointing at the folder with the TCG clone, `...\scratchpad\w` pointing at the wolfSSL sources).
To rebuild elsewhere, replace those two path prefixes in the `.bat` and `.rsp` files.

The patched build compiles the five patched source files from a `patched\` folder next to the build
scripts. Create it by applying the two `.patch` files to a copy of the clone
(`git apply ecdaa-commit-orderly.patch`, `git apply related-flushcontext-orderly.patch`) and copying
the five changed files there with the same folder structure.
