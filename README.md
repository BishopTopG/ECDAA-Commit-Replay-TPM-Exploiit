# ECDAA-Commit-Replay-TPM-Exploiit
ECDAA Exploit allowing TPM Attestation Forgery


# TPM 2.0 reference code — findings report

Date: 2026-12-11
Target: TCG TPM 2.0 reference implementation, github.com/TrustedComputingGroup/TPM, branch `main`,
commit `3b1f0e623f244abe2015df9e3ba86de5c9118524` (2026-02-11). Upstream `main` was re-checked on
2026-12-11 and has not moved since that commit.
Scope: open-source code only, confirm vulnerabilities, no exploit tooling, private disclosure.
VM TPM code (libtpms, swtpm) was dropped from the scope at the user's request.

Every statement below is labelled as one of:
**[measured]** I observed it in a tool result in this project,
**[read]** I read it in the source code but did not execute it,
**[reported]** it came from a helper that fetched a web page; I did not read the page myself,
**[assumed]** / **[unknown]** not verified.

---

## Summary

| # | Candidate | Status |
|---|---|---|
| 1 | ECDAA commit value can be used twice by rolling the TPM back to a `TPM2_Shutdown(STATE)` snapshot. Two signatures with the same commit value disclose the private key. | **Confirmed** in the reference simulator, reproducing test and tested patch included |
| 2 | Command audit digest rolls back the same way (an audited command disappears from the log) | **Confirmed** behaviour, lower impact, no patch proposed (design decision for TCG) |
| 3 | A flushed saved session context becomes loadable again the same way | **Confirmed** behaviour, low impact, tested patch included |
| 4–12 | Nine other candidates (object confusion variants, RSA paths, policy sessions, tickets, context integrity, ...) | **Ruled out**, see the last section |

Finding 1 has the same end result as CVE-2026-6726/6727 (a key that must never leave the TPM can be
computed outside it, and with it attestation signatures can be forged), reached by a different path.

Not verified on any physical TPM. Whether vendor firmware is affected is **[unknown]**.

---

## Finding 1 — ECDAA commit replay through Shutdown(STATE) rollback

### Background in plain words

**ECDAA signing is done in two commands.**
1. `TPM2_Commit`: the TPM picks a secret one-time number `r`, returns the point `E = [r]P1` and a
   small counter value that identifies this `r`.
2. `TPM2_Sign` (scheme ECDAA, with that counter): the TPM computes `s = r + T·d mod n`, where `d` is
   the private key and `T` is a hash of a fresh nonce and the message digest. It returns the nonce
   and `s`.

The TPM does not store `r`. It recomputes it each time from a secret seed (`commitNonce`), the key's
name and the counter. To make sure each `r` is used for only one signature, the TPM keeps a 128-bit
array (`commitArray`): `TPM2_Commit` sets the bit for the counter, `TPM2_Sign` clears it, and
`TPM2_Sign` refuses a counter whose bit is not set.

**Why one-time matters.** If the same `r` is used for two signatures `(s1, T1)` and `(s2, T2)`:

```
s1 = r + T1·d      s2 = r + T2·d      (mod n)
s1 − s2 = (T1 − T2)·d
d = (s1 − s2) · (T1 − T2)^-1  mod n
```

`s1`, `s2` are in the signatures, and `T1`, `T2` are computed from public values (the returned nonce
and the digest). So anyone holding the two signatures can compute the private key `d`. This is the
same nonce-reuse weakness known from ECDSA and Schnorr signatures.

**Shutdown(STATE).** Before a power-down the platform sends `TPM2_Shutdown(STATE)`. The TPM then
writes part of its RAM state to non-volatile memory (NV) and marks the state as "orderly". At the
next `TPM2_Startup` the TPM reads that state back. The saved block (`STATE_RESET_DATA`, variable
`gr`) contains `commitNonce`, `commitCounter` and `commitArray`.

The TPM keeps accepting commands after `TPM2_Shutdown`. The rule that keeps this safe is in the
specification, Part 3, section 9.4.1 (TPM2_Shutdown) **[reported, from the revision 01.16 text]**:
if a later command changes state that the shutdown saved, then "the effect of this command is
nullified", and the next startup must then be a full reset. The reference code implements this rule
with the macro `RETURN_IF_ORDERLY` / the flag `g_clearOrderly`: a command that changes saved state
marks the saved copy as no longer valid.

### Root cause

The commands that change the commit state never apply that rule **[read, and confirmed by grep of
every use of `RETURN_IF_ORDERLY`, `g_clearOrderly`, `NvClearOrderly` in the tree]**:

| What changes | Where | Orderly state invalidated? |
|---|---|---|
| `gr.commitCounter++`, bit set in `gr.commitArray` | `CryptCommit()`, `tpm/src/crypt/CryptEccMain.c:278-279`, called by `TPM2_Commit` (`command/Ecdaa/Commit.c:131`) and `TPM2_EC_Ephemeral` (`command/Asymmetric/EC_Ephemeral.c:32`) | No |
| bit cleared in `gr.commitArray` | `CryptEndCommit()`, `CryptEccMain.c:290`, called by ECDAA signing (`crypt/ecc/TpmEcc_Signature_ECDAA.c:91`) and `TPM2_ZGen_2Phase` (`command/Asymmetric/ZGen_2Phase.c:82`) | No |

For comparison, commands that do it correctly: `TPM2_ContextSave` (comment in
`command/Context/ContextSave.c`: the command "may cause the orderlyState to be cleared due to the
update of state reset data"), `TPM2_PCR_Extend`, `TPM2_Clear`, `TPM2_HierarchyChangeAuth` and others.
The attestation commands even clear the orderly state for a much smaller reason, the clock value
(`command/Attestation/Attest_spt.c:144-150`). The commit state was simply missed.

The other half of the problem is at startup **[read]**:

- `command/Startup/Shutdown.c:61` writes `gr` to NV; line 73 stores `orderlyState = TPM_SU_STATE`.
- `command/Startup/Startup.c:87-91`: if the stored orderly state is `TPM_SU_STATE`, `gr` is read
  back from NV. This happens for `Startup(CLEAR)` (called a TPM Restart) and for `Startup(STATE)`
  (TPM Resume).
- `crypt/CryptUtil.c:441-450` (`CryptStartup`): a new `commitNonce` is generated and the counter
  and array are zeroed **only** when the startup is neither a Restart nor a Resume.

So after a Restart or Resume the TPM has the old seed, the old counter and the old bit array.

### The sequence

1. Load an ECDAA signing key. `TPM2_Commit` → counter `c`, bit `c` set.
2. `TPM2_Shutdown(STATE)` → the state with bit `c` **set** is written to NV, state marked orderly.
3. `TPM2_Sign` with counter `c`, message 1 → signature 1. Bit `c` is cleared **in RAM only**. The
   orderly mark in NV stays.
4. The TPM is reset or loses power without another `TPM2_Shutdown`.
5. `TPM2_Startup(CLEAR)` or `TPM2_Startup(STATE)` → the TPM restores the snapshot from step 2:
   same seed, bit `c` set again.
6. Load the same key (same name). `TPM2_Sign` with counter `c`, message 2 → signature 2, computed
   with the **same `r`**.

A second variant: `TPM2_Shutdown(STATE)` → `TPM2_Commit` → reset → `TPM2_Startup` → `TPM2_Commit`
returns the same counter and the same point `E` again (the counter itself rolled back).

### Evidence **[measured]**

The test program `ecdaa-commit-replay/ecdaa_replay_test.c` is linked with the unmodified reference
code and talks to it through the normal command interface (`_plat__RunCommand`) with hand-built
command buffers, like a host would. A power cycle is `_plat__Signal_PowerOff`, `_plat__Signal_PowerOn`,
`_plat__Signal_Reset`; in this debug build the TPM overwrites all its RAM state with `0xBB` on
power-on, so whatever it knows afterwards came from NV.

The test checks, using public values only, that each signature satisfies `[s]G − [T]Q = E` for the
point `E` returned by the single `TPM2_Commit`. If both do, both were made with the same `r`.
The test does not compute the private key.

Exit code 0 = behaviour of a correct TPM, 1 = vulnerable behaviour, 2 = setup error.

| Scenario | Unmodified code | With the patch |
|---|---|---|
| 1. Control: same counter twice, no shutdown | 0 (second use rejected, `TPM_RC_VALUE` 0x084) | 0 |
| 2. Control: Commit, Sign, Shutdown(STATE), power cycle, Sign | 0 (rejected) | 0 |
| 3. Replay across TPM Restart, key with `noDA` | **1 (VULNERABLE)** | 0 |
| 4. Replay across TPM Resume, key with `noDA` | **1 (VULNERABLE)** | 0 (`Startup(STATE)` refused) |
| 5. Commit counter rollback (same `E` handed out twice) | **1 (VULNERABLE)** | 0 |
| 6. Like 3, key subject to dictionary-attack protection | 0 (blocked, see limits) | 0 |
| 7. Like 3, **restricted** signing key (attestation-key style), with hash tickets | **1 (VULNERABLE)** | 0 |
| 10. Like 6 (key subject to dictionary-attack protection), but authorized by a policy session instead of its password | **1 (VULNERABLE)** | 0 |

Scenario 3 on the unmodified code (full logs: `run_unpatched.log`, `run_patched.log`):

```
  TPM2_Commit(P1 = G)                            rc=0x00000000
    counter = 0
    [internal] after Commit                         orderlyState=0xffff commitCounter=1 commitArray[0]=0x01
  TPM2_Shutdown(STATE)                           rc=0x00000000
    [internal] after Shutdown(STATE)                orderlyState=0x0001 commitCounter=1 commitArray[0]=0x01
  TPM2_Sign #1 (after Shutdown)                  rc=0x00000000
    [internal] after Sign #1 (bit consumed in RAM)  orderlyState=0x0001 commitCounter=1 commitArray[0]=0x00
  -- power cycle (no further shutdown command) --
  TPM2_Startup(CLEAR)                            rc=0x00000000
    [internal] after power cycle + Startup          orderlyState=0xffff commitCounter=1 commitArray[0]=0x01 restartCount=1
  TPM2_Sign #2 (SAME counter, after restart)     rc=0x00000000
  signature #1 verifies against commit point E: yes
  signature #2 verifies against commit point E: yes
RESULT: VULNERABLE - one commit value r was used for two signatures
```

The line to look at: after Sign #1 the orderly state is still `0x0001` (the snapshot is still
considered valid) although `commitArray[0]` changed from `0x01` to `0x00`. After the power cycle
the bit is back.

### What an attacker needs, and what stops it

Needed **[measured in the simulator unless noted]**:
- A TPM that implements ECDAA and `TPM2_Commit` (both enabled in the reference configuration).
- The ability to send TPM commands and to use the key (its authorization). In the ECDAA trust
  model this is the "host" — exactly the party the TPM is supposed to keep the key away from.
- The ability to reset the TPM without a new `TPM2_Shutdown` reaching it, for example a forced
  platform reset or power cut **[assumed for real platforms; only the simulator's reset was tested]**.
- The key must be usable without touching the dictionary-attack logic: the key has the `noDA`
  attribute (scenarios 3, 4, 5, 7), or it is authorized by a policy session that does not use the
  authorization value (scenario 10).

Stops it **[measured, scenario 6]**: for a key that is subject to dictionary-attack protection and
is authorized with its password/HMAC, the first such use after `TPM2_Shutdown` rewrites the orderly
state (`USE_DA_USED` logic in `main/SessionProcess.c`, `CheckLockedOut`; the command returns
`TPM_RC_RETRY` 0x922 once). The next startup is then a full reset with a new seed. This protection
is a side effect, not a deliberate defence of the commit state.

Also not a route **[read]**: `TPM2_Quote`, `TPM2_Certify*` and the other attestation commands
invalidate the snapshot themselves after signing. `TPM2_Sign` does not, and it accepts restricted
keys when given a hash ticket (scenario 7).

### Impact

- The private part of an ECDAA signing key created inside the TPM (`fixedTPM`, never exportable)
  can be computed from two signatures. With it, signatures can be made without the TPM, including
  over attestation structures if the key is a restricted attestation key.
- Severity, **my estimate only**: medium. Roughly CVSS 3.1 between 6.0 (`AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N`)
  and 7.1 (same with `PR:L`), depending on whether sending TPM commands and forcing a reset needs
  administrator rights on the platform. The project's response team assigns the real score.
- Practical exposure is limited by how rarely ECDAA is used, and by the dictionary-attack side
  effect above.

### Same root cause, weaker consequence

`TPM2_EC_Ephemeral` and `TPM2_ZGen_2Phase` use the same counter and bit array, so an ephemeral value
can also be reissued or reused after the rollback **[read]**. I did not find a way to turn that into
a key disclosure: the command only returns points multiplied by a value derived from `r` and the
key. The patch covers these commands anyway.

### Patch

File `ecdaa-commit-replay/ecdaa-commit-orderly.patch`, four files, +27 lines, applies cleanly to
commit `3b1f0e6` (`git apply --check`, **[measured]**). It adds the existing idiom at the start of
`TPM2_Commit`, `TPM2_EC_Ephemeral`, `TPM2_ZGen_2Phase` (`RETURN_IF_ORDERLY;`) and at the start of
`TpmEcc_SignEcdaa` (`if(NvClearOrderly() != TPM_RC_SUCCESS) return g_NvStatus;`). Effect: as soon as
one of these commands runs after `TPM2_Shutdown`, the saved snapshot is marked invalid, so the next
startup is a TPM Reset with a new `commitNonce` and an empty bit array. Placing the check in
`TpmEcc_SignEcdaa` covers every command that can sign with ECDAA, not only `TPM2_Sign`.

Tested **[measured]**: with the patch scenarios 1 to 7 and 10 all return 0 (table above).

Not tested: the repository's own `testing` folder was not built or run, other crypto back-ends
(OpenSSL) were not built, and behaviour when NV is unavailable was not exercised.

---

## Related observations (same missing rule, no key disclosure)

These show the problem is a class — state saved by `Shutdown(STATE)` that some command changes
without invalidating the snapshot — not a single slip.

### 2. Command audit digest rolls back **[measured, scenario 8]**

`gr.commandAuditDigest` is extended after each audited command (`main/SessionProcess.c`,
`CommandAudit`) without touching the orderly state. Test: enable audit for `TPM2_GetRandom`, run it,
`Shutdown(STATE)`, run it again (digest changes), power cycle, `Startup(CLEAR)` → the digest is the
value from before the second command. An audited command that really ran is missing from the audit
log. Impact: integrity of the command audit log, not key material.

No patch proposed. A naive fix (invalidate the snapshot for every audited command) would also
invalidate an audited `TPM2_Shutdown` itself, because the audit digest is updated after the command
has already written the snapshot. This needs a design decision by the specification authors.
The main patch does not change this (scenario 8 returns 1 on both builds).

### 3. Flushed saved session context returns **[measured, scenario 9]**

`TPM2_FlushContext` on a session that was saved with `TPM2_ContextSave` clears its entry in
`gr.contextArray` (`subsystem/Session.c`, `SessionFlush`) without invalidating the snapshot. Test:
save a session, `Shutdown(STATE)`, flush it, power cycle, `Startup(CLEAR)` → `TPM2_ContextLoad` of
the old blob succeeds (rc 0). The control without a shutdown fails as it should (rc 0x1cb).
Impact: low. A session that its owner explicitly destroyed can be brought back by whoever holds the
saved blob.

Patch: `ecdaa-commit-replay/related-flushcontext-orderly.patch` (one file, +8 lines). Tested: scenario
9 returns 0 with it.

---

## What is still unknown

- **Novelty.** Three web searches (two standard, one extended) for this issue found no public
  report. That is not proof that it is new; the TCG response team may already know it.
- **Current specification text.** The Shutdown rule quoted above was reported from the revision
  01.16 text of Part 3. Fastest check: open the current Part 3, section "TPM2_Shutdown", General
  Description, and the section "TPM2_Commit".
- **Physical TPMs / vendor firmware.** Not tested and out of scope. A vendor that copied the
  reference logic for commit state would be affected; a vendor that stores commit state differently
  might not be.
- **Older reference code.** A copy of `microsoft/ms-tpm-20-ref` at commit `ee21db0` (2024-10-04)
  that was already on this machine has the same five files without any orderly-state handling
  **[read by grep only, not built]**. So the gap is not new in the 2026 code.
- **Other policies.** Scenario 10 used one policy (`TPM2_PolicyLocality`). A policy that includes
  `TPM2_PolicyAuthValue` or `TPM2_PolicyPassword` uses the authorization value again and should hit
  the dictionary-attack side effect **[read, not run]**.

---

## Candidates that were examined and ruled out

| Candidate | Result |
|---|---|
| Sequence (hash) object used as a key in `TPM2_ActivateCredential` / `TPM2_Certify*` | Real, but it is the published CVE-2026-6726; still unpatched in the public TCG repository. Not a new finding. |
| OAEP timing in `CryptRsa.c` `OaepDecode` | Same: published CVE-2026-6727, still present in the public repository. |
| Missing caller nonce in the symmetric branches of `CryptSecretDecrypt` | Callers check before the call. |
| Using a restricted decryption key through `TPM2_RSA_Decrypt`, `TPM2_ECDH_ZGen`, `TPM2_ZGen_2Phase`, `TPM2_ECC_Decrypt` | Each command rejects restricted keys. |
| Policy session: confusion between the fields that share storage (`cpHash`, `nameHash`, `templateHash`) | Flags keep them apart; a name can never look like a command-parameter hash. The remaining ambiguity is in the specification's hash construction and cannot be used against a fixed policy. |
| RSA private key with CRT values of unexpected size loaded under a `fixedTPM` parent | `TPM2_Import` validates through the same load path before wrapping. |
| Tickets (hash check, auth, verified, creation): domain separation and the "first block" check | Sound. |
| Context save/load: handle and sequence number outside the integrity value | Both are covered by the HMAC. |
| ECDAA counter window inside one power cycle (wrap-around of the 16-bit counter) | Each counter maps to one bit; sound. |
| Random number generator state restored from the snapshot | Reseeded with fresh entropy at startup. |

---

## Disclosure

The repository's `SECURITY.md` asks for reports by e-mail to TCG's Vulnerability Response Team,
`vrt@trustedcomputinggroup.org`, and explicitly not through public GitHub issues. Nothing has been
sent. The report should contain: the commit, the five source files, the step sequence, the test
source, the two patches and the scenario table from this document.

Until TCG answers, keep this folder private (no public repository, no public post).

---

## Files in `ecdaa-commit-replay/`

| File | What it is |
|---|---|
| `ecdaa_replay_test.c` | The test program (ten scenarios, selected by the first argument) |
| `ecdaa_replay_test.exe` | Built against the unmodified reference code |
| `ecdaa_replay_test_patched.exe` | Same test, built with both patches applied |
| `ecdaa-commit-orderly.patch` | Fix for finding 1 |
| `related-flushcontext-orderly.patch` | Fix for related observation 3 |
| `run_unpatched.log`, `run_patched.log` | Full output of all ten scenarios on each build |
| `build/` | Build scripts and file lists used here (MSVC, wolfSSL back-end). Paths inside are specific to this machine. |
| `README.md` | How to run and how to rebuild |

## Questions you may be asked

**"The attacker already has the right to use the key. What is gained?"** Using a key through the TPM
and owning the key are different things. A `fixedTPM` key exists so that even the machine's
administrator cannot copy it: signatures can only be made while the TPM is present, they are
rate-limited by the TPM, restricted keys refuse to sign forged attestation data, and removing
access ends the ability to sign. Once `d` is known all of that is gone.

**"Why does the TPM accept commands after Shutdown at all?"** The specification requires it, and
states that a later command which changes saved state nullifies the shutdown. The bug is that five
code paths change saved state without doing the nullification.

**"Is this a bug in the specification or in the code?"** The reference code is the normative
behaviour description of the specification (Parts 3 and 4), so it is both.

**"Did you extract a key?"** No. The test stops at showing that the TPM used one `r` for two
signatures. The step from there to the key is the textbook formula above.
