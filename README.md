# BIP-375 Test Vector Generator

Configuration-driven tool for generating test vectors for [BIP-375](https://github.com/bitcoin/bips/blob/master/bip-0375.mediawiki) (Silent Payments with PSBTs).

Reads YAML test configurations from `test_configs/` and produces `bip375_test_vectors.json` containing both valid and intentionally malformed PSBTs for use in implementation testing.

## Vector revisions

Significant changes to the vector files from the `v1.1.1` baseline. From the Workflows row on, `just gen extended` also writes the extended file (now `out/extended/bip375_test_vectors.json`), which is not committed. Rows describe the committed standard file unless they say otherwise. The file version is the `version` string in that revision's JSON, and is shown only when it changes. A blank version cell belongs to the version above it. Milestone names the capability completed at that row, independent of the file version; a blank Milestone cell means no new milestone.

| File version | Milestone | Vector changes |
| --- | --- | --- |
| 1.1.1 | bips#2207 | Baseline. `k` assigned by BIP-375 canonical ordering and labeled spend keys. 19 valid, 22 invalid. |
| | | Negative-fee fix. PSBT map changed: valid “in progress: two P2TR inputs, neither is signed”. |
| | | Supplementary inputs standardized. Many valid and invalid PSBT maps are not equivalent to the previous row. |
| | | Signing replaced with the vendored Bitcoin Core `test_framework`. Many PSBT maps are not equivalent. |
| | | Missing `BIP32_DERIVATION` validation vector is no longer signed. One invalid PSBT map changed. |
| | bips#2253 | Added valid “input eligibility: bare OP_2 script is not a segwit v2 witness program”. 20 valid, 22 invalid. |
| 1.2.0 | Deterministic order | Fields serialized lexicographically. PSBT maps are equivalent; serialization order changed. |
| | bips#2286 | Added invalid “psbt structure: incorrect byte length for PSBT_OUT_SP_V0_LABEL field”. 20 valid, 23 invalid. |
| | bips#2310 | Added invalid “input eligibility: segwit version greater than 1 supplied via PSBT_IN_NON_WITNESS_UTXO with sp output”. 20 valid, 24 invalid. |
| | bips#2315 | Valid “input eligibility: bare OP_2 script is not a segwit v2 witness program” replaced by “in progress: two mixed input types - only eligible inputs contribute ECDH shares (bare OP_2 excluded, not a segwit v2 witness program)”. 20 valid, 24 invalid. |
| | | Change `scriptPubKey` matches `PSBT_OUT_BIP32_DERIVATION`. Three PSBT maps changed. |
| | | Signatures use the declared sighash type. The invalid non-`SIGHASH_ALL` and segwit version greater than 1 PSBT maps changed. |
| | | P2TR inputs derived from the tweaked output key. Four PSBT maps changed. |
| | | Signatures that cannot exist are dropped and a negative fee is fixed. Four invalid PSBT maps changed. |
| | | Valid vectors gained `supplementary.psbt_unique_id`, computed as BIP-375 specifies. PSBT maps are equivalent. |
| | | NUMS inputs are built from a script tree and carry `PSBT_IN_TAP_MERKLE_ROOT`. Two PSBT maps changed. |
| | SIGHASH_DEFAULT | Added valid “can finalize: one P2TR input signed with SIGHASH_DEFAULT”. 21 valid, 24 invalid. |
| | | Removed the per-vector `checks` field: every check applies to every vector. One invalid vector and the notes changed. |
| | | ECDSA signatures are ground for a low R like Bitcoin Core. |
| | | `--hex` adds `supplementary.hex`, the serialized PSBT, for diagnostics. Default output is unchanged. |
| | | Vectors gained a top-level `task`, the operation or expected failure for each vector. Invalid “psbt structure: PSBT_GLOBAL_TX_MODIFIABLE field is non-zero when PSBT_OUT_SCRIPT set for sp output” is renamed “input eligibility: PSBT_GLOBAL_TX_MODIFIABLE Inputs/Outputs Modifiable flags not cleared when PSBT_OUT_SCRIPT set for sp output”. PSBT maps are equivalent. |
| | Workflows | Added the generated `out/bip375_test_vectors_extended.json`: the standard vectors plus `workflows`, step vectors for a single-input global-share, a two-input global-share and a two-input per-input-share scenario, each step with `expected.psbt` and supplementary scoped to that step. `bip375_test_vectors.json` stays the standard set with no workflow steps. Both files report version 1.2.0. Standard: 21 valid, 24 invalid. Extended: 21 valid, 24 invalid, 17 workflow steps. |
| | | Successful one-shot vectors gained `expected.psbt`. P2SH multisig and P2TR script-path inputs are now signed. Three PSBT maps changed. |
| | rust-psbt | Workflow update steps gained `non_witness_utxo`. |
| | | Workflow supplementary gained `dleq_aux_rand` and dropped fields the step PSBT already carries. |
| | | The single-input workflow's output amount changed. Four workflow steps changed. |
| | | Added invalid “ecdh coverage: P2WPKH PSBT_IN_BIP32_DERIVATION pubkey does not match scriptPubKey”, its P2PKH and P2SH-P2WPKH variants, and “ecdh coverage: global ECDH share computed from a PSBT_IN_BIP32_DERIVATION pubkey not matching scriptPubKey”. 21 valid, 28 invalid. |
| | Input derivation | Added valid “can finalize: P2WPKH with decoy PSBT_IN_BIP32_DERIVATION before the matching key” and its P2PKH variant. 23 valid, 28 invalid. |
| | Reference runner | One-shot sign and fail_sign vectors disclose only the acting signer's `private_key`. Key-path P2TR inputs gained `PSBT_IN_TAP_BIP32_DERIVATION`. The large PSBT's acting party holds only its two P2TR inputs, so its `expected.psbt` adds their `PSBT_IN_TAP_KEY_SIG`. |
| | | Added top-level `wallets` to both files, two seeded wallets for the workflow parties. Workflow inputs gained `master_fingerprint` and `derivation_path`. |
| | BIP32 input keys | One-shot input keys are BIP32 from the workflow wallets (m/purpose'/1'/0'/branch/index), with taproot output keys negated to even y. Inputs that use the key origin (the keys a sign vector holds, foreign origins and decoy derivations) gained `master_fingerprint` and `derivation_path`. P2TR `private_key` and `public_key` are now the internal key, and `notes` describe the key paths. |
| | BIP-352 wallet | Scan and spend keys for an account come from the primary wallet (m/352'/1'/account'/1'/0 and m/352'/1'/account'/0'/0). The default scan key is account 0, and other scan keys, then outputs with their own spend key, take the next accounts in order. |
| | Funding transactions | Each prevout is paid by a two-output transaction: a P2WPKH change output with a different amount at vout 0 and the spent output at vout 1, so a reader that ignores the prevout index sees the wrong script and amount. Segwit v0 P2WPKH inputs also carry `PSBT_IN_NON_WITNESS_UTXO`. |
| | | Added invalid “ecdh coverage: P2TR input 1 with a NUMS PSBT_IN_TAP_INTERNAL_KEY that does not tweak to scriptPubKey and no ECDH share”. 23 valid, 29 invalid, 17 workflow steps. |
| | Hardening | Added invalid “ecdh coverage: invalid proof in PSBT_IN_SP_DLEQ field when PSBT_OUT_SCRIPT not set for sp output”, “ecdh coverage: PSBT_GLOBAL_SP_DLEQ proven without input 1 (also missing PSBT_IN_BIP32_DERIVATION)”, and “input eligibility: non-SIGHASH_ALL signature on input with sp output and PSBT_IN_SIGHASH_TYPE omitted”. `notes` gained “Invalid vectors have PSBT_OUT_SCRIPT set on every sp output unless the description says it is not set.” Invalid “input eligibility: segwit version greater than 1 supplied via PSBT_IN_NON_WITNESS_UTXO with sp output” is renamed “input eligibility: segwit version greater than 1 supplied via PSBT_IN_NON_WITNESS_UTXO when PSBT_OUT_SCRIPT not set for sp output”. 23 valid, 32 invalid, 17 workflow steps. |
| | Sighash coverage | Added invalid “input eligibility: non-SIGHASH_ALL signature on ineligible input with sp output” and its PSBT_IN_SIGHASH_TYPE-omitted variant, “SIGHASH_ALL\|ANYONECANPAY sighash type on input with sp output”, “SIGHASH_NONE signature on taproot input with sp output” and “SIGHASH_DEFAULT sighash type on non-taproot input with sp output”. Added valid “can finalize: P2WPKH input with ineligible P2SH multisig input declaring SIGHASH_ALL”. 24 valid, 37 invalid, 17 workflow steps. |
| | Extractor failures | Added invalid finalized NUMS witness claims that do not commit to the prevout, a P2SH-P2WPKH prevout with a non-P2WPKH redeem script and no ECDH share, a signature before the silent payment scripts are set, and the finalized form of that P2SH-P2WPKH input. `fail_extract` is a finalized PSBT an Extractor must reject. 24 valid, 41 invalid, 17 workflow steps. |
| | Experimental set | Cases marked `experimental` are left out of `bip375_test_vectors.json` and added to `out/bip375_test_vectors_extended.json` with `--include experimental`. The `fail_extract` vectors above are marked experimental. Standard: 24 valid, 39 invalid. Extended: 24 valid, 41 invalid, 17 workflow steps. |
| | | Valid vectors carry `expected.psbt` only with `--include workflows`, since it describes a role transition. `bip375_test_vectors.json` no longer has `expected`. PSBT maps are equivalent. |
| | BIP-375 scope audit | Added invalid “psbt structure: PSBT_OUT_SP_V0_INFO and PSBT_IN_SP_ECDH_SHARE in a version 0 PSBT”, “ecdh coverage: input 1 with no PSBT_IN_WITNESS_UTXO or PSBT_IN_NON_WITNESS_UTXO and no ECDH share”, and “input eligibility: SIGHASH_NONE signature on taproot input with sp output and PSBT_IN_SIGHASH_TYPE omitted”. The version 0 vector is experimental: rejecting it is generic PSBT framing, which psbt-spec checks. Standard: 24 valid, 41 invalid. Extended: 24 valid, 44 invalid, 17 workflow steps. |
| | Vector order | Each prefix names the check that rejects the vector, and vectors with the same prefix are listed together. Invalid order is psbt structure, ecdh coverage (missing shares, then DLEQ proofs, then multiple scan keys, then input public keys that do not match the prevout), input eligibility (segwit version, then sighash, then signing order), output scripts. Valid `can finalize` vectors come before `in progress`. The input derivation and pubkey mismatch vectors, previously prefixed “input derivation:” and “input pubkey mismatch:”, are prefixed “ecdh coverage:”. |
| | Point validation | Added invalid “psbt structure: PSBT_IN_SP_ECDH_SHARE scan key is not a valid point”, “psbt structure: PSBT_IN_SP_ECDH_SHARE value is not a valid point”, “psbt structure: PSBT_OUT_SP_V0_INFO scan key is not a valid point” and “psbt structure: PSBT_OUT_SP_V0_INFO spend key is not a valid point”. Each has the right length but encodes an x-coordinate that is not on the curve. Standard: 24 valid, 45 invalid. Extended: 24 valid, 48 invalid, 17 workflow steps. |
| | Infinity sums | Added invalid “ecdh coverage: eligible input keys sum to the point at infinity when PSBT_GLOBAL_SP_ECDH_SHARE set and PSBT_OUT_SCRIPT not set for sp output” and “output scripts: PSBT_OUT_SCRIPT set for sp output when the eligible input keys sum to the point at infinity”. Input 1 spends the negation of input 0's key, so no input public key sum or output script exists. Standard: 24 valid, 48 invalid. Extended: 24 valid, 51 invalid, 17 workflow steps. |
| | No eligible inputs | Added invalid “ecdh coverage: PSBT_GLOBAL_SP_ECDH_SHARE set when the only input is ineligible (P2TR with NUMS internal key)”. Its only input is a P2TR input whose NUMS internal key claim commits to the prevout, yet it carries a global share and an output script computed from its key. Standard: 24 valid, 49 invalid. Extended: 24 valid, 52 invalid, 17 workflow steps. |
| | Missing redeem script | Added invalid “ecdh coverage: P2SH input 1 with no PSBT_IN_REDEEM_SCRIPT and no ECDH share”. Input 1 spends a P2SH-P2WPKH prevout, and the share and output script are computed as if it were ineligible. Inputs gained `omit_redeem_script`. Standard: 24 valid, 50 invalid. Extended: 24 valid, 53 invalid, 17 workflow steps. |
| | TX_MODIFIABLE omitted | Added valid “can finalize: one P2WPKH input with PSBT_GLOBAL_TX_MODIFIABLE omitted”. BIP-370 reads the omitted field as 0, so the Modifiable flags are clear once the output script is set. `control_override` gained `omit_tx_modifiable`. Standard: 25 valid, 50 invalid. Extended: 25 valid, 53 invalid, 17 workflow steps. |
| | Scan key length | Added invalid “psbt structure: incorrect byte length for PSBT_IN_SP_ECDH_SHARE scan key”. A second share is keyed by the 32-byte x-only scan key; the valid share stays. `control_override` gained `short_ecdh_scan_key`. Standard: 25 valid, 51 invalid. Extended: 25 valid, 54 invalid, 17 workflow steps. |
| | Uncompressed P2PKH | Added valid “can finalize: two mixed input types - only eligible inputs contribute ECDH shares (uncompressed P2PKH excluded)”. Input 1's P2PKH prevout commits to its 65-byte key, which BIP-352 leaves out, so it has no share and its key is not in the output script. Inputs gained `uncompressed_key`, and the compliance suite treats such an input as ineligible. Standard: 26 valid, 51 invalid. Extended: 26 valid, 54 invalid, 17 workflow steps. |
| | Workflow set | The finalized NUMS witness and finalized P2SH-P2WPKH `fail_extract` vectors move from `experimental` to `include: "workflows"`, so they stay in the extended file and the rust-psbt export. Only the version 0 vector stays experimental. Standard: 26 valid, 51 invalid. Extended: 26 valid, 54 invalid, 17 workflow steps. |
| | Realistic fees | Every vector's fee is above zero and under 10% of its output total, a common signer fee limit, so no signer has to lift it. Output amounts changed in 12 valid and 11 invalid vectors, and in the finalized NUMS witness `fail_extract` vector. Vector counts are unchanged. |

---

## Prerequisites

- Python ≥ 3.10
- `pyyaml`

No Rust toolchain is needed. The generator defaults to a pure-Python PSBT
implementation, [py_spdk.py](py_spdk.py). The Rust `spdk_psbt` crate is not required:
it is only used to verify the Python implementation, or to generate with it directly
via `just backend=spdk <recipe>` (or `BIP375_PSBT_BACKEND=spdk`).

## Verifying against `spdk_psbt` (optional)

```bash
just test-parity
```

Generates the vectors and the rust-psbt `bip375.json` with both backends under
`out/parity/` and fails unless they produce identical files. This needs `spdk_psbt`
installed.

### Installing `spdk_psbt`

`spdk_psbt` is a Rust/UniFFI Python extension built from the
[bip375-examples](https://github.com/macgyver13/bip375-examples) repo, crate
`crates/spdk-uniffi`. The Python implementation is verified against version 1.2.5.
Building it needs a Rust toolchain ([install via rustup](https://rustup.rs)); `maturin`
is managed by `pip install`:

```bash
cd /path/to/bip375-examples/crates/spdk-uniffi
pip install -e .
```

Until the rust-psbt finalizer fix 1.2.5 depends on is published, bip375-examples builds
`psbt-v2` from a local rust-psbt checkout next to it (see the `[patch]` section in its
`Cargo.toml`).

## Running the Generator

```bash
cd bip375-test-generator
pip install pyyaml
python test_generator.py                                    # or: just gen
python test_generator.py --include workflows,experimental \
  --output out/extended/bip375_test_vectors.json             # or: just gen extended
```

Output:
- `bip375_test_vectors.json`: the standard vectors, what a validator for the merged
  BIP-375 text should accept and reject.
- `out/extended/bip375_test_vectors.json`: the standard vectors plus the optional sets
  named in its `includes` field. It is generated, not committed. The standard file has
  no `includes` field.

`--include` takes a comma-separated list of optional sets:
- `workflows`: the step-by-step workflow vectors.
- `experimental`: test cases marked `experimental: "<what it waits on>"` in their config,
  for validator behavior not merged yet. Every run prints these cases and their reasons.

A valid or invalid case marked `include: "<set>"` in its config is generated only when that
set is included, for example a `fail_extract` case that ships with `workflows`.

`STANDARD_INCLUDES` in `test_generator.py` lists the sets every file includes, and
`VECTOR_VERSION` names the standard set. Both files report that version. To make workflow
vectors standard, add `"workflows"` to `STANDARD_INCLUDES` and bump `VECTOR_VERSION`.
`just test` regenerates the standard file, requires the committed copy to match, and
checks both files with `tests/test_compliance.py`. Those checks parse each PSBT with the
vendored `test_framework`, not `py_spdk.py`, so the parser is not the code that built
the PSBT. Every valid vector must pass every check. Each invalid vector must fail exactly
the checks named in its config's `violates` list.

```bash
just gen           # out/standard and bip375_test_vectors.json, the standard set
just gen extended  # out/extended, with --include workflows,experimental
just gen jade      # out/jade, Jade's keys and device fixtures
```

Each tier's directory also gets `bip375.json`, the rust-psbt export (not for `jade`).

Syncing: `just sync <target> [tier]` generates the target's tier and copies it into the
target's repo. The targets and their default tiers are `bip` (standard), `rust`, `spdk` and
`jade` (extended), and `jade-fixtures` (jade). `rust` copies `bip375.json`, `jade-fixtures`
replaces Jade's `psbt_sp_375_*.json`, and the rest copy `bip375_test_vectors.json`.

```bash
just sync bip           # the standard file into bips
just sync bip extended  # the extended file under the standard name, for a bips branch that runs workflows
```

### Generating at a pinned revision

Set `rev` to a bookmark or change id to run that revision's generator and converters instead
of the working copy's. The recipes stay the working copy's, so destinations and tiers come
from here, and only the scripts come from `rev`. Output goes to `out/at/<rev>/<tier>`, and the
temporary checkout is removed afterwards.

```bash
jj bookmark create bips/validator-hardening -r wtzmlmwy
just rev=bips/validator-hardening gen
just rev=bips/validator-hardening sync bip
```

A `bips/<branch>` bookmark records which generator revision a bips branch's vectors came
from, so they can be reproduced after the standard set changes. Move it with
`jj bookmark set` when the branch takes newer vectors. A tier means what it meant at `rev`:
standard is whatever that revision's `STANDARD_INCLUDES` says.

Pass `--hex` to also write each serialized PSBT as `supplementary.hex`, for
diagnostics.

### rust-psbt Format Helper
```bash
just gen extended
```

Writes `out/extended/bip375.json` from the extended file, leaving out the cases marked
`experimental`. Generated artifacts other than
`bip375_test_vectors.json` live in the untracked `out/` directory and can be
regenerated at any revision.

### Jade device fixtures
```bash
just gen jade
```

Generates the vectors with `--key-profile jade`, whose primary wallet is the single-sig
test wallet Jade's device test loads, and with `--include jade`, the device cases in
`test_configs/jade/`. Every vector from that set is labeled `jade`. Some are device
policy rather than BIP-375 violations, so they carry no `violates` list and the
compliance suite skips them. `convert_to_jade_fixtures.py` then writes one
`out/jade/psbt_sp_375_*.json` per `jade` vector, the format Jade's device test reads.
`just sync jade-fixtures` copies them into Jade's `test_data`. The standard vectors keep
their own wallets.

### Regenerating vectors across a jj stack

```bash
just regen-stack '@::<revision tip>'
```

Edits each mutable revision from `@` through `<revision tip>`, oldest first, and regenerates
`bip375_test_vectors.json` with the configured backend (`py` unless `BIP375_PSBT_BACKEND` or
`just backend=spdk` says otherwise). This replaces conflicted copies of the file left by a
rebase. If the generator fails, it stops and leaves `@` at the failing revision; otherwise it
returns to the starting revision.

### Vendored Bitcoin Core test_framework

Bitcoin transaction, script, sighash, signing, and secp256k1 primitives are
provided by a vendored snapshot of Bitcoin Core's `test/functional/test_framework`
in `test_framework/` (origin commit `d7ed2840ac`). `util.py` is trimmed to the
helpers the vendored modules actually use. Only the BIP-375 silent-payment
specifics remain custom in `generator_utils.py`.

### Output sections

The extended file has three vector arrays; the standard file has `valid` and `invalid`.
Both carry `wallets`, the seeded wallets behind every input key.

- `valid` / `invalid` — one-shot config-driven PSBTs (see YAML config below).
- `workflows` — a single PSBT walked **step by step** through the BIP-375 roles.
  Generated by `WorkflowVectorGenerator` using the PSBT backend's high-level role methods.

BIP-375 gives the **Signer** the ECDH shares, the DLEQ proofs and the silent payment
output scripts. It may only set `PSBT_OUT_SCRIPT` once every eligible input carries a
share, and it must not sign before those scripts are set. So the number of Signer steps
depends on how the shares are contributed.

A global ECDH share means one party owns every input, and it acts once:

```text
creator → updater → signer → finalizer → extractor
```

With per-input shares and `n` signers, no party can compute the output scripts until the
last share lands. The `n`-th signer therefore computes the scripts, clears the modifiable
flags and signs its own input; the others return in a second round to sign:

```text
creator → updater
        → signer × (n-1)   share + DLEQ proof, cannot yet sign
        → signer           final share → output scripts, flags cleared, signs its input
        → signer × (n-1)   scripts are set, signs its input
        → finalizer → extractor
```

Each workflow entry is an **atomic step vector**:

```jsonc
{
  "psbt": "<base64>",        // the PSBT this role received
  "description": "Two-input workflow: Updater adds UTXO and BIP32 derivation data",
  "task": "update",          // BIP-375 role that acted, in workflows[]
  "supplementary": {
    "inputs": [...], "outputs": [...]
  },
  "expected": { "psbt": "<base64>", "psbt_unique_id": "<hex>" }   // no psbt_unique_id on the create step; plus "tx": "<hex>" on the extractor step
}
```

`task` names the BIP-375 role that acted. The same `task` key is reused by the
`valid`/`invalid` vectors, where it instead records an expected outcome (`sign`, `fail_sign`,
…) rather than a role.

`supplementary` uses the same field shapes as the `valid`/`invalid` vectors. It only holds
what the acting role can't read from `psbt` or `expected.psbt`:

- `create`: the outpoint and sequence of each input, and the outputs.
- `update`: the UTXOs, public key and key origin of each input.
- `sign`: `private_key` for the inputs the acting party owns (blank for the others), and
  `dleq_aux_rand` for the proofs that party adds.
- `finalize` and `extract`: nothing.

It is diagnostic only. `expected.psbt` is the base64 PSBT after that role runs.

Config-driven `valid`/`invalid` vectors keep `psbt` as the input/current scenario PSBT.
In the extended file, one-shot `sign` and `finalize` vectors include `expected.psbt`: for `sign`, it is the PSBT after
the signer has added every signature it can from the supplied key material.
For `finalize`, `psbt` is signed and `expected.psbt` is finalized. The valid `deserialize`
vector and the failure tasks `fail_sign` and `fail_deserialize` omit `expected`. `fail_extract` is a finalized PSBT: every input has a final scriptSig or witness, and an Extractor must reject it. It also omits `expected`. For one-shot vectors,
`supplementary.inputs[].signed` describes the input/current `psbt` state.

---

## YAML Test Configuration

Test scenarios are defined in YAML files under three directories:

- `test_configs/valid/` — scenarios expected to produce well-formed PSBTs
- `test_configs/invalid/` — scenarios designed to exercise validation failures
- `test_configs/workflows/`: PSBTs walked through the roles one step at a time

Each file maps to a logical test category (e.g. ECDH coverage, PSBT structure errors, signer constraints).
Workflow configs use the same schema. They do not list roles: the steps follow from the
share mode, a global share with `use_global_ecdh` or per-input shares without it.

### Top-level structure

```yaml
description: "Human-readable description of this config file"

test_cases:
  - description: "Specific scenario"
    task: "sign"                 # operation or expected failure mode for the case
    validation_result: "valid"   # or "invalid"
    violates: [bip375_ecdh]      # required when invalid: the checks this case must fail
    inputs: [...]
    outputs: [...]
    scan_keys: [...]
    exclude_material: [...]      # optional: supplementary sections to leave out
    control_override: {...}      # optional — injects faults for invalid cases
```

`task` is one of `sign`, `finalize`, `deserialize`, `fail_sign`, `fail_deserialize` or `fail_extract`,
and defaults to `deserialize`. `scan_keys` defaults to a single key with `key_id: "default"`.

`violates` names the checks in `tests/test_compliance.py` that the invalid PSBT breaks:
`bip174_framing`, `bip352_outputs`, `bip370_modifiable`, `bip370_outputs`,
`bip371_taproot`, `bip374_dleq`, `bip375_ecdh`, `bip375_eligibility` and `bip375_sighash_all`. Generation
fails if an invalid case has no `violates` list, except the `jade` device cases. The list is not written to the JSON.

`exclude_material` lists supplementary sections to omit from the vector, such as
`inputs`, `sp_proofs` or `outputs`.

### `inputs`

Each entry defines a UTXO contributing to the PSBT:

```yaml
inputs:
  - type: "p2wpkh"               # p2wpkh | p2pkh | p2sh_p2wpkh | p2sh_multisig | p2wsh_multisig | p2tr
    amount: 100000               # satoshis
    key_derivation_suffix: "id"  # string seed for deterministic key generation
    count: 2                     # optional: repeat N identical inputs
    sequence: 0xFFFFFFFE         # optional
    multisig_threshold: 2        # required for multisig types
    multisig_pubkey_count: 3     # required for multisig types
    script_pubkey: "52"          # optional: hex prevout scriptPubKey override (p2wpkh or p2pkh)
    keyless: true                # optional: no generated key controls the script (p2pkh only)
    eligible_override: false     # optional: force silent payment eligibility either way
    skip_signing: true           # optional: leave the input unsigned even if eligible
    use_nums_tap_internal_key: true  # optional: p2tr with a NUMS internal key and a script tree
```

### `outputs`

Each entry defines a PSBT output:

```yaml
outputs:
  - type: "silent_payment"       # silent_payment | regular_p2wpkh | regular_p2tr
    amount: 95000
    scan_key_id: "default"       # references a key_id in scan_keys (silent_payment only)
    spend_derivation_suffix: "other"  # optional: derive this output's spend key from another seed
    label: 1                     # optional BIP-352 label integer
    force_k_index: 1             # optional: build the output with this k
    force_wrong_script: true     # optional: write a script that does not match the derivation
    count: 2                     # optional: repeat N identical outputs
    add_bip32_derivation: true   # for regular outputs
```

`spend_key_id` is parsed but has no effect yet.

### `scan_keys`

Defines the scan/spend key pairs referenced by silent payment outputs:

```yaml
scan_keys:
  - key_id: "default"
    derivation_suffix: "recipient"   # optional deterministic seed
  - key_id: "second_recipient"
    derivation_suffix: "other"
```

### `control_override`

Optional section for injecting intentional faults into invalid test cases. Common fields:

| Field | Effect |
| --- | --- |
| `missing_ecdh_for_input: N` | Omit ECDH share for input at index N |
| `missing_ecdh_for_scan_key: "key_id"` | Omit ECDH share for a specific scan key |
| `wrong_ecdh_share_size: true` | Malform the PSBT_IN_SP_ECDH_SHARE field size |
| `missing_dleq_for_input: N` | Omit DLEQ proof for input N |
| `invalid_dleq_for_input: N` | Corrupt the DLEQ proof for input N |
| `missing_dleq_for_scan_key: "key_id"` | Omit DLEQ proof for a specific scan key |
| `invalid_dleq_for_scan_key: "key_id"` | Corrupt DLEQ proof for a specific scan key |
| `wrong_dleq_proof_size: true` | Malform the PSBT_IN_SP_DLEQ field size |
| `missing_global_dleq: true` | Omit the global DLEQ proof |
| `invalid_global_dleq: true` | Corrupt the global DLEQ proof |
| `wrong_sp_info_size: true` | Malform the PSBT_OUT_SP_V0_INFO field size |
| `missing_sp_info_field: true` | Omit PSBT_OUT_SP_V0_INFO from a labeled output |
| `wrong_sighash_for_input: N` | Set invalid sighash type for input N |
| `use_global_ecdh: ["key_id"]` | Use global ECDH share for listed scan key IDs, or for every scan key with `true` |
| `single_signer_shared_key: true` | Derive one key for every input, so a single signer owns them all |
| `missing_ecdh_for_input_scan_key: {input_index: N, scan_key_id: "key_id"}` | Omit the ECDH share for one input and scan key pair |
| `force_ecdh_for_input_scan_key: {input_index: N, scan_key_id: "key_id"}` | Also add a per-input ECDH share for one pair whose scan key uses a global share |
| `force_partial_ecdh_output_script: true` | Set the output script although ECDH coverage is incomplete |
| `skip_sp_output_script: true` | Leave the output script unset although ECDH coverage is complete |
| `wrong_sp_label_size: true` | Malform the PSBT_OUT_SP_V0_LABEL field size |
| `no_sighash_for_input: N` | Omit PSBT_IN_SIGHASH_TYPE for input N |
| `default_sighash_for_input: N` | Sign P2TR input N with SIGHASH_DEFAULT |
| `skip_regular_output_script: true` | Omit PSBT_OUT_SCRIPT from a regular output |
| `empty_regular_output_script: true` | Write an empty PSBT_OUT_SCRIPT for a regular output |
| `use_segwit_v2_input: true` | Include a segwit v2 (ineligible) input |
| `set_tx_modifiable: true` | Set the PSBT_GLOBAL_TX_MODIFIABLE flag |
| `force_output_script: true` | Inject wrong output script |
| `inject_ineligible_ecdh: true` | Add ECDH data to non-eligible inputs |
| `strip_input_pubkeys_for_input: N` | Remove public keys from input N |

## Diagnostics

### Explain PSBT changes between revisions

Raw diffs of base64 PSBTs are not meaningful because one early byte changes the
rest of the encoded line. Compare decoded PSBT maps instead:

```sh
just diff-vectors                 # @- versus @
just diff-vectors main @          # any two jj revisions
just diff-vectors @- @ -v         # affected field type codes
just diff-vectors @- @ -vv        # values and complete serialization ordering
python psbt_diff.py --jj @- @ -vv -f 'missing ECDH share'
```

Without verbosity the report only lists PSBTs whose maps are not equivalent. `-v`
adds changed field type codes and compact ordering information. `-vv` adds decoded
values and complete old/new serialization sequences, including key data. The report
matches vectors by section and description. Individual PSBT strings or saved JSON
files can also be compared directly:

```sh
python psbt_diff.py 'OLD_BASE64' 'NEW_BASE64'
python psbt_diff.py old.json new.json
```

### Display supplementary data

```sh
jq -r '(.valid[], .invalid[]) | select(.supplementary.inputs != null) | .description, .task, (.supplementary.inputs[] | "  input \(.input_index): signed=\(.signed)")' bip375_test_vectors.json
```
