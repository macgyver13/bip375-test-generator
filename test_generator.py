#!/usr/bin/env python3
"""
BIP-375 Test Vector Generator

Configuration-driven system for generating test vectors with support for large PSBTs.
Organized by validation type → input/output type → complexity.
"""

import argparse
import base64
from dataclasses import dataclass, field
from enum import Enum
import json
import hashlib
import os
from pathlib import Path
import struct
import sys
from typing import Dict, List, Optional, Any, Tuple
import yaml

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_framework.crypto.secp256k1 import GE, G
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, hash256, ser_string, uint256_from_str
from test_framework.script import SIGHASH_ALL, SIGHASH_DEFAULT, SIGHASH_NONE, hash160
from test_framework.script import CScript, OP_0, OP_CHECKSIG, hash160, taproot_construct
from test_framework.key import TaggedHash, tweak_add_privkey
from test_framework.script_util import (
    key_to_p2pkh_script,
    keys_to_multisig_script,
    output_key_to_p2tr_script,
    program_to_witness_script,
    script_to_p2sh_script,
    script_to_p2wsh_script,
)
from test_framework.psbt import PSBT, PSBT_IN_FINAL_SCRIPTSIG, PSBT_IN_FINAL_SCRIPTWITNESS
import psbt_backend as spdk_psbt
from psbt_backend import (
    add_raw_global_field,
    add_raw_input_field,
    add_raw_output_field,
    remove_raw_input_fields_by_type,
    SilentPaymentPsbt,
    PsbtOutput,
    Utxo,
    SilentPaymentAddress,
)

from generator_utils import (
    PSBTKeyType,
    PrivateKey,
    PublicKey,
    Wallet,
    WorkflowKeyProfile,
    JadeKeyProfile,
    JadeWalletKeyProfile,
    UTXO,
    apply_label_to_spend_key,
    compute_bip352_output_script,
    compute_psbt_unique_id,
    normalize_psbt_field_order,
    psbt_disclosure_state,
    sign_p2wpkh_input,
    sign_p2pkh_input,
    sign_p2sh_multisig_input,
    sign_p2tr_input,
    sign_p2tr_script_path_input,
    verify_receiver_detects_outputs,
    verify_no_empty_output_script_headers,
)


def _deterministic_hash(s: str) -> int:
    """Deterministic hash that is stable across Python sessions (unlike hash())."""
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:4], "big") % 1000


NUMS_H = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

# ============================================================================
# Pure PSBT helper functions
# ============================================================================


def _create_psbt(num_inputs: int, num_outputs: int, *, tx_modifiable: bool = False) -> SilentPaymentPsbt:
    """Create a PSBT v2 with the given number of inputs/outputs.

    Uses the PSBT backend's SilentPaymentPsbt.create() which sets standard global fields
    (VERSION, TX_VERSION, INPUT_COUNT, OUTPUT_COUNT, TX_MODIFIABLE), then
    overrides TX_MODIFIABLE to match the test scenario.
    """
    psbt = SilentPaymentPsbt.create(num_inputs, num_outputs)
    psbt.set_tx_modifiable(0x01 if tx_modifiable else 0x00)
    return psbt


def _sorted_outpoints_and_input_map(
    all_inputs: List[Dict],
    eligible_inputs: List[Dict],
) -> tuple:
    """Sort outpoints lexicographically and build eligible input index map.

    Outpoints are from ALL inputs (BIP-352: outpoint_L is the smallest
    outpoint in the transaction). The index map only contains eligible
    inputs for pubkey/ECDH summation.
    """
    outpoints = [(inp["previous_txid"], inp["prevout_index"]) for inp in all_inputs]
    outpoints.sort(key=lambda x: (x[0], x[1]))
    outpoint_to_input = {(inp["previous_txid"], inp["prevout_index"]): inp for inp in eligible_inputs}
    return outpoints, outpoint_to_input


def _sum_pubkeys_in_outpoint_order(
    outpoints: List[tuple],
    outpoint_to_input: Dict,
):
    """Sum input public keys in sorted outpoint order (BIP-352 requirement)."""
    summed = None
    for outpoint in outpoints:
        if outpoint not in outpoint_to_input:
            continue
        pk = outpoint_to_input[outpoint]["public_key"]
        summed = pk if summed is None else summed + pk
    return summed


def _sum_ecdh_shares_for_scan_key(
    outpoints: List[tuple],
    outpoint_to_input: Dict,
    ecdh_data: Dict,
    scan_key_id: str,
) -> tuple:
    """Sum ECDH shares for one scan key in sorted outpoint order.

    Returns (summed_ecdh_point_or_None, coverage_complete) where
    coverage_complete is True only when every outpoint contributed a share.
    """
    inputs_with_ecdh: set = set()
    summed = None
    eligible_outpoints = [op for op in outpoints if op in outpoint_to_input]
    for outpoint in eligible_outpoints:
        inp = outpoint_to_input[outpoint]
        ecdh_key = (inp["input_index"], scan_key_id)
        if ecdh_key in ecdh_data:
            ecdh_result, _ = ecdh_data[ecdh_key]
            inputs_with_ecdh.add(inp["input_index"])
            summed = ecdh_result if summed is None else summed + ecdh_result
    return summed, len(inputs_with_ecdh) == len(eligible_outpoints)


# ============================================================================
# Core Data Structures
# ============================================================================


class InputType(Enum):
    P2WPKH = "p2wpkh"
    P2PKH = "p2pkh"
    P2SH_P2WPKH = "p2sh_p2wpkh"
    P2SH_MULTISIG = "p2sh_multisig"
    P2WSH_MULTISIG = "p2wsh_multisig"
    P2TR = "p2tr"


class OutputType(Enum):
    SILENT_PAYMENT = "silent_payment"
    REGULAR_P2TR = "regular_p2tr"
    REGULAR_P2WPKH = "regular_p2wpkh"
    REGULAR_P2PKH = "regular_p2pkh"


class ValidationResult(Enum):
    VALID = "valid"
    INVALID = "invalid"


@dataclass
class InputSpec:
    """Specification for creating a PSBT input"""

    input_type: InputType
    amount: int
    sequence: int = 0xFFFFFFFE
    # Type-specific parameters
    use_segwit_v2: bool = False
    multisig_threshold: Optional[int] = None
    multisig_pubkey_count: Optional[int] = None
    key_derivation_suffix: str = ""  # For deterministic key generation
    use_nums_tap_internal_key: bool = False  # For testing taproot internal key
    false_nums_claim: bool = False  # Key-path P2TR input whose PSBT claims a NUMS internal key
    eligible_override: Optional[bool] = None  # Force is_eligible regardless of input type
    skip_signing: bool = False  # Force input to remain unsigned even if eligible
    script_pubkey_override: Optional[bytes] = None  # Replace the P2WPKH or P2PKH prevout scriptPubKey
    keyless: bool = False  # No generated key controls the script (e.g. a bare OP_2 override)
    owner: str = "wallet"  # wallet | foreign
    derivation_branch: int = 0
    derivation_index: Optional[int] = None
    mismatch_utxo_script: bool = False
    foreign_origin: bool = False
    omit_utxo: bool = False
    omit_redeem_script: bool = False  # Leave PSBT_IN_REDEEM_SCRIPT out of a P2SH-P2WPKH input
    mismatch_sp_pubkey: bool = False  # Inject a decoy SP pubkey (BIP32_DERIVATION/ECDH/DLEQ/output) that does not match the prevout script
    contribute_foreign_share: bool = False  # Let a foreign input carry an ECDH share and DLEQ proof, as a co-signer would supply
    decoy_first_derivation: bool = False  # Inject an extra non-matching PSBT_IN_BIP32_DERIVATION that sorts before the real key (selection test)
    decoy_same_origin: bool = False  # Give that decoy our own fingerprint and a path we really derive, so only the prevout script tells it apart
    false_nums_leaf: bool = False
    mismatch_redeem_script: bool = False  # P2SH-P2WPKH prevout with a 1-of-1 multisig redeem script, so the input looks ineligible
    negate_key_of: Optional[int] = None  # Use the negation of input N's key, so the two keys sum to the point at infinity (p2wpkh only)
    uncompressed_key: bool = False  # P2PKH prevout committed to the 65-byte key, which BIP-352 leaves out


@dataclass
class OutputSpec:
    """Specification for creating a PSBT output"""

    output_type: OutputType
    amount: int
    # Silent payment specific
    scan_key_id: Optional[str] = None  # References scan key from scenario
    spend_key_id: Optional[str] = None
    label: Optional[int] = None
    force_wrong_script: bool = False  # For testing wrong addresses
    force_k_index: Optional[int] = None
    # Give the output its own spend key. Under a seeded profile the value is only a
    # label: the key is the next BIP-352 account, and how it sorts is not implied.
    spend_derivation_suffix: Optional[str] = None
    # Regular output specific
    add_bip32_derivation: bool = False  # Add PSBT_OUT_BIP32_DERIVATION for change identification
    derivation_index: Optional[int] = None


@dataclass
class ScanKeySpec:
    """Specification for a scan/spend key pair"""

    key_id: str
    derivation_suffix: str = ""  # For deterministic generation


@dataclass
class TestScenario:
    """Complete specification for a test case"""

    description: str
    validation_result: ValidationResult
    inputs: List[InputSpec]
    outputs: List[OutputSpec]
    scan_keys: List[ScanKeySpec]
    task: str = None
    # Stable slug naming what this case is, which consumers map to their own
    # expected behaviour - so their wording never has to live in the vectors
    id: Optional[str] = None
    exclude_material: List[str] = field(
        default_factory=list
    )  # List of material fields to exclude from test vector (e.g. ["inputs", "sp_proofs", "outputs"])

    # control override for invalid tests
    missing_dleq_for_input: Optional[int] = None
    invalid_dleq_for_input: Optional[int] = None
    no_sighash_for_input: Optional[int] = None
    wrong_sighash_for_input: Optional[int] = None
    wrong_sighash_value: int = SIGHASH_NONE  # Sighash type wrong_sighash_for_input declares
    declare_sighash_for_input: Optional[int] = None  # Declare SIGHASH_ALL on an input without a per-input share
    default_sighash_for_input: Optional[int] = None  # P2TR input signed with SIGHASH_DEFAULT
    missing_ecdh_for_input: Optional[int] = None
    wrong_sp_info_size: bool = False
    wrong_sp_label_size: bool = False
    missing_global_dleq: bool = False
    use_global_ecdh: Optional[List[str]] = None  # list of scan key IDs to use global ECDH
    single_signer_shared_key: bool = False  # derive one key for every input (true single-signer, distinct outpoints)
    use_segwit_v2_input: bool = False
    set_tx_modifiable: bool = False
    missing_sp_info_field: bool = False
    wrong_ecdh_share_size: bool = False
    short_ecdh_scan_key: bool = False  # Add a PSBT_IN_SP_ECDH_SHARE keyed by the 32-byte x-only scan key; the valid share stays
    wrong_dleq_proof_size: bool = False
    missing_ecdh_for_scan_key: Optional[str] = None
    missing_dleq_for_scan_key: Optional[str] = None
    invalid_dleq_for_scan_key: Optional[str] = None
    inject_ineligible_ecdh: bool = False
    force_output_script: bool = False
    strip_input_pubkeys_for_input: Optional[int] = None
    invalid_global_dleq: bool = False
    missing_ecdh_for_input_scan_key: Optional[tuple] = None  # (input_index, scan_key_id)
    force_ecdh_for_input_scan_key: Optional[tuple] = None  # (input_index, scan_key_id)
    force_partial_ecdh_output_script: bool = False
    partial_output_script_share_inputs_only: bool = False  # Sum only the share-carrying inputs' pubkeys for that script
    skip_sp_output_script: bool = False  # Leave PSBT_OUT_SCRIPT unset even when coverage is complete
    reverse_k_order: bool = False  # Assign k against the spend-key sort, so every output's k is wrong
    skip_regular_output_script: bool = False
    empty_regular_output_script: bool = False
    input_stage: str = "resolved"  # unresolved | contributed | resolved | malformed
    omit_output_amount: bool = False
    strip_sp_proofs_after_resolution: bool = False
    sign_before_scripts: bool = False
    corrupt_final_redeem: bool = False
    experimental: Optional[str] = None  # what the vector waits on; included only with --include experimental
    include: Optional[str] = None  # an optional set from INCLUDE_CHOICES; included only with --include <set>
    as_psbt_v0: bool = False
    omit_tx_modifiable: bool = False  # Leave PSBT_GLOBAL_TX_MODIFIABLE out, which BIP-370 reads as 0
    # Replace a 33-byte key or share with OFF_CURVE_POINT: ecdh_scan_key (an extra
    # PSBT_IN_SP_ECDH_SHARE keyed by it), ecdh_share, sp_info_scan_key or sp_info_spend_key
    invalid_point: Optional[str] = None


# Compressed encoding whose x-coordinate (5) is not on secp256k1
OFF_CURVE_POINT = b"\x02" + (5).to_bytes(32, "big")

# ============================================================================
# Specialized Input Factories
# ============================================================================


class InputFactory:
    """Creates PSBT inputs based on specifications"""

    # Spend vout 1. vout 0 of the funding transaction is change, so a decoder
    # that ignores the prevout index and reads output 0 sees the wrong script.
    SPENT_OUTPUT_INDEX = 1

    def __init__(self, wallet: Wallet, base_seed: str = "deterministic_test", jade_profile: Optional[JadeKeyProfile] = None):
        self.wallet = wallet
        self.base_seed = base_seed
        self.jade_profile = jade_profile

    def _input_key(
        self, spec: InputSpec, input_index: int, purpose: int, shared_key: bool = False
    ):
        if self.jade_profile is None:
            key_suffix = (
                "shared"
                if shared_key
                else f"{spec.key_derivation_suffix}_{input_index}"
            )
            private_key, public_key = self.wallet.create_key_pair("input", _deterministic_hash(key_suffix))
            return private_key, public_key, None
        # shared_key is one key for every input of this script type, not one key per input index
        if shared_key:
            branch, index = 0, 0
        else:
            branch = spec.derivation_branch
            index = spec.derivation_index if spec.derivation_index is not None else input_index
        material = self.jade_profile.derive(
            purpose, branch, index, foreign=spec.owner == "foreign"
        )
        return material.private_key, material.public_key, material

    def create_input(
        self,
        spec: InputSpec,
        input_index: int,
        scenario: Optional["TestScenario"] = None,
        private_key: Optional[PrivateKey] = None,
    ) -> Dict[str, Any]:
        """Create input based on specification; private_key replaces the derived key"""
        if scenario and scenario.use_segwit_v2_input:
            spec.use_segwit_v2 = True

        if private_key is not None and spec.input_type != InputType.P2WPKH:
            raise ValueError(f"a given private key is only supported for p2wpkh inputs, got {spec.input_type.value}")

        shared_key = bool(scenario and scenario.single_signer_shared_key)
        if spec.uncompressed_key and spec.input_type != InputType.P2PKH:
            raise ValueError(f"uncompressed_key is only supported for p2pkh inputs, got {spec.input_type.value}")
        if spec.input_type == InputType.P2WPKH:
            result = self._create_p2wpkh_input(spec, input_index, shared_key, private_key)
        elif spec.input_type == InputType.P2PKH:
            result = self._create_p2pkh_input(spec, input_index)
        elif spec.input_type == InputType.P2SH_P2WPKH:
            result = self._create_p2sh_p2wpkh_input(spec, input_index)
        elif spec.input_type == InputType.P2SH_MULTISIG:
            result = self._create_p2sh_multisig_input(spec, input_index)
        elif spec.input_type == InputType.P2WSH_MULTISIG:
            result = self._create_p2wsh_multisig_input(spec, input_index)
        elif spec.input_type == InputType.P2TR:
            result = self._create_p2tr_input(spec, input_index)
        else:
            raise ValueError(f"Unknown input type: {spec.input_type}")

        if spec.eligible_override is not None:
            result["is_eligible"] = spec.eligible_override

        if spec.keyless:
            if spec.input_type != InputType.P2PKH:
                raise ValueError(
                    f"keyless is only supported for p2pkh inputs, got {spec.input_type.value}"
                )
            # No generated key controls the script, so none is exposed or disclosed
            result["private_key"] = None
            result["public_key"] = None

        if spec.skip_signing:
            result["skip_signing"] = True

        if spec.contribute_foreign_share:
            result["contribute_foreign_share"] = True

        if spec.foreign_origin and result.get("key_material") is not None:
            result["origin_fingerprint"] = JadeKeyProfile.FOREIGN_FINGERPRINT
        if spec.omit_utxo:
            result["omit_utxo"] = True
        if spec.omit_redeem_script:
            if spec.input_type != InputType.P2SH_P2WPKH:
                raise ValueError(
                    f"omit_redeem_script is only supported for p2sh_p2wpkh inputs, got {spec.input_type.value}"
                )
            result["omit_redeem_script"] = True
        if spec.mismatch_utxo_script:
            self._replace_utxo_script(result, input_index)
        if spec.mismatch_sp_pubkey:
            # Keep the prevout script/UTXO committed to the real key, but swap the
            # pubkey used for all SP computation (BIP32_DERIVATION, ECDH share, DLEQ
            # proof, summed output pubkey) to a decoy. The DLEQ stays valid for the
            # decoy while the decoy does not match the prevout script. Left unsigned
            # since the decoy private key cannot satisfy the real prevout script.
            decoy_suffix = f"{spec.key_derivation_suffix}_{input_index}_decoy"
            decoy_priv, decoy_pub = self.wallet.create_key_pair(
                "input", _deterministic_hash(decoy_suffix)
            )
            result["public_key"] = decoy_pub
            result["private_key"] = decoy_priv
            result["sp_key_decoy"] = True
            result["skip_signing"] = True

        if spec.decoy_first_derivation:
            # Inject an extra, non-matching PSBT_IN_BIP32_DERIVATION alongside the real
            # key. The real key still drives all SP computation and signing; this only
            # tests that a verifier selects the derivation matching the prevout rather
            # than "the first" one. The library serializes same-type fields sorted by
            # keydata, so pick a decoy whose compressed pubkey sorts before the real key
            # to guarantee it appears first.
            key_suffix = f"{spec.key_derivation_suffix}_{input_index}"
            material = result.get("key_material")
            # A taproot derivation names the x-only internal key, not the tweaked
            # output key, and sorts on those 32 bytes
            is_taproot = spec.input_type == InputType.P2TR and material is not None
            real_pubkey_bytes = (
                material.derivation_public_key.bytes_xonly if is_taproot else result["public_key"].bytes
            )
            if is_taproot:
                # Mark the decoy as a script-path key by giving it a leaf hash.
                # The key-path key is the one with none, which is what tells the
                # two apart - the number of derivations does not.
                result["decoy_leaf_hash"] = hashlib.sha256(f"{key_suffix}_decoy_leaf".encode()).digest()
            if spec.decoy_same_origin and material is not None:
                # A decoy under our own fingerprint, on a path we genuinely derive, so
                # it survives keypath validation and reaches the signer as a candidate.
                # Only the prevout script separates it from the key owning the input,
                # which is what a signer selecting on "the first key we can derive"
                # would get wrong.
                purpose = material.path[0] & ~0x80000000
                index = spec.derivation_index if spec.derivation_index is not None else input_index
                candidate = index + 1
                while True:
                    decoy = self.jade_profile.derive(purpose, spec.derivation_branch, candidate)
                    decoy_pub = decoy.derivation_public_key
                    decoy_bytes = decoy_pub.bytes_xonly if is_taproot else decoy_pub.bytes
                    if decoy_bytes < real_pubkey_bytes:
                        result["decoy_derivation_pubkey"] = decoy_bytes
                        result["decoy_derivation_origin"] = decoy.fingerprint + b"".join(
                            child.to_bytes(4, "little") for child in decoy.path
                        )
                        break
                    candidate += 1
            else:
                n = 0
                while True:
                    _, decoy_pub = self.wallet.create_key_pair(
                        "input", _deterministic_hash(f"{key_suffix}_decoy_deriv_{n}")
                    )
                    decoy_bytes = decoy_pub.bytes_xonly if is_taproot else decoy_pub.bytes
                    if decoy_bytes < real_pubkey_bytes:
                        result["decoy_derivation_pubkey"] = decoy_bytes
                        break
                    n += 1

        return result

    def _replace_utxo_script(self, result: Dict[str, Any], input_index: int):
        """Commit the UTXO to a decoy key while retaining the PSBT origin key."""
        _, decoy_pub = self.wallet.create_key_pair("jade_utxo_decoy", input_index)
        input_type = result["input_type"]
        if input_type == InputType.P2PKH:
            script = bytes(key_to_p2pkh_script(decoy_pub.bytes))
        elif input_type == InputType.P2WPKH:
            script = bytes(program_to_witness_script(0, hash160(decoy_pub.bytes)))
        elif input_type == InputType.P2SH_P2WPKH:
            redeem_script = bytes(program_to_witness_script(0, hash160(decoy_pub.bytes)))
            result["redeem_script"] = redeem_script
            script = bytes(script_to_p2sh_script(redeem_script))
        elif input_type == InputType.P2TR:
            script = bytes(output_key_to_p2tr_script(decoy_pub.bytes_xonly))
        else:
            return
        prev_tx = self._create_prev_tx(
            hashlib.sha256(f"{self.base_seed}_mismatch_{input_index}".encode()).digest(),
            result["amount"], script,
        )
        result["script_pubkey"] = script
        result["non_witness_utxo"] = prev_tx
        result["previous_txid"] = hash256(prev_tx)
        if "witness_utxo" in result:
            result["witness_utxo"] = CTxOut(result["amount"], script).serialize()

    def _create_p2wpkh_input(
        self, spec: InputSpec, input_index: int, shared_key: bool = False, private_key: Optional[PrivateKey] = None
    ) -> Dict[str, Any]:
        """Create P2WPKH input"""
        if private_key is not None:
            # Not derived from a wallet, so the input has no key origin
            input_priv, input_pub, material = private_key, PublicKey(int(private_key) * G), None
        else:
            input_priv, input_pub, material = self._input_key(
                spec, input_index, 84, shared_key
            )

        # Create prevout
        prev_input_txid = hashlib.sha256(f"{self.base_seed}_prevout_{input_index}".encode()).digest()

        # P2WPKH witness program. Error injection: use segwit v2 instead of v0.
        segwit_version = 2 if spec.use_segwit_v2 else 0
        script_pubkey = bytes(program_to_witness_script(segwit_version, hash160(input_pub.bytes)))
        if spec.script_pubkey_override is not None:
            script_pubkey = spec.script_pubkey_override
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
        previous_txid = hash256(prev_tx)

        witness_utxo = CTxOut(spec.amount, script_pubkey).serialize()

        result = {
            "input_index": input_index,
            "input_type": InputType.P2WPKH,
            "private_key": input_priv,
            "public_key": input_pub,
            "previous_txid": previous_txid,
            "prevout_index": self.SPENT_OUTPUT_INDEX,
            "script_pubkey": script_pubkey,
            "witness_utxo": witness_utxo,
            "non_witness_utxo": prev_tx,
            "amount": spec.amount,
            "sequence": spec.sequence,
            "is_eligible": True,
        }
        result["owner"] = spec.owner
        if material:
            result["key_material"] = material
        return result

    def _create_p2pkh_input(self, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Create P2PKH input (BIP-352 eligible; public key exposed via BIP32_DERIVATION)"""
        input_priv, input_pub, material = self._input_key(spec, input_index, 44)

        script_pubkey = bytes(key_to_p2pkh_script(input_pub.bytes))
        if spec.uncompressed_key:
            script_pubkey = bytes(key_to_p2pkh_script(input_pub.to_bytes_uncompressed()))
        if spec.script_pubkey_override is not None:
            script_pubkey = spec.script_pubkey_override

        prev_input_txid = hashlib.sha256(f"{self.base_seed}_p2pkh_prevout_{input_index}".encode()).digest()
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
        previous_txid = hash256(prev_tx)

        result = {
            "input_index": input_index,
            "input_type": InputType.P2PKH,
            "private_key": input_priv,
            "public_key": input_pub,
            "previous_txid": previous_txid,
            "prevout_index": self.SPENT_OUTPUT_INDEX,
            "script_pubkey": script_pubkey,
            "non_witness_utxo": prev_tx,
            "amount": spec.amount,
            "sequence": spec.sequence,
            "is_eligible": not spec.uncompressed_key,
        }
        if spec.uncompressed_key:
            result["uncompressed_key"] = True
        result["owner"] = spec.owner
        if material:
            result["key_material"] = material
        return result

    def _create_p2sh_p2wpkh_input(self, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Create P2SH-P2WPKH input (BIP-352 eligible wrapped segwit)"""
        input_priv, input_pub, material = self._input_key(spec, input_index, 49)

        # Redeem script is the inner P2WPKH witness program: OP_0 <20-byte hash>
        redeem_script = bytes(program_to_witness_script(0, hash160(input_pub.bytes)))
        # P2SH scriptPubKey wrapping the redeem script
        script_pubkey = bytes(script_to_p2sh_script(redeem_script))

        prev_input_txid = hashlib.sha256(f"{self.base_seed}_p2sh_p2wpkh_prevout_{input_index}".encode()).digest()
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
        previous_txid = hash256(prev_tx)

        # PSBT_IN_WITNESS_UTXO for P2SH-P2WPKH uses the P2SH scriptPubKey
        witness_utxo = CTxOut(spec.amount, script_pubkey).serialize()

        result = {
            "input_index": input_index,
            "input_type": InputType.P2SH_P2WPKH,
            "private_key": input_priv,
            "public_key": input_pub,
            "previous_txid": previous_txid,
            "prevout_index": self.SPENT_OUTPUT_INDEX,
            "script_pubkey": script_pubkey,
            "redeem_script": redeem_script,
            "witness_utxo": witness_utxo,
            "non_witness_utxo": prev_tx,
            "amount": spec.amount,
            "sequence": spec.sequence,
            "is_eligible": True,
        }
        result["owner"] = spec.owner
        if material:
            result["key_material"] = material
        if spec.mismatch_redeem_script:
            # A non-P2WPKH redeem script that does not hash to the prevout. A Signer
            # that reads eligibility from it alone takes the input as ineligible, so
            # the share and output script are computed without its key.
            result["redeem_script"] = bytes(keys_to_multisig_script([input_pub.bytes], k=1))
            result["is_eligible"] = False
        return result

    def _generate_multisig_keys_and_script(self, spec: InputSpec, input_index: int, purpose: str) -> Tuple[list, bytes]:
        """Generate multisig keys and build OP_CHECKMULTISIG script.

        Returns (keys, multisig_script) where keys is [(priv, pub), ...] and
        multisig_script is OP_M <pubs> OP_N OP_CHECKMULTISIG.
        """
        threshold = spec.multisig_threshold or 2
        pubkey_count = spec.multisig_pubkey_count or 2

        keys = []
        for i in range(pubkey_count):
            if self.jade_profile is not None:
                # m/48'/1'/0'/0/index, distinct from the singlesig receive chain
                material = self.jade_profile.derive(48, 0, input_index * 16 + i)
                priv_key, pub_key = material.private_key, material.public_key
            else:
                key_suffix = f"{spec.key_derivation_suffix}_{input_index}_{i}"
                priv_key, pub_key = self.wallet.create_key_pair(purpose, _deterministic_hash(key_suffix))
            keys.append((priv_key, pub_key))

        script = bytes(keys_to_multisig_script([pub_key.to_bytes_compressed() for _, pub_key in keys], k=threshold))

        return keys, script

    def _multisig_common_fields(self, keys: list, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Build the return-dict fields shared by P2SH and P2WSH multisig inputs."""
        return {
            "input_index": input_index,
            "private_keys": [priv for priv, _ in keys],
            "public_keys": [pub for _, pub in keys],
            "public_key": keys[0][1] if keys else None,
            "multisig_threshold": spec.multisig_threshold or 2,
            "prevout_index": self.SPENT_OUTPUT_INDEX,
            "amount": spec.amount,
            "sequence": spec.sequence,
            "is_eligible": False,
        }

    def _create_p2sh_multisig_input(self, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Create P2SH multisig input"""
        keys, redeem_script = self._generate_multisig_keys_and_script(spec, input_index, "multisig")

        # P2SH scriptPubKey wrapping the multisig redeem script
        script_pubkey = bytes(script_to_p2sh_script(redeem_script))

        # Create non-witness UTXO for P2SH
        prev_input_txid = hashlib.sha256(f"{self.base_seed}_p2sh_prevout_{input_index}".encode()).digest()
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)

        result = self._multisig_common_fields(keys, spec, input_index)
        result.update(
            {
                "input_type": InputType.P2SH_MULTISIG,
                "previous_txid": hash256(prev_tx),
                "script_pubkey": script_pubkey,
                "redeem_script": redeem_script,
                "non_witness_utxo": prev_tx,
            }
        )
        return result

    def _create_p2wsh_multisig_input(self, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Create P2WSH multisig input"""
        keys, witness_script = self._generate_multisig_keys_and_script(spec, input_index, "wsh_multisig")

        # P2WSH scriptPubKey wrapping the multisig witness script
        script_pubkey = bytes(script_to_p2wsh_script(witness_script))

        # Create witness UTXO
        prev_input_txid = hashlib.sha256(f"{self.base_seed}_p2wsh_prevout_{input_index}".encode()).digest()
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
        previous_txid = hash256(prev_tx)

        witness_utxo = CTxOut(spec.amount, script_pubkey).serialize()

        result = self._multisig_common_fields(keys, spec, input_index)
        result.update(
            {
                "input_type": InputType.P2WSH_MULTISIG,
                "previous_txid": previous_txid,
                "script_pubkey": script_pubkey,
                "witness_script": witness_script,
                "witness_utxo": witness_utxo,
                "non_witness_utxo": prev_tx,
            }
        )
        return result

    def _create_p2tr_input(self, spec: InputSpec, input_index: int) -> Dict[str, Any]:
        """Create BIP341-tweaked P2TR input material."""
        key_suffix = f"{spec.key_derivation_suffix}_{input_index}"
        if self.jade_profile is not None:
            index = spec.derivation_index if spec.derivation_index is not None else input_index
            material = self.jade_profile.derive_taproot(
                spec.derivation_branch, index, foreign=spec.owner == "foreign"
            )
            input_priv, input_pub = material.private_key, material.public_key
        else:
            material = None
            key_suffix = f"{spec.key_derivation_suffix}_{input_index}"
            input_priv, input_pub = self.wallet.create_key_pair(
                "input", _deterministic_hash(key_suffix)
            )

        prev_input_txid = hashlib.sha256(f"{self.base_seed}_p2tr_prevout_{input_index}".encode()).digest()

        # Negate private key if pubkey has odd y (BIP340 even-y requirement for lift_x)
        if material is None and int(input_pub.y) % 2 != 0:
            input_priv = PrivateKey(GE.ORDER - int(input_priv))
            input_pub = PublicKey(int(input_priv) * G)

        if spec.use_nums_tap_internal_key:
            # NUMS point as taproot internal key: no key-path private key exists,
            # but a known script path makes the input spendable while keeping it
            # ineligible for Silent Payments. The scriptPubKey commits to H and the
            # leaf, so a verifier can check the claim against the prevout.
            script_priv, script_pub = self.wallet.create_key_pair("tap_script", _deterministic_hash(key_suffix))
            leaf_script = bytes(CScript([script_pub.bytes_xonly, OP_CHECKSIG]))
            taproot_info = taproot_construct(NUMS_H, [("spend", leaf_script)])
            taproot_leaf = taproot_info.leaves["spend"]
            control_block = bytes([taproot_leaf.version | taproot_info.negflag]) + NUMS_H + taproot_leaf.merklebranch
            script_pubkey = bytes(taproot_info.scriptPubKey)
            prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
            previous_txid = hash256(prev_tx)

            witness_utxo = CTxOut(spec.amount, script_pubkey).serialize()
            return {
                "input_index": input_index,
                "input_type": InputType.P2TR,
                "private_key": script_priv,
                "public_key": script_pub,
                "tap_internal_key": NUMS_H,
                "tap_leaf_script": leaf_script,
                "tap_leaf_hash": taproot_leaf.leaf_hash,
                "tap_leaf_version": taproot_leaf.version,
                "tap_control_block": control_block,
                "tap_merkle_root": taproot_info.merkle_root,
                "previous_txid": previous_txid,
                "prevout_index": self.SPENT_OUTPUT_INDEX,
                "script_pubkey": script_pubkey,
                "witness_utxo": witness_utxo,
                "non_witness_utxo": prev_tx,
                "amount": spec.amount,
                "sequence": spec.sequence,
                "is_eligible": False,
            }

        if material is not None:
            # JadeKeyProfile already exposes the parity-normalized BIP341 output key
            # as the directly usable key while retaining the raw child key as origin.
            output_priv = input_priv
            output_pub = input_pub
            tap_internal_xonly = material.derivation_public_key.bytes_xonly
            script_pubkey = bytes(output_key_to_p2tr_script(output_pub.bytes_xonly))
        else:
            # Preserve PW's BIP341 treatment for synthetic workflow inputs.
            taproot_info = taproot_construct(input_pub.bytes_xonly)
            output_priv_int = int.from_bytes(
                tweak_add_privkey(input_priv.bytes, taproot_info.tweak), "big"
            )
            if int((output_priv_int * G).y) % 2 != 0:
                output_priv_int = GE.ORDER - output_priv_int
            tap_internal_xonly = input_pub.bytes_xonly
            output_priv = PrivateKey(output_priv_int)
            output_pub = PublicKey(output_priv_int * G)
            script_pubkey = bytes(taproot_info.scriptPubKey)
        prev_tx = self._create_prev_tx(prev_input_txid, spec.amount, script_pubkey)
        previous_txid = hash256(prev_tx)
        witness_utxo = CTxOut(spec.amount, script_pubkey).serialize()

        tap_merkle_root = None
        is_eligible = True
        if spec.false_nums_claim:
            # The PSBT claims internal key H with a merkle root that does not
            # reproduce the scriptPubKey, so the claim is false and the input
            # stays key-path spendable and eligible. Every silent payment
            # computation below treats it as ineligible, the way a signer that
            # trusts the claim would, so only binding the claim to the prevout
            # catches it.
            tap_internal_xonly = NUMS_H
            tap_merkle_root = hashlib.sha256(f"{key_suffix}_false_nums_merkle_root".encode()).digest()
            is_eligible = False

        result = {
            "input_index": input_index,
            "input_type": InputType.P2TR,
            "private_key": output_priv,
            "public_key": output_pub,
            "tap_internal_key": tap_internal_xonly,
            "tap_merkle_root": tap_merkle_root,
            "previous_txid": previous_txid,
            "prevout_index": self.SPENT_OUTPUT_INDEX,
            "script_pubkey": script_pubkey,
            "witness_utxo": witness_utxo,
            "non_witness_utxo": prev_tx,
            "amount": spec.amount,
            "sequence": spec.sequence,
            "is_eligible": is_eligible,
        }
        if spec.false_nums_leaf:
            script_priv, script_pub = self.wallet.create_key_pair(
                "false_nums_leaf", _deterministic_hash(key_suffix + "_leaf")
            )
            leaf_script = bytes(CScript([script_pub.bytes_xonly, OP_CHECKSIG]))
            result["private_key"] = script_priv
            result["public_key"] = script_pub
            result["tap_leaf_script"] = leaf_script
            result["tap_leaf_version"] = 0xC0
            result["tap_leaf_hash"] = TaggedHash("TapLeaf", bytes([0xC0]) + ser_string(leaf_script))
            result["tap_control_block"] = bytes([0xC0]) + NUMS_H + hashlib.sha256(b"uncommitted-nums-leaf").digest()
            result["is_eligible"] = False
        result["owner"] = spec.owner
        if material:
            result["key_material"] = material
        return result

    def _create_prev_tx(self, prev_input_txid: bytes, amount: int, script_pubkey: bytes) -> bytes:
        """Funding transaction that created this input's prevout.

        vout 0 pays change to a distinct P2WPKH program, with a different
        amount. The spent payment is SPENT_OUTPUT_INDEX, which is not zero.
        The funding input is not itself a checked prevout.
        """
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin.append(CTxIn(COutPoint(uint256_from_str(prev_input_txid), 0), b"", 0xFFFFFFFE))
        change_program = hash160(hashlib.sha256(b"funding-change" + prev_input_txid).digest())
        # A reader that takes output 0 gets the wrong script and the wrong amount
        tx.vout.append(CTxOut(amount + 10_000, bytes(program_to_witness_script(0, change_program))))
        tx.vout.append(CTxOut(amount, bytes(script_pubkey)))
        return tx.serialize_without_witness()


# ============================================================================
# Output Factory
# ============================================================================


class OutputFactory:
    """Creates PSBT outputs based on specifications"""

    def __init__(self, wallet: Wallet, jade_profile: Optional[JadeKeyProfile] = None):
        self.wallet = wallet
        self.jade_profile = jade_profile

    def create_output(self, spec: OutputSpec, output_index: int, scan_keys: Dict[str, tuple]) -> Dict[str, Any]:
        """Create output based on specification"""
        if spec.output_type == OutputType.SILENT_PAYMENT:
            return self._create_silent_payment_output(spec, output_index, scan_keys)
        elif spec.output_type == OutputType.REGULAR_P2TR:
            return self._create_regular_p2tr_output(spec, output_index)
        elif spec.output_type == OutputType.REGULAR_P2WPKH:
            return self._create_regular_p2wpkh_output(spec, output_index)
        elif spec.output_type == OutputType.REGULAR_P2PKH:
            return self._create_regular_p2pkh_output(spec, output_index)
        else:
            raise ValueError(f"Unknown output type: {spec.output_type}")

    def _create_silent_payment_output(
        self, spec: OutputSpec, output_index: int, scan_keys: Dict[str, tuple]
    ) -> Dict[str, Any]:
        """Create silent payment output"""
        if not spec.scan_key_id or spec.scan_key_id not in scan_keys:
            raise ValueError("Silent payment output requires valid scan_key_id")

        scan_pub, spend_pub = scan_keys[spec.scan_key_id]

        if spec.spend_derivation_suffix is not None:
            if self.jade_profile is not None:
                # The spend key of the next account after the scan keys, allocated in
                # output order, so a wallet reaches it the same way as a scan key.
                _, spend = self.jade_profile.bip352_scan_spend(self.next_account)
                self.next_account += 1
                spend_pub = spend.public_key
            else:
                spend_seed = _deterministic_hash(f"spend_{spec.spend_derivation_suffix}")
                _, spend_pub = self.wallet.create_key_pair("spend", spend_seed)

        return {
            "output_index": output_index,
            "output_type": OutputType.SILENT_PAYMENT,
            "amount": spec.amount,
            "scan_pubkey": scan_pub,
            "base_spend_pubkey": spend_pub,
            "label": spec.label,
            "force_wrong_script": spec.force_wrong_script,
            "force_k_index": spec.force_k_index,
        }

    def _create_regular_p2tr_output(self, spec: OutputSpec, output_index: int) -> Dict[str, Any]:
        """Create regular P2TR output"""
        if spec.add_bip32_derivation:
            raise ValueError(
                "add_bip32_derivation is not supported for p2tr outputs: taproot "
                "requires PSBT_OUT_TAP_BIP32_DERIVATION (0x07), which is not implemented"
            )
        # Simple P2TR output for testing
        output_script = bytes(
            output_key_to_p2tr_script(hashlib.sha256(f"regular_p2tr_{output_index}".encode()).digest())
        )

        return {
            "output_index": output_index,
            "output_type": OutputType.REGULAR_P2TR,
            "amount": spec.amount,
            "script": output_script,
        }

    def _create_regular_p2wpkh_output(self, spec: OutputSpec, output_index: int) -> Dict[str, Any]:
        """Create regular P2WPKH output"""
        # Derive a real key so the scriptPubKey and any PSBT_OUT_BIP32_DERIVATION
        # describe the same output (hash160(change_pub) == witness program).
        if self.jade_profile is None:
            _, change_pub = self.wallet.create_key_pair("change_p2wpkh", output_index)
            material = None
        else:
            index = spec.derivation_index if spec.derivation_index is not None else output_index
            material = self.jade_profile.derive(84, 1, index)
            change_pub = material.public_key
        output_script = bytes(program_to_witness_script(0, hash160(change_pub.bytes)))

        result = {
            "output_index": output_index,
            "output_type": OutputType.REGULAR_P2WPKH,
            "amount": spec.amount,
            "script": output_script,
            "change_pubkey": change_pub,
            "add_bip32_derivation": spec.add_bip32_derivation,
        }
        if material is not None:
            result["key_material"] = material
        return result

    def _create_regular_p2pkh_output(self, spec: OutputSpec, output_index: int) -> Dict[str, Any]:
        if self.jade_profile is None:
            _, change_pub = self.wallet.create_key_pair("change_p2pkh", output_index)
            material = None
        else:
            index = spec.derivation_index if spec.derivation_index is not None else 1
            material = self.jade_profile.derive(44, 1, index)
            change_pub = material.public_key
        result = {
            "output_index": output_index,
            "output_type": OutputType.REGULAR_P2PKH,
            "amount": spec.amount,
            "script": bytes(key_to_p2pkh_script(change_pub.bytes)),
            "change_pubkey": change_pub,
            "add_bip32_derivation": spec.add_bip32_derivation,
        }
        if material is not None:
            result["key_material"] = material
        return result


# ============================================================================
# PSBT Builder
# ============================================================================


class PSBTBuilder:
    """Builds PSBTs from test scenarios"""

    def __init__(self, wallet: Wallet, base_seed: str = "deterministic_test", jade_profile: Optional[JadeKeyProfile] = None):
        self.wallet = wallet
        self.base_seed = base_seed
        self.input_factory = InputFactory(wallet, base_seed, jade_profile)
        self.output_factory = OutputFactory(wallet, jade_profile)

    def build_psbt(self, scenario: TestScenario) -> Dict[str, Any]:
        """Build a complete PSBT from a test scenario"""
        # Create base PSBT structure
        psbt = self._create_psbt_base(len(scenario.inputs), len(scenario.outputs), scenario)

        # Generate scan keys deterministically
        scan_keys = self._generate_scan_keys(scenario.scan_keys)

        # Create inputs
        input_data = []
        for i, input_spec in enumerate(scenario.inputs):
            private_key = None
            if input_spec.negate_key_of is not None:
                negated = input_data[input_spec.negate_key_of]["private_key"]
                private_key = PrivateKey(GE.ORDER - int(negated))
            input_info = self.input_factory.create_input(input_spec, i, scenario, private_key)
            input_data.append(input_info)
            self._add_input_to_psbt(psbt, input_info)

        # Create outputs
        output_data = []
        for i, output_spec in enumerate(scenario.outputs):
            output_info = self.output_factory.create_output(output_spec, i, scan_keys)
            output_data.append(output_info)

        # Compute ECDH shares for silent payment outputs
        ecdh_data = (
            {} if scenario.input_stage == "unresolved"
            else self._compute_ecdh_shares(input_data, scan_keys, scenario)
        )

        # Add ECDH shares to PSBT (with error injection); track which inputs get signed
        signed_input_indices: set = set()
        self._add_ecdh_shares_to_psbt(psbt, ecdh_data, scenario, input_data, scan_keys, signed_input_indices)

        # Error injection: strip BIP32_DERIVATION from specified input
        if scenario.strip_input_pubkeys_for_input is not None:
            idx = scenario.strip_input_pubkeys_for_input
            remove_raw_input_fields_by_type(psbt, idx, PSBTKeyType.PSBT_IN_BIP32_DERIVATION)

        # Compute and add outputs to PSBT; collect finalized scripts for signing
        finalized_outputs = self._add_outputs_to_psbt(psbt, output_data, input_data, ecdh_data, scenario, scan_keys)

        if scenario.strip_sp_proofs_after_resolution:
            for input_info in input_data:
                idx = input_info["input_index"]
                remove_raw_input_fields_by_type(psbt, idx, PSBTKeyType.PSBT_IN_SP_ECDH_SHARE)
                remove_raw_input_fields_by_type(psbt, idx, PSBTKeyType.PSBT_IN_SP_DLEQ)

        # Auto-sign all eligible inputs when output scripts are complete
        if self._should_auto_sign(scenario) or scenario.sign_before_scripts:
            for input_info in input_data:
                if self._should_sign_input(input_info):
                    self._sign_single_input(
                        psbt, input_info, input_data, finalized_outputs, input_info["input_index"],
                        sighash_type=(
                            SIGHASH_DEFAULT
                            if scenario.default_sighash_for_input == input_info["input_index"]
                            else SIGHASH_ALL
                        ),
                    )
                    signed_input_indices.add(input_info["input_index"])
            if not scenario.set_tx_modifiable:
                psbt.set_tx_modifiable(0x00)

        # Self-check valid scenarios from the receiver side (independent oracle).
        if scenario.validation_result == ValidationResult.VALID:
            verify_receiver_detects_outputs(input_data, output_data, self.scan_privs)

        # Build result structure
        return {
            "psbt": psbt,
            "input_data": input_data,
            "output_data": output_data,
            "scan_keys": scan_keys,
            "ecdh_data": ecdh_data,
            "finalized_outputs": finalized_outputs,
            "scenario": scenario,
            "signed_input_indices": signed_input_indices,
        }

    def _create_psbt_base(self, num_inputs: int, num_outputs: int, scenario: TestScenario) -> SilentPaymentPsbt:
        """Create PSBT v2 base structure"""
        return _create_psbt(
            num_inputs,
            num_outputs,
            tx_modifiable=scenario.set_tx_modifiable,
        )

    def _generate_scan_keys(self, scan_key_specs: List[ScanKeySpec]) -> Dict[str, tuple]:
        """Generate scan/spend key pairs deterministically.

        Also records the scan private key for each scan public key in
        self.scan_privs (keyed by compressed scan pubkey bytes) so labeled
        spend keys can be computed with the correct scan key. The map is reset
        on every call since the builder is reused across scenarios.
        """
        scan_keys = {}
        self.scan_privs: Dict[bytes, PrivateKey] = {}
        profile = self.input_factory.jade_profile
        next_account = 1

        for spec in scan_key_specs:
            if profile is not None:
                # default is account 0; every other scan key is the next account
                # of the same wallet. scan m/352'/1'/account'/1'/0, spend .../0'/0
                if spec.key_id == "default":
                    account = 0
                else:
                    account = next_account
                    next_account += 1
                scan, spend = profile.bip352_scan_spend(account)
                scan_priv, scan_pub, spend_pub = scan.private_key, scan.public_key, spend.public_key
                scan_keys[spec.key_id] = (scan_pub, spend_pub)
            elif spec.key_id == "default":
                # Use wallet's default keys
                scan_priv, scan_pub = self.wallet.scan_priv, self.wallet.scan_pub
                scan_keys[spec.key_id] = (scan_pub, self.wallet.spend_pub)
            else:
                # Generate deterministic keys
                seed_suffix = _deterministic_hash(f"{spec.key_id}_{spec.derivation_suffix}")
                scan_priv, scan_pub = self.wallet.create_key_pair("scan", seed_suffix)
                _, spend_pub = self.wallet.create_key_pair("spend", seed_suffix)
                scan_keys[spec.key_id] = (scan_pub, spend_pub)

            self.scan_privs[scan_pub.to_bytes_compressed()] = scan_priv

        # Outputs with their own spend key take the accounts after the scan keys
        self.output_factory.next_account = next_account
        return scan_keys

    @staticmethod
    def _input_origin_value(input_info: Dict[str, Any], *, taproot: bool = False) -> bytes:
        material = input_info.get("key_material")
        # A taproot origin leads with its leaf hash count, zero for the key-path key
        prefix = b"\x00" if taproot else b""
        if material is None:
            return prefix + struct.pack("<I", 0x80000000) + struct.pack("<I", input_info["input_index"])
        path = b"".join(child.to_bytes(4, "little") for child in material.path)
        fingerprint = input_info.get("origin_fingerprint", material.fingerprint)
        return prefix + fingerprint + path

    def _add_input_derivation(self, psbt: SilentPaymentPsbt, idx: int, input_info: Dict[str, Any]):
        material = input_info.get("key_material")
        if input_info["input_type"] == InputType.P2TR and material is not None:
            decoy = input_info.get("decoy_derivation_pubkey")
            if decoy is not None:
                # A script-path key, named by the leaf it belongs to. The input
                # is still key-path spendable: no leaf script and no merkle root
                # are present, and the key-path key is the one with no leaf hash.
                add_raw_input_field(
                    psbt, idx, PSBTKeyType.PSBT_IN_TAP_BIP32_DERIVATION,
                    decoy,
                    b"\x01" + input_info["decoy_leaf_hash"]
                    + input_info.get(
                        "decoy_derivation_origin",
                        struct.pack("<I", 0x80000000) + struct.pack("<I", 0xFF),
                    ),
                )
            add_raw_input_field(
                psbt, idx, PSBTKeyType.PSBT_IN_TAP_BIP32_DERIVATION,
                material.derivation_public_key.bytes_xonly,
                self._input_origin_value(input_info, taproot=True),
            )
            return
        if input_info["input_type"] == InputType.P2TR and input_info["tap_internal_key"] != NUMS_H:
            # BIP-371: a signer finds its key-path key by the internal key, with no
            # leaf hashes, and applies the TapTweak itself
            add_raw_input_field(
                psbt, idx, PSBTKeyType.PSBT_IN_TAP_BIP32_DERIVATION,
                input_info["tap_internal_key"],
                self._input_origin_value(input_info, taproot=True),
            )
            return
        decoy = input_info.get("decoy_derivation_pubkey")
        if decoy is not None:
            add_raw_input_field(
                psbt,
                idx,
                PSBTKeyType.PSBT_IN_BIP32_DERIVATION,
                decoy,
                input_info.get(
                    "decoy_derivation_origin",
                    struct.pack("<I", 0x80000000) + struct.pack("<I", 0xFF),
                ),
            )
        add_raw_input_field(
            psbt, idx, PSBTKeyType.PSBT_IN_BIP32_DERIVATION,
            self._input_pubkey_bytes(input_info),
            self._input_origin_value(input_info),
        )

    @staticmethod
    def _input_pubkey_bytes(input_info: Dict[str, Any]) -> bytes:
        """The serialized key the prevout script commits to."""
        if input_info.get("uncompressed_key"):
            return input_info["public_key"].to_bytes_uncompressed()
        return input_info["public_key"].bytes

    def _add_input_utxo(self, psbt, idx: int, input_info: Dict[str, Any], key_type, value: bytes):
        """Add a UTXO field, unless the scenario omits the input's UTXO.

        Skipping the add is the only way to leave it out with every backend: spdk_psbt
        keeps known field types structurally, so removing the raw field afterwards
        does not take it out of the serialized psbt.
        """
        if input_info.get("omit_utxo"):
            return
        add_raw_input_field(psbt, idx, key_type, b"", value)

    def _add_input_to_psbt(self, psbt: SilentPaymentPsbt, input_info: Dict[str, Any]):
        """Add input fields to PSBT based on input type"""
        idx = input_info["input_index"]
        input_type = input_info["input_type"]

        # Add common fields
        add_raw_input_field(psbt, idx, PSBTKeyType.PSBT_IN_PREVIOUS_TXID, b"", input_info["previous_txid"])
        add_raw_input_field(
            psbt,
            idx,
            PSBTKeyType.PSBT_IN_OUTPUT_INDEX,
            b"",
            struct.pack("<I", input_info["prevout_index"]),
        )
        add_raw_input_field(
            psbt,
            idx,
            PSBTKeyType.PSBT_IN_SEQUENCE,
            b"",
            struct.pack("<I", input_info["sequence"]),
        )

        if input_type == InputType.P2WPKH:
            # A segwit v0 signature commits only to its own input's amount, so
            # signers want the full previous transaction too (BIP174). A segwit
            # v2 injection keeps the witness UTXO alone.
            if input_info["script_pubkey"][0] == 0x00:
                self._add_input_utxo(
                    psbt,
                    idx,
                    input_info,
                    PSBTKeyType.PSBT_IN_NON_WITNESS_UTXO,
                    input_info["non_witness_utxo"],
                )
            # Add witness UTXO and BIP32 derivation
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_WITNESS_UTXO,
                input_info["witness_utxo"],
            )
            self._add_input_derivation(psbt, idx, input_info)

        elif input_type == InputType.P2PKH:
            # Non-witness UTXO (full prev tx) + BIP32 derivation to expose public key
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_NON_WITNESS_UTXO,
                input_info["non_witness_utxo"],
            )
            if input_info["public_key"] is not None:
                self._add_input_derivation(psbt, idx, input_info)

        elif input_type == InputType.P2SH_P2WPKH:
            # Both non-witness UTXO (full prev tx) and witness UTXO (P2SH scriptPubKey),
            # plus the redeem script and BIP32 derivation to expose the public key
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_NON_WITNESS_UTXO,
                input_info["non_witness_utxo"],
            )
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_WITNESS_UTXO,
                input_info["witness_utxo"],
            )
            if not input_info.get("omit_redeem_script"):
                add_raw_input_field(
                    psbt,
                    idx,
                    PSBTKeyType.PSBT_IN_REDEEM_SCRIPT,
                    b"",
                    input_info["redeem_script"],
                )
            self._add_input_derivation(psbt, idx, input_info)

        elif input_type == InputType.P2SH_MULTISIG:
            # Add non-witness UTXO and redeem script
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_NON_WITNESS_UTXO,
                input_info["non_witness_utxo"],
            )
            add_raw_input_field(
                psbt,
                idx,
                PSBTKeyType.PSBT_IN_REDEEM_SCRIPT,
                b"",
                input_info["redeem_script"],
            )

        elif input_type == InputType.P2WSH_MULTISIG:
            # Add witness UTXO and witness script
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_WITNESS_UTXO,
                input_info["witness_utxo"],
            )
            add_raw_input_field(
                psbt,
                idx,
                PSBTKeyType.PSBT_IN_WITNESS_SCRIPT,
                b"",
                input_info["witness_script"],
            )

        elif input_type == InputType.P2TR:
            # Add witness UTXO and taproot internal key
            self._add_input_utxo(
                psbt,
                idx,
                input_info,
                PSBTKeyType.PSBT_IN_WITNESS_UTXO,
                input_info["witness_utxo"],
            )
            material = input_info.get("key_material")
            tap_key = input_info.get(
                "tap_internal_key",
                material.derivation_public_key.bytes_xonly if material else input_info["public_key"].bytes_xonly,
            )
            add_raw_input_field(
                psbt,
                idx,
                PSBTKeyType.PSBT_IN_TAP_INTERNAL_KEY,
                b"",
                tap_key,
            )
            if input_info.get("tap_merkle_root") is not None:
                add_raw_input_field(
                    psbt,
                    idx,
                    PSBTKeyType.PSBT_IN_TAP_MERKLE_ROOT,
                    b"",
                    input_info["tap_merkle_root"],
                )
            if input_info.get("key_material") is not None or tap_key != NUMS_H:
                self._add_input_derivation(psbt, idx, input_info)

    def _dleq_aux_rand(self, scan_key_id: str, input_idx: Optional[int] = None) -> bytes:
        """Deterministic DLEQ proof randomness for a (scan key[, input]) pair.

        Shared so the workflow generator can publish the same randomness it used,
        letting a reference Signer reproduce the proof instead of trusting it.
        """
        if input_idx is None:
            return hashlib.sha256(f"{self.base_seed}_global_dleq_{scan_key_id}".encode()).digest()
        return hashlib.sha256(f"{self.base_seed}_dleq_{input_idx}_{scan_key_id}".encode()).digest()

    def _compute_ecdh_shares(
        self,
        input_data: List[Dict],
        scan_keys: Dict[str, tuple],
        scenario: TestScenario,
    ) -> Dict:
        """Compute ECDH shares for eligible inputs"""
        ecdh_shares = {}  # (input_idx, scan_key_id) -> (ecdh_result, dleq_proof)

        # A signer contributes shares only for the inputs it owns. contribute_foreign_share
        # opts a foreign input in, standing in for the share a co-signer would have supplied.
        eligible_inputs = [
            inp for inp in input_data
            if inp["is_eligible"]
            and (inp.get("owner", "wallet") == "wallet" or inp.get("contribute_foreign_share", False))
        ]

        for input_info in eligible_inputs:
            input_idx = input_info["input_index"]

            # Error injection says to skip this input
            if scenario.missing_ecdh_for_input == input_idx:
                continue

            private_key = input_info["private_key"]

            for scan_key_id, (scan_pub, _) in scan_keys.items():
                # Skip ECDH for specific scan key (affects all inputs)
                if scenario.missing_ecdh_for_scan_key == scan_key_id:
                    continue

                # Skip ECDH for a specific (input, scan_key) pair only
                if (
                    scenario.missing_ecdh_for_input_scan_key is not None
                    and scenario.missing_ecdh_for_input_scan_key == (input_idx, scan_key_id)
                ):
                    continue

                # Compute ECDH share
                ecdh_result = private_key * scan_pub

                # Generate DLEQ proof (with potential Error injection)
                if scenario.invalid_dleq_for_input == input_idx or scenario.invalid_dleq_for_scan_key == scan_key_id:
                    # Use wrong private key for invalid proof
                    wrong_priv, _ = self.wallet.create_key_pair("wrong", 999)
                    dleq_proof = spdk_psbt.dleq_generate_proof(
                        wrong_priv.bytes, scan_pub.bytes, self.wallet.random_bytes(32)
                    )
                elif scenario.missing_dleq_for_input == input_idx or scenario.missing_dleq_for_scan_key == scan_key_id:
                    dleq_proof = None
                else:
                    # Normal valid proof
                    random_bytes = self._dleq_aux_rand(scan_key_id, input_idx)
                    dleq_proof = spdk_psbt.dleq_generate_proof(private_key.bytes, scan_pub.bytes, random_bytes)

                    # Error injection: Wrong DLEQ proof size
                    if scenario.wrong_dleq_proof_size:
                        dleq_proof = dleq_proof[:63]  # Truncate to wrong size

                ecdh_shares[(input_idx, scan_key_id)] = (ecdh_result, dleq_proof)

        return ecdh_shares

    def _add_ecdh_shares_to_psbt(
        self,
        psbt: SilentPaymentPsbt,
        ecdh_data: Dict,
        scenario: TestScenario,
        input_data: List[Dict],
        scan_keys: Dict[str, tuple],
        signed_input_indices: Optional[set] = None,
    ):
        """Add ECDH shares and DLEQ proofs to PSBT"""
        global_scan_keys = scenario.use_global_ecdh or []

        if global_scan_keys:
            global_ecdh = {k: v for k, v in ecdh_data.items() if k[1] in global_scan_keys}
            if global_ecdh:
                self._add_global_ecdh_shares(psbt, global_ecdh, scenario, input_data, scan_keys)

        per_input_ecdh = {
            k: v
            for k, v in ecdh_data.items()
            if k[1] not in global_scan_keys
            or (scenario.force_ecdh_for_input_scan_key is not None and k == scenario.force_ecdh_for_input_scan_key)
        }
        if per_input_ecdh:
            self._add_per_input_ecdh_shares(psbt, per_input_ecdh, scenario, input_data, scan_keys, signed_input_indices)

        # Inputs that received a per-input share, in first-seen order, then any
        # input a scenario targets directly, such as an ineligible one
        sighash_inputs = dict.fromkeys(
            input_idx for input_idx, scan_key_id in per_input_ecdh if scan_key_id in scan_keys
        )
        for input_idx in (scenario.wrong_sighash_for_input, scenario.declare_sighash_for_input):
            if input_idx is not None:
                sighash_inputs[input_idx] = None
        for input_idx in sighash_inputs:
            self._add_input_sighash(psbt, scenario, input_data, input_idx, signed_input_indices)

        # Error injection: Add ECDH share for ineligible input (only when explicitly requested)
        if scenario.inject_ineligible_ecdh:
            self._inject_ineligible_input_ecdh_shares(psbt, input_data, scan_keys)

    def _find_input_info_by_index(self, input_data: List[Dict], input_idx: int) -> Optional[Dict]:
        """Find input info by index"""
        for input_info in input_data:
            if input_info.get("input_index") == input_idx:
                return input_info
        return None

    def _add_per_input_ecdh_shares(
        self,
        psbt: SilentPaymentPsbt,
        ecdh_data: Dict,
        scenario: TestScenario,
        input_data: List[Dict],
        scan_keys: Dict[str, tuple],
        signed_input_indices: Optional[set] = None,
    ):
        """Add per-input ECDH shares"""

        for (input_idx, scan_key_id), (ecdh_result, dleq_proof) in ecdh_data.items():
            if scan_key_id not in scan_keys:
                continue

            scan_pub = scan_keys[scan_key_id][0]

            # Add ECDH share with potential Error injection
            ecdh_bytes = ecdh_result.to_bytes_compressed()
            if scenario.wrong_ecdh_share_size:
                ecdh_bytes = ecdh_bytes[:32]  # Wrong size: 32 instead of 33 bytes
            if scenario.invalid_point == "ecdh_share":
                ecdh_bytes = OFF_CURVE_POINT

            add_raw_input_field(psbt, input_idx, PSBTKeyType.PSBT_IN_SP_ECDH_SHARE, scan_pub.bytes, ecdh_bytes)
            if scenario.invalid_point == "ecdh_scan_key":
                # Extra share whose scan key keydata is not a point; the valid share stays
                add_raw_input_field(psbt, input_idx, PSBTKeyType.PSBT_IN_SP_ECDH_SHARE, OFF_CURVE_POINT, ecdh_bytes)
            if scenario.short_ecdh_scan_key:
                add_raw_input_field(psbt, input_idx, PSBTKeyType.PSBT_IN_SP_ECDH_SHARE, scan_pub.bytes[1:], ecdh_bytes)

            # Add DLEQ proof (if not missing due to Error injection)
            if dleq_proof is not None:
                add_raw_input_field(psbt, input_idx, PSBTKeyType.PSBT_IN_SP_DLEQ, scan_pub.bytes, dleq_proof)

    def _add_input_sighash(
        self,
        psbt: SilentPaymentPsbt,
        scenario: TestScenario,
        input_data: List[Dict],
        input_idx: int,
        signed_input_indices: Optional[set] = None,
    ):
        """Add PSBT_IN_SIGHASH_TYPE to one input, and sign it when a scenario
        needs a signature present before the output scripts are set"""
        sighash_type = (
            scenario.wrong_sighash_value
            if scenario.wrong_sighash_for_input == input_idx
            else SIGHASH_ALL
        )
        if scenario.default_sighash_for_input == input_idx:
            sighash_type = SIGHASH_DEFAULT
        sighash_field = struct.pack("<I", sighash_type)
        # no_sighash_for_input omits the field only; combined with
        # wrong_sighash_for_input the input still signs SIGHASH_NONE
        if scenario.no_sighash_for_input != input_idx:
            add_raw_input_field(psbt, input_idx, PSBTKeyType.PSBT_IN_SIGHASH_TYPE, b"", sighash_field)

        # A segwit v2 input is left unsigned: no signature message is
        # defined for it, and the check does not need a signature.
        # Partially sign to support correct detection at signed stage.
        # SIGHASH_NONE does not commit to the intentionally empty outputs, so any
        # other wrong_sighash_value is declared only.
        if scenario.wrong_sighash_for_input == input_idx and sighash_type == SIGHASH_NONE:
            input_info = self._find_input_info_by_index(input_data, input_idx)
            if input_info and self._should_sign_input(input_info):
                self._sign_single_input(
                    psbt,
                    input_info,
                    input_data,
                    [],
                    input_idx,
                    sighash_type=sighash_type,
                )
                if signed_input_indices is not None:
                    signed_input_indices.add(input_idx)

    def _compute_global_dleq_proof(self, scan_key_id: str, summed_private_key, scan_pub) -> bytes:
        """Compute a global DLEQ proof for a scan key using the summed private key"""
        random_bytes = self._dleq_aux_rand(scan_key_id)
        return spdk_psbt.dleq_generate_proof(summed_private_key.bytes, scan_pub.bytes, random_bytes)

    def _should_auto_sign(self, scenario: TestScenario) -> bool:
        """Return True if all eligible inputs should be signed after output scripts are set.

        Signing is appropriate only when PSBT_OUT_SCRIPT has been correctly computed
        for every silent payment output (i.e., no error injection interferes with
        script computation or validity).
        """
        return not any(
            [
                scenario.input_stage != "resolved",
                scenario.force_output_script,
                scenario.force_partial_ecdh_output_script,
                scenario.wrong_sighash_for_input is not None,
                scenario.use_segwit_v2_input,
                scenario.missing_ecdh_for_input is not None,
                scenario.missing_ecdh_for_scan_key is not None,
                scenario.missing_ecdh_for_input_scan_key is not None,
                any(out.force_wrong_script for out in scenario.outputs),
            ]
        )

    def _should_sign_input(self, input_info: Dict[str, Any], *, incoming: bool = True) -> bool:
        """Return True when this input has spend material the generator can sign.

        The incoming PSBT is a snapshot of what happened before the acting party, so
        skip_signing decides and a co-signer's (foreign) input may already be signed.
        The expected post-signer PSBT adds only the acting party's (wallet) signatures.
        """
        if incoming:
            if input_info.get("skip_signing", False):
                return False
        elif input_info.get("owner", "wallet") != "wallet":
            return False
        return (
            input_info.get("is_eligible", False)
            or input_info.get("input_type") in (InputType.P2SH_MULTISIG, InputType.P2SH_P2WPKH)
            or input_info.get("uncompressed_key", False)
            or "tap_leaf_script" in input_info
        )

    def add_expected_signatures(self, psbt_data: Dict[str, Any]) -> Tuple[bytes, set]:
        """Return the post-signer PSBT, ignoring incoming-state skip_signing flags."""
        scenario = psbt_data["scenario"]
        if not self._should_auto_sign(scenario):
            return normalize_psbt_field_order(psbt_data["psbt"].serialize()), set(psbt_data["signed_input_indices"])

        psbt = SilentPaymentPsbt.deserialize(psbt_data["psbt"].serialize())
        signed_input_indices = set(psbt_data["signed_input_indices"])
        for input_info in psbt_data["input_data"]:
            input_index = input_info["input_index"]
            if input_index in signed_input_indices:
                continue
            if self._should_sign_input(input_info, incoming=False):
                self._sign_single_input(
                    psbt,
                    input_info,
                    psbt_data["input_data"],
                    psbt_data["finalized_outputs"],
                    input_index,
                )
                signed_input_indices.add(input_index)

        if not scenario.set_tx_modifiable:
            psbt.set_tx_modifiable(0x00)
        return normalize_psbt_field_order(psbt.serialize()), signed_input_indices

    def _sign_single_input(
        self,
        psbt: SilentPaymentPsbt,
        input_info: Dict,
        input_data: List[Dict],
        output_data: List[Dict],
        input_idx: int,
        sighash_type: int = SIGHASH_ALL,
    ):
        """Sign a single input and add the appropriate PSBT signature field.

        For SIGHASH_NONE error-injection tests, output_data may be empty because
        the signature does not commit to outputs.
        For valid test vectors, pass the real output_data so the sighash commits
        to the correct outputs.
        """
        input_type = input_info.get("input_type")

        # Build UTXO list from all inputs (needed for sighash computation)
        utxos = []
        for inp in input_data:
            utxos.append(
                UTXO(
                    txid=inp["previous_txid"].hex(),
                    vout=inp["prevout_index"],
                    amount=inp["amount"],
                    script_pubkey=inp.get("script_pubkey", b"").hex(),
                    private_key=inp.get("private_key"),
                    sequence=inp.get("sequence", 0xFFFFFFFE),
                )
            )

        # Build output list for sighash commitment.
        # _add_outputs_to_psbt produces dicts with key "script_pubkey" (hex string).
        outputs = []
        for out in output_data:
            script = out.get("script_pubkey", "")
            outputs.append(
                {
                    "amount": out["amount"],
                    "script_pubkey": script.hex() if isinstance(script, bytes) else script,
                }
            )

        assert sighash_type != SIGHASH_DEFAULT or input_type == InputType.P2TR, (
            "SIGHASH_DEFAULT is only defined for taproot inputs"
        )
        if input_type == InputType.P2SH_MULTISIG:
            signatures = sign_p2sh_multisig_input(
                private_keys=[int(key) for key in input_info["private_keys"]],
                inputs=utxos,
                outputs=outputs,
                input_index=input_idx,
                redeem_script=input_info["redeem_script"],
                threshold=input_info["multisig_threshold"],
                sighash_type=sighash_type,
            )
            for pubkey, signature in zip(input_info["public_keys"], signatures):
                add_raw_input_field(
                    psbt,
                    input_idx,
                    PSBTKeyType.PSBT_IN_PARTIAL_SIG,
                    pubkey.bytes,
                    signature,
                )
            return

        if "tap_leaf_script" in input_info:
            signature = sign_p2tr_script_path_input(
                private_key=int(input_info["private_key"]),
                inputs=utxos,
                outputs=outputs,
                input_index=input_idx,
                leaf_script=input_info["tap_leaf_script"],
                sighash_type=sighash_type,
            )
            add_raw_input_field(
                psbt,
                input_idx,
                PSBTKeyType.PSBT_IN_TAP_SCRIPT_SIG,
                input_info["public_key"].bytes_xonly + input_info["tap_leaf_hash"],
                signature,
            )
            add_raw_input_field(
                psbt,
                input_idx,
                PSBTKeyType.PSBT_IN_TAP_LEAF_SCRIPT,
                input_info["tap_control_block"],
                input_info["tap_leaf_script"] + bytes([input_info["tap_leaf_version"]]),
            )
            return

        if input_type == InputType.P2TR:
            signature = sign_p2tr_input(
                private_key=int(input_info["private_key"]),
                inputs=utxos,
                outputs=outputs,
                input_index=input_idx,
                sighash_type=sighash_type,
            )
            add_raw_input_field(
                psbt,
                input_idx,
                PSBTKeyType.PSBT_IN_TAP_KEY_SIG,
                b"",
                signature,
            )
            return

        if input_type == InputType.P2PKH:
            # P2PKH scriptPubKey: OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG
            pubkey_hash = input_info["script_pubkey"][3:-2]
        elif input_type == InputType.P2SH_P2WPKH:
            # Inner P2WPKH redeem_script: OP_0 <20-byte hash>
            pubkey_hash = input_info["redeem_script"][2:]
        else:
            # P2WPKH: hash the key, since script_pubkey may be overridden
            pubkey_hash = hash160(input_info["public_key"].bytes)

        if input_type == InputType.P2PKH:
            signature = sign_p2pkh_input(
                private_key=int(input_info["private_key"]),
                inputs=utxos,
                outputs=outputs,
                input_index=input_idx,
                pubkey_hash=pubkey_hash,
                sighash_type=sighash_type,
            )
        else:
            signature = sign_p2wpkh_input(
                private_key=int(input_info["private_key"]),
                inputs=utxos,
                outputs=outputs,
                input_index=input_idx,
                pubkey_hash=pubkey_hash,
                amount=input_info["amount"],
                sighash_type=sighash_type,
            )

        pubkey = self._input_pubkey_bytes(input_info)
        add_raw_input_field(
            psbt,
            input_idx,
            PSBTKeyType.PSBT_IN_PARTIAL_SIG,
            pubkey,
            signature,
        )

    def _add_global_ecdh_shares(
        self,
        psbt: SilentPaymentPsbt,
        ecdh_data: Dict,
        scenario: TestScenario,
        input_data: List[Dict],
        scan_keys: Dict[str, tuple],
    ):
        """Add global ECDH shares"""
        # Group by scan key and sum ECDH shares
        global_shares = {}  # scan_key_id -> summed_ecdh

        for (input_idx, scan_key_id), (ecdh_result, _) in ecdh_data.items():
            if scan_key_id not in global_shares:
                global_shares[scan_key_id] = ecdh_result
            else:
                global_shares[scan_key_id] += ecdh_result

        eligible_inputs = [inp for inp in input_data if inp.get("is_eligible", False)]

        for scan_key_id, summed_ecdh in global_shares.items():
            scan_pub = scan_keys[scan_key_id][0]

            # Add global ECDH share
            add_raw_global_field(
                psbt,
                PSBTKeyType.PSBT_GLOBAL_SP_ECDH_SHARE,
                scan_pub.bytes,
                summed_ecdh.to_bytes_compressed(),
            )

            # Add global DLEQ proof (if not missing due to Error injection)
            if not scenario.missing_global_dleq:
                # For global DLEQ, we need to prove sum of private keys
                # Sum all private keys from eligible inputs for this scan key
                summed_private_key = None

                for (input_idx, sk_id), (ecdh_result, _) in ecdh_data.items():
                    if sk_id == scan_key_id:
                        # Find the corresponding input data to get private key
                        matching = [inp for inp in eligible_inputs if inp["input_index"] == input_idx]
                        if matching:
                            inp_priv_key = matching[0]["private_key"]
                            if summed_private_key is None:
                                summed_private_key = inp_priv_key
                            else:
                                summed_private_key = summed_private_key + inp_priv_key

                if summed_private_key is not None:
                    if scenario.invalid_global_dleq:
                        # Use wrong private key for invalid proof
                        wrong_priv, _ = self.wallet.create_key_pair("wrong", 999)
                        global_dleq_proof = self._compute_global_dleq_proof(scan_key_id, wrong_priv, scan_pub)
                    else:
                        global_dleq_proof = self._compute_global_dleq_proof(scan_key_id, summed_private_key, scan_pub)
                    add_raw_global_field(
                        psbt,
                        PSBTKeyType.PSBT_GLOBAL_SP_DLEQ,
                        scan_pub.bytes,
                        global_dleq_proof,
                    )

    def _inject_ineligible_input_ecdh_shares(
        self,
        psbt: SilentPaymentPsbt,
        input_data: List[Dict],
        scan_keys: Dict[str, tuple],
    ):
        """Error injection: Add ECDH shares for ineligible inputs"""
        for inp in input_data:
            if not inp.get("is_eligible", False):
                if scan_keys:
                    scan_key_id, (scan_pub, _) = next(iter(scan_keys.items()))
                    i = inp["input_index"]
                    # Create fake ECDH share
                    scalar = int.from_bytes(hashlib.sha256(f"fake_ecdh_{i}".encode()).digest(), "big") % GE.ORDER
                    fake_ecdh_bytes = (scalar * G).to_bytes_compressed()
                    fake_dleq = b"\x00" * 64

                    add_raw_input_field(
                        psbt,
                        i,
                        PSBTKeyType.PSBT_IN_SP_ECDH_SHARE,
                        scan_pub.bytes,
                        fake_ecdh_bytes,
                    )
                    add_raw_input_field(psbt, i, PSBTKeyType.PSBT_IN_SP_DLEQ, scan_pub.bytes, fake_dleq)
                break

    def _canonical_k_map(self, output_data: List[Dict], reverse: bool = False) -> Dict[int, int]:
        """Map output_index -> k per the BIP-375 canonical ordering.

        Group silent payment outputs by scan key, then within each group sort
        the codes lexicographically in ascending order to determine the k
        ordering, breaking ties (same scan and spend keys) by output index. The
        code's spend key is the labeled spend key B_m when a label is present,
        since that is the key carried in the silent payment address.
        """
        groups: Dict[bytes, List[Tuple[bytes, int]]] = {}
        for output_info in output_data:
            if output_info["output_type"] != OutputType.SILENT_PAYMENT:
                continue
            scan_pub = output_info["scan_pubkey"]
            spend_pub = output_info["base_spend_pubkey"]
            if output_info.get("label") is not None:
                spend_pub = self._compute_labeled_spend_key(scan_pub, spend_pub, output_info["label"])
            groups.setdefault(scan_pub.to_bytes_compressed(), []).append(
                (spend_pub.to_bytes_compressed(), output_info["output_index"])
            )

        k_map: Dict[int, int] = {}
        for entries in groups.values():
            entries.sort(reverse=reverse)  # by (spend_key_bytes, output_index)
            for k, (_, output_index) in enumerate(entries):
                k_map[output_index] = k
        return k_map

    def _add_outputs_to_psbt(
        self,
        psbt: SilentPaymentPsbt,
        output_data: List[Dict],
        input_data: List[Dict],
        ecdh_data: Dict,
        scenario: TestScenario,
        scan_keys: Dict[str, tuple],
    ) -> List[Dict]:
        """Add outputs to PSBT. Returns finalized output list for sighash computation.

        Each entry in the returned list has {"amount": int, "script_pubkey": hex_str}.
        Silent payment outputs that did not get a PSBT_OUT_SCRIPT (e.g. incomplete
        ECDH coverage) will have an empty script_pubkey.
        """
        # BIP-375 canonical k assignment: precompute output_index -> k by sorting
        # each scan-key group's codes lexicographically (tie-break by output index).
        k_map = self._canonical_k_map(output_data)
        if scenario.reverse_k_order:
            # Which order is wrong depends on how the profile's spend keys sort, so
            # reverse the canonical order instead of hardcoding force_k_index values.
            reversed_k = self._canonical_k_map(output_data, reverse=True)
            for output_info in output_data:
                if output_info["output_index"] in reversed_k:
                    output_info["force_k_index"] = reversed_k[output_info["output_index"]]
        finalized_outputs: List[Dict] = []

        for output_info in output_data:
            idx = output_info["output_index"]
            output_type = output_info["output_type"]

            # Add amount
            if not scenario.omit_output_amount:
                add_raw_output_field(
                    psbt,
                    idx,
                    PSBTKeyType.PSBT_OUT_AMOUNT,
                    b"",
                    struct.pack("<Q", output_info["amount"]),
                )

            if output_type == OutputType.SILENT_PAYMENT:
                script = self._add_silent_payment_output(
                    psbt, output_info, input_data, ecdh_data, scenario, scan_keys, k_map[idx]
                )
                if script:
                    output_info["script"] = script
                    add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", script)
                finalized_outputs.append(
                    {
                        "amount": output_info["amount"],
                        "script_pubkey": script.hex() if script else "",
                    }
                )

            else:
                # Regular output - add script and optional BIP32_DERIVATION
                if not scenario.skip_regular_output_script:
                    if scenario.empty_regular_output_script:
                        psbt.add_outputs([PsbtOutput.REGULAR(amount=output_info["amount"], script_pubkey=b"")])
                    else:
                        add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", output_info["script"])
                finalized_outputs.append(
                    {
                        "amount": output_info["amount"],
                        "script_pubkey": output_info["script"].hex(),
                    }
                )

                # Add BIP32_DERIVATION if requested (for change identification)
                if output_info.get("add_bip32_derivation", False):
                    self._add_output_bip32_derivation(psbt, idx, output_info)

        return finalized_outputs

    def _add_silent_payment_output(
        self,
        psbt: SilentPaymentPsbt,
        output_info: Dict,
        input_data: List[Dict],
        ecdh_data: Dict,
        scenario: TestScenario,
        scan_keys: Dict[str, tuple],
        k: int,
    ) -> Optional[bytes]:
        """Add silent payment output with proper BIP-352 script computation.

        k is the canonical BIP-375 k value for this output (see _canonical_k_map).
        Returns the computed output script bytes, or None if no script was set.
        """
        idx = output_info["output_index"]
        scan_pub = output_info["scan_pubkey"]
        base_spend_pub = output_info["base_spend_pubkey"]
        output_script: Optional[bytes] = None

        # Apply BIP-352 label if specified
        spend_pub = base_spend_pub
        if output_info.get("label") is not None:
            spend_pub = self._compute_labeled_spend_key(scan_pub, base_spend_pub, output_info["label"])
        output_info["spend_pubkey"] = spend_pub

        if output_info["force_wrong_script"]:
            # Force wrong script for address mismatch tests
            output_script = bytes([0x51, 0x20]) + hashlib.sha256(b"wrong_address").digest()
            add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", output_script)
        else:
            # Compute proper BIP-352 script
            eligible_inputs = [inp for inp in input_data if inp.get("is_eligible", False)]

            summed_pubkey = None
            if eligible_inputs and ecdh_data:
                outpoints, outpoint_to_input = _sorted_outpoints_and_input_map(input_data, eligible_inputs)
                summed_pubkey = _sum_pubkeys_in_outpoint_order(outpoints, outpoint_to_input)

            if summed_pubkey is not None and summed_pubkey.infinity:
                # BIP-352 has the sender fail when the input keys sum to zero, so
                # no output script exists. force_output_script sets one anyway.
                if scenario.force_output_script:
                    output_script = bytes([0x51, 0x20]) + hashlib.sha256(b"wrong_address").digest()
                    add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", output_script)
            elif summed_pubkey is not None:
                summed_pubkey_bytes = summed_pubkey.to_bytes_compressed()

                # Find the scan key ID for this output's scan pub
                scan_key_id = None
                for key_id, (key_scan_pub, _) in scan_keys.items():
                    if key_scan_pub == scan_pub:
                        scan_key_id = key_id
                        break

                if scan_key_id:
                    summed_ecdh_share, coverage_complete = _sum_ecdh_shares_for_scan_key(
                        outpoints, outpoint_to_input, ecdh_data, scan_key_id
                    )

                    if (
                        (coverage_complete or scenario.force_partial_ecdh_output_script)
                        and summed_ecdh_share is not None
                        and not scenario.skip_sp_output_script
                    ):
                        ecdh_share_bytes = summed_ecdh_share.to_bytes_compressed()
                        # A Signer that skipped inputs it had no key for derives the
                        # script from the inputs behind the share only.
                        if scenario.partial_output_script_share_inputs_only:
                            share_inputs = {
                                op: inp for op, inp in outpoint_to_input.items()
                                if (inp["input_index"], scan_key_id) in ecdh_data
                            }
                            summed_pubkey_bytes = _sum_pubkeys_in_outpoint_order(
                                outpoints, share_inputs
                            ).to_bytes_compressed()
                        # k is the canonical BIP-375 value; force_k_index overrides
                        # it for error injection.
                        k_index = k
                        if output_info["force_k_index"] is not None:
                            k_index = output_info["force_k_index"]
                            if k_index == k:
                                # Forcing the value the output would get anyway
                                # yields a correct script, so the vector silently
                                # stops testing anything. Which k is canonical
                                # depends on how the spend keys sort, so this is
                                # easy to get wrong by accident.
                                raise ValueError(
                                    f"force_k_index={k_index} on output "
                                    f"{idx} is already its canonical k"
                                )
                        # Compute BIP-352 output script
                        output_script = compute_bip352_output_script(
                            outpoints=outpoints,
                            summed_pubkey_bytes=summed_pubkey_bytes,
                            ecdh_share_bytes=ecdh_share_bytes,
                            spend_pubkey_bytes=spend_pub.to_bytes_compressed(),
                            k=k_index,
                        )
                        add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", output_script)
                    elif scenario.force_output_script:
                        output_script = bytes([0x51, 0x20]) + hashlib.sha256(b"wrong_address").digest()
                        add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SCRIPT, b"", output_script)

        # Add SP_V0_INFO field (unless Error injection says to skip it)
        if not scenario.missing_sp_info_field:
            sp_info = scan_pub.to_bytes_compressed() + spend_pub.to_bytes_compressed()
            output_info["sp_v0_info"] = sp_info
            if scenario.wrong_sp_info_size:
                sp_info = sp_info[:65]  # Wrong size (65 instead of 66)
            if scenario.invalid_point == "sp_info_scan_key":
                sp_info = OFF_CURVE_POINT + sp_info[33:]
            elif scenario.invalid_point == "sp_info_spend_key":
                sp_info = sp_info[:33] + OFF_CURVE_POINT

            add_raw_output_field(psbt, idx, PSBTKeyType.PSBT_OUT_SP_V0_INFO, b"", sp_info)

        # Add label if specified (this will create invalid PSBT if SP_V0_INFO is missing)
        if output_info.get("label") is not None:
            label = struct.pack("<I", output_info["label"])
            if scenario.wrong_sp_label_size:
                label = label[:1]  # Wrong size (1 instead of 4)
            add_raw_output_field(
                psbt,
                idx,
                PSBTKeyType.PSBT_OUT_SP_V0_LABEL,
                b"",
                label,
            )

        return output_script

    def _compute_labeled_spend_key(self, scan_pub, spend_pub, label: int):
        """Compute BIP-352 labeled spend key: B_m = B_spend + hash_BIP0352/Label(b_scan || m) * G

        Uses the scan private key belonging to scan_pub (not the wallet default),
        so labeled spend keys are correct for non-default scan keys.
        """
        scan_priv = self.scan_privs[scan_pub.to_bytes_compressed()]
        scan_priv_bytes = scan_priv.to_bytes(32, "big")
        return PublicKey(apply_label_to_spend_key(spend_pub, scan_priv_bytes, label))

    def _add_output_bip32_derivation(self, psbt: SilentPaymentPsbt, output_idx: int, output_info: Dict):
        """Add PSBT_OUT_BIP32_DERIVATION for change identification"""
        # Use the output's own change key so hash160(pubkey) == the witness program.
        # This is independent of the inputs, so keyless inputs need no special case.
        pubkey = output_info["change_pubkey"]

        material = output_info.get("key_material")
        if material is None:
            # Preserve the existing synthetic vector bytes.
            bip32_derivation_value = struct.pack(">I", 0) + struct.pack(">I", 0) + struct.pack(">I", 1)
        else:
            bip32_derivation_value = material.fingerprint + b"".join(
                child.to_bytes(4, "little") for child in material.path
            )

        add_raw_output_field(
            psbt,
            output_idx,
            PSBTKeyType.PSBT_OUT_BIP32_DERIVATION,
            pubkey.bytes,
            bip32_derivation_value,
        )


# ============================================================================
# Configuration-Based Test Generator
# ============================================================================


class ConfigBasedTestGenerator:
    """Generates test vectors from YAML configurations"""

    def __init__(self, base_seed: str = "bip375_deterministic_seed", key_profile: str = "current"):
        profiles = {"current": None, "jade": JadeWalletKeyProfile, "workflow": WorkflowKeyProfile}
        if key_profile not in profiles:
            raise ValueError(f"Unknown key profile: {key_profile}")
        self.wallet = Wallet(base_seed)
        self.base_seed = base_seed
        self.key_profile = key_profile
        self.builder = PSBTBuilder(
            self.wallet, base_seed, profiles[key_profile]() if profiles[key_profile] else None
        )

    def load_test_scenarios_from_config(self, config_path: str, require_violates: bool = True) -> List[TestScenario]:
        """Load test scenarios from YAML configuration"""
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)

        scenarios = []
        for test_config in config.get("test_cases", []):
            scenario = self._parse_test_config(test_config, require_violates)
            scenarios.append(scenario)

        return scenarios

    def _parse_test_config(self, config: Dict[str, Any], require_violates: bool = True) -> TestScenario:
        """Parse a single test configuration into TestScenario"""
        if require_violates and config.get("validation_result") == "invalid" and not config.get("violates"):
            raise ValueError(f"{config['description']}: invalid case needs a non-empty violates list")
        if config.get("include") not in (None, *INCLUDE_CHOICES):
            raise ValueError(f"{config['description']}: include must be one of {INCLUDE_CHOICES}")

        # Parse inputs
        inputs = []
        for input_config in config.get("inputs", []):
            input_spec = InputSpec(
                input_type=InputType(input_config["type"]),
                amount=input_config.get("amount", 100000),
                sequence=input_config.get("sequence", 0xFFFFFFFE),
                multisig_threshold=input_config.get("multisig_threshold"),
                multisig_pubkey_count=input_config.get("multisig_pubkey_count"),
                key_derivation_suffix=input_config.get("key_derivation_suffix", ""),
                use_nums_tap_internal_key=input_config.get("use_nums_tap_internal_key", False),
                false_nums_claim=input_config.get("false_nums_claim", False),
                eligible_override=input_config.get("eligible_override"),
                skip_signing=input_config.get("skip_signing", False),
                keyless=input_config.get("keyless", False),
                script_pubkey_override=(
                    bytes.fromhex(input_config["script_pubkey"])
                    if "script_pubkey" in input_config
                    else None
                ),
                owner=input_config.get("owner", "wallet"),
                derivation_branch=input_config.get("derivation_branch", 0),
                derivation_index=input_config.get("derivation_index"),
                mismatch_utxo_script=input_config.get("mismatch_utxo_script", False),
                foreign_origin=input_config.get("foreign_origin", False),
                omit_utxo=input_config.get("omit_utxo", False),
                omit_redeem_script=input_config.get("omit_redeem_script", False),
                uncompressed_key=input_config.get("uncompressed_key", False),
                mismatch_sp_pubkey=input_config.get("mismatch_sp_pubkey", False),
                contribute_foreign_share=input_config.get("contribute_foreign_share", False),
                decoy_first_derivation=input_config.get("decoy_first_derivation", False),
                decoy_same_origin=input_config.get("decoy_same_origin", False),
                false_nums_leaf=input_config.get("false_nums_leaf", False),
                mismatch_redeem_script=input_config.get("mismatch_redeem_script", False),
                negate_key_of=input_config.get("negate_key_of"),
            )

            # Handle batch creation
            count = input_config.get("count", 1)
            for i in range(count):
                # Create unique suffix for batch inputs
                batch_spec = InputSpec(
                    input_type=input_spec.input_type,
                    amount=input_spec.amount,
                    sequence=input_spec.sequence,
                    multisig_threshold=input_spec.multisig_threshold,
                    multisig_pubkey_count=input_spec.multisig_pubkey_count,
                    key_derivation_suffix=f"{input_spec.key_derivation_suffix}_batch_{i}",
                    use_nums_tap_internal_key=input_spec.use_nums_tap_internal_key,
                    false_nums_claim=input_spec.false_nums_claim,
                    eligible_override=input_spec.eligible_override,
                    skip_signing=input_spec.skip_signing,
                    keyless=input_spec.keyless,
                    script_pubkey_override=input_spec.script_pubkey_override,
                    owner=input_spec.owner,
                    derivation_branch=input_spec.derivation_branch,
                    derivation_index=(
                        input_spec.derivation_index + i
                        if input_spec.derivation_index is not None else None
                    ),
                    mismatch_utxo_script=input_spec.mismatch_utxo_script,
                    foreign_origin=input_spec.foreign_origin,
                    omit_utxo=input_spec.omit_utxo,
                    omit_redeem_script=input_spec.omit_redeem_script,
                    uncompressed_key=input_spec.uncompressed_key,
                    mismatch_sp_pubkey=input_spec.mismatch_sp_pubkey,
                    contribute_foreign_share=input_spec.contribute_foreign_share,
                    decoy_first_derivation=input_spec.decoy_first_derivation,
                    decoy_same_origin=input_spec.decoy_same_origin,
                    false_nums_leaf=input_spec.false_nums_leaf,
                    mismatch_redeem_script=input_spec.mismatch_redeem_script,
                    negate_key_of=input_spec.negate_key_of,
                )
                inputs.append(batch_spec)

        # Parse outputs
        outputs = []
        for output_config in config.get("outputs", []):
            output_spec = OutputSpec(
                output_type=OutputType(output_config["type"]),
                amount=output_config.get("amount", 95000),
                scan_key_id=output_config.get("scan_key_id"),
                spend_key_id=output_config.get("spend_key_id"),
                label=output_config.get("label"),
                force_wrong_script=output_config.get("force_wrong_script", False),
                force_k_index=output_config.get("force_k_index", None),
                spend_derivation_suffix=output_config.get("spend_derivation_suffix"),
                add_bip32_derivation=output_config.get("add_bip32_derivation", False),
                derivation_index=output_config.get("derivation_index"),
            )

            # Handle batch creation
            count = output_config.get("count", 1)
            for i in range(count):
                outputs.append(output_spec)

        # Parse scan keys
        scan_keys = []
        for key_config in config.get("scan_keys", [{"key_id": "default"}]):
            scan_key_spec = ScanKeySpec(
                key_id=key_config["key_id"],
                derivation_suffix=key_config.get("derivation_suffix", ""),
            )
            scan_keys.append(scan_key_spec)

        # Parse control override
        control_override = config.get("control_override", {})

        # Parse use_global_ecdh: true -> all scan keys, list -> specific scan keys, absent -> None
        raw_global_ecdh = control_override.get("use_global_ecdh")
        if raw_global_ecdh is True:
            use_global_ecdh = [sk.key_id for sk in scan_keys]
        elif isinstance(raw_global_ecdh, list):
            use_global_ecdh = raw_global_ecdh
        else:
            use_global_ecdh = None

        return TestScenario(
            description=config["description"],
            task=config.get("task", "deserialize"),
            id=config.get("id"),
            experimental=config.get("experimental"),
            include=config.get("include"),
            validation_result=ValidationResult(config.get("validation_result", "valid")),
            inputs=inputs,
            outputs=outputs,
            exclude_material=config.get("exclude_material", []),
            scan_keys=scan_keys,
            missing_dleq_for_input=control_override.get("missing_dleq_for_input"),
            invalid_dleq_for_input=control_override.get("invalid_dleq_for_input"),
            no_sighash_for_input=control_override.get("no_sighash_for_input"),
            wrong_sighash_for_input=control_override.get("wrong_sighash_for_input"),
            wrong_sighash_value=control_override.get("wrong_sighash_value", SIGHASH_NONE),
            declare_sighash_for_input=control_override.get("declare_sighash_for_input"),
            default_sighash_for_input=control_override.get("default_sighash_for_input"),
            missing_ecdh_for_input=control_override.get("missing_ecdh_for_input"),
            wrong_sp_info_size=control_override.get("wrong_sp_info_size", False),
            wrong_sp_label_size=control_override.get("wrong_sp_label_size", False),
            missing_global_dleq=control_override.get("missing_global_dleq", False),
            use_global_ecdh=use_global_ecdh,
            single_signer_shared_key=control_override.get("single_signer_shared_key", False),
            use_segwit_v2_input=control_override.get("use_segwit_v2_input", False),
            set_tx_modifiable=control_override.get("set_tx_modifiable", False),
            missing_sp_info_field=control_override.get("missing_sp_info_field", False),
            wrong_ecdh_share_size=control_override.get("wrong_ecdh_share_size", False),
            short_ecdh_scan_key=control_override.get("short_ecdh_scan_key", False),
            wrong_dleq_proof_size=control_override.get("wrong_dleq_proof_size", False),
            missing_ecdh_for_scan_key=control_override.get("missing_ecdh_for_scan_key"),
            missing_dleq_for_scan_key=control_override.get("missing_dleq_for_scan_key"),
            invalid_dleq_for_scan_key=control_override.get("invalid_dleq_for_scan_key"),
            inject_ineligible_ecdh=control_override.get("inject_ineligible_ecdh", False),
            force_output_script=control_override.get("force_output_script", False),
            strip_input_pubkeys_for_input=control_override.get(
                "strip_input_pubkeys_for_input"
            ),
            invalid_global_dleq=control_override.get("invalid_global_dleq", False),
            missing_ecdh_for_input_scan_key=(
                (
                    control_override["missing_ecdh_for_input_scan_key"]["input_index"],
                    control_override["missing_ecdh_for_input_scan_key"]["scan_key_id"],
                )
                if control_override.get("missing_ecdh_for_input_scan_key")
                else None
            ),
            force_ecdh_for_input_scan_key=(
                (
                    control_override["force_ecdh_for_input_scan_key"]["input_index"],
                    control_override["force_ecdh_for_input_scan_key"]["scan_key_id"],
                )
                if control_override.get("force_ecdh_for_input_scan_key")
                else None
            ),
            force_partial_ecdh_output_script=control_override.get(
                "force_partial_ecdh_output_script", False
            ),
            partial_output_script_share_inputs_only=control_override.get(
                "partial_output_script_share_inputs_only", False
            ),
            skip_sp_output_script=control_override.get("skip_sp_output_script", False),
            reverse_k_order=control_override.get("reverse_k_order", False),
            skip_regular_output_script=control_override.get(
                "skip_regular_output_script", False
            ),
            empty_regular_output_script=control_override.get(
                "empty_regular_output_script", False
            ),
            input_stage=config.get("input_stage", "resolved"),
            omit_output_amount=control_override.get("omit_output_amount", False),
            sign_before_scripts=control_override.get("sign_before_scripts", False),
            corrupt_final_redeem=control_override.get("corrupt_final_redeem", False),
            as_psbt_v0=control_override.get("as_psbt_v0", False),
            omit_tx_modifiable=control_override.get("omit_tx_modifiable", False),
            invalid_point=control_override.get("invalid_point"),
            strip_sp_proofs_after_resolution=control_override.get(
                "strip_sp_proofs_after_resolution", False
            ),
        )

    def _as_psbt_v0(self, serialized_psbt: bytes) -> bytes:
        """Re-encode a v2 PSBT as v0, keeping every other field, BIP-375 ones included.

        The v2 transaction fields move into PSBT_GLOBAL_UNSIGNED_TX.
        """
        from io import BytesIO
        from test_framework.psbt import (
            PSBT_GLOBAL_FALLBACK_LOCKTIME,
            PSBT_GLOBAL_INPUT_COUNT,
            PSBT_GLOBAL_OUTPUT_COUNT,
            PSBT_GLOBAL_TX_MODIFIABLE,
            PSBT_GLOBAL_TX_VERSION,
            PSBT_GLOBAL_UNSIGNED_TX,
            PSBT_GLOBAL_VERSION,
            PSBT_IN_OUTPUT_INDEX,
            PSBT_IN_PREVIOUS_TXID,
            PSBT_IN_SEQUENCE,
            PSBT_OUT_AMOUNT,
            PSBT_OUT_SCRIPT,
        )

        psbt = PSBT()
        psbt.deserialize(BytesIO(serialized_psbt))
        g = psbt.g.map
        tx = CTransaction()
        tx.version = struct.unpack("<I", g.pop(PSBT_GLOBAL_TX_VERSION))[0]
        tx.nLockTime = struct.unpack("<I", g.pop(PSBT_GLOBAL_FALLBACK_LOCKTIME, bytes(4)))[0]
        for key in (PSBT_GLOBAL_INPUT_COUNT, PSBT_GLOBAL_OUTPUT_COUNT, PSBT_GLOBAL_TX_MODIFIABLE, PSBT_GLOBAL_VERSION):
            g.pop(key, None)
        for inp in psbt.i:
            txid = int.from_bytes(inp.map.pop(PSBT_IN_PREVIOUS_TXID), "little")
            index = struct.unpack("<I", inp.map.pop(PSBT_IN_OUTPUT_INDEX))[0]
            sequence = struct.unpack("<I", inp.map.pop(PSBT_IN_SEQUENCE, b"\xff" * 4))[0]
            tx.vin.append(CTxIn(COutPoint(txid, index), b"", sequence))
        for out in psbt.o:
            amount = struct.unpack("<q", out.map.pop(PSBT_OUT_AMOUNT))[0]
            tx.vout.append(CTxOut(amount, out.map.pop(PSBT_OUT_SCRIPT, b"")))
        g[PSBT_GLOBAL_UNSIGNED_TX] = tx.serialize_without_witness()
        psbt.version = 0
        return normalize_psbt_field_order(psbt.serialize())

    def _omit_tx_modifiable(self, serialized_psbt: bytes) -> bytes:
        """Drop PSBT_GLOBAL_TX_MODIFIABLE, keeping every other field."""
        from io import BytesIO
        from test_framework.psbt import PSBT_GLOBAL_TX_MODIFIABLE

        parsed = PSBT()
        parsed.deserialize(BytesIO(serialized_psbt))
        parsed.g.map.pop(PSBT_GLOBAL_TX_MODIFIABLE, None)
        return normalize_psbt_field_order(parsed.serialize())

    def _corrupt_final_redeem(self, serialized_psbt: bytes) -> bytes:
        """Replace the final P2SH redeem push with a 1-of-1 multisig of the witness key.

        The redeem script is not P2WPKH and does not hash to the prevout, so an
        Extractor that reads eligibility from the final scriptSig alone takes a
        P2SH-P2WPKH input as ineligible.
        """
        from io import BytesIO
        from test_framework.messages import deser_string_vector

        parsed = PSBT()
        parsed.deserialize(BytesIO(serialized_psbt))
        replaced = False
        for inp in parsed.i:
            if PSBT_IN_FINAL_SCRIPTSIG in inp.map:
                witness = deser_string_vector(BytesIO(inp.map[PSBT_IN_FINAL_SCRIPTWITNESS]))
                wrong = bytes(keys_to_multisig_script([witness[1]], k=1))
                inp.map[PSBT_IN_FINAL_SCRIPTSIG] = bytes(CScript([wrong]))
                replaced = True
        if not replaced:
            raise AssertionError("corrupt_final_redeem found no final scriptSig")
        return normalize_psbt_field_order(parsed.serialize())

    def _finalize_uncommitted_leaf(self, signed_psbt: bytes) -> bytes:
        """Finalize a PSBT whose script-path leaf does not commit to its prevout.

        A validating Finalizer refuses that input, so the witnesses are written here:
        [sig, pubkey] for P2WPKH and [sig, leaf script, control block] for the leaf. The
        pre-final fields are dropped as Input::finalize drops them.
        """
        from io import BytesIO

        parsed = PSBT()
        parsed.deserialize(BytesIO(signed_psbt))
        kept_types = {0x00, 0x01, 0x0E, 0x0F, 0x10, 0x1D, 0x1E}
        for inp in parsed.i:
            keyed = {key[0]: (key[1:], value) for key, value in inp.map.items() if not isinstance(key, int)}
            if 0x15 in keyed:
                control, leaf = keyed[0x15]
                stack = [keyed[0x14][1], leaf[:-1], control]
            elif 0x02 in keyed:
                pubkey, sig = keyed[0x02]
                stack = [sig, pubkey]
            else:
                raise AssertionError("uncommitted leaf vector has an input that is neither P2WPKH nor script-path P2TR")
            witness = CTxInWitness()
            witness.scriptWitness.stack = stack
            inp.map = {
                key: value
                for key, value in inp.map.items()
                if (key if isinstance(key, int) else key[0]) in kept_types
                or (key if isinstance(key, int) else key[0]) >= 0xFC
            }
            inp.map[PSBT_IN_FINAL_SCRIPTWITNESS] = witness.serialize()
        return normalize_psbt_field_order(parsed.serialize())

    def _require_final_fields(self, serialized_psbt: bytes, scenario: TestScenario) -> None:
        from io import BytesIO

        parsed = PSBT()
        parsed.deserialize(BytesIO(serialized_psbt))
        for index, inp in enumerate(parsed.i):
            types = {key if isinstance(key, int) else key[0] for key in inp.map}
            if 0x07 not in types and 0x08 not in types:
                raise AssertionError(
                    f"fail_extract vector {scenario.description!r} input {index} has no final field"
                )

    def _input_psbt_bytes(self, serialized_psbt: bytes) -> bytes:
        """Return the PSBT bytes the task consumer receives."""
        return serialized_psbt

    def _finalized_psbt_bytes(self, signed_psbt: bytes, psbt_data: Dict[str, Any], scenario: TestScenario) -> bytes:
        """Return the PSBT after the finalizer acts on a fully signed one-shot vector."""
        if len(psbt_data["signed_input_indices"]) != len(psbt_data["input_data"]):
            raise AssertionError(f"finalize vector did not sign every input: {scenario.description}")

        psbt = SilentPaymentPsbt.deserialize(signed_psbt)
        psbt.finalize()
        finalized = normalize_psbt_field_order(psbt.serialize())
        # spdk writes TX_MODIFIABLE even when the input left it out
        if scenario.omit_tx_modifiable:
            finalized = self._omit_tx_modifiable(finalized)
        return finalized

    def _expected_psbt_bytes(
        self, input_psbt: bytes, serialized_psbt: bytes, psbt_data: Dict[str, Any], scenario: TestScenario
    ) -> Optional[bytes]:
        """Return the expected post-task PSBT bytes for successful one-shot tasks."""
        if scenario.task == "sign_in_progress":
            return input_psbt
        if scenario.task == "finalize":
            return self._finalized_psbt_bytes(serialized_psbt, psbt_data, scenario)
        if scenario.task == "sign":
            expected_psbt, _ = self.builder.add_expected_signatures(psbt_data)
            return expected_psbt

        return None

    # Generate test vector for a given scenario
    def generate_test_vector_from_scenario(self, scenario: TestScenario) -> Dict[str, Any]:
        """Generate a test vector from a scenario"""
        # Build PSBT
        psbt_data = self.builder.build_psbt(scenario)
        psbt = psbt_data["psbt"]
        serialized_psbt = normalize_psbt_field_order(psbt.serialize())
        if scenario.omit_tx_modifiable:
            serialized_psbt = self._omit_tx_modifiable(serialized_psbt)
        if scenario.task == "fail_extract":
            if any(spec.false_nums_leaf for spec in scenario.inputs):
                serialized_psbt = self._finalize_uncommitted_leaf(serialized_psbt)
            else:
                serialized_psbt = self._finalized_psbt_bytes(serialized_psbt, psbt_data, scenario)
            if scenario.corrupt_final_redeem:
                serialized_psbt = self._corrupt_final_redeem(serialized_psbt)
            self._require_final_fields(serialized_psbt, scenario)
        if scenario.as_psbt_v0:
            serialized_psbt = self._as_psbt_v0(serialized_psbt)
        input_psbt = self._input_psbt_bytes(serialized_psbt)

        # Convert to GenTestVector format for compatibility
        test_dict = {
            "description": scenario.description,
            "task": scenario.task,
            "psbt": base64.b64encode(input_psbt).decode(),
        }
        expected_psbt = self._expected_psbt_bytes(input_psbt, serialized_psbt, psbt_data, scenario)
        if expected_psbt is not None:
            test_dict["expected"] = {"psbt": base64.b64encode(expected_psbt).decode()}
        test_dict["supplementary"] = self._build_supplementary(
            psbt_data,
            scenario,
            input_psbt,
        )
        return test_dict

    def _build_supplementary(
        self,
        psbt_data: Dict[str, Any],
        scenario: TestScenario,
        serialized_psbt: Optional[bytes] = None,
        *,
        signed_input_indices: Optional[set] = None,
        origin_all: bool = False,
    ) -> Dict[str, Any]:
        """Build the diagnostic supplementary material (inputs, sp_proofs, outputs).

        Shared by config-driven vectors and workflow step vectors so both describe
        input material identically.
        """
        if signed_input_indices is None:
            if serialized_psbt is not None:
                signed_input_indices = psbt_disclosure_state(serialized_psbt).signed
            else:
                signed_input_indices = psbt_data["signed_input_indices"]
        input_keys = []
        for inp in psbt_data["input_data"]:
            private_key = ""
            public_key = ""

            if "private_key" in inp and inp["private_key"] is not None:
                public_key = inp["public_key"].hex
                # A one-shot sign or fail_sign vector discloses a held key's private half
                # only for the inputs the acting party actually owns; a foreign input's is
                # left out, same as a co-signer would never see it (see R5).
                if not (scenario.task in ("sign", "fail_sign") and inp.get("owner", "wallet") == "foreign"):
                    private_key = inp["private_key"].hex

            utxo_field = {"non_witness_utxo": inp["non_witness_utxo"].hex()}
            if "witness_utxo" in inp:
                utxo_field["witness_utxo"] = inp["witness_utxo"].hex()

            input_key = {
                "input_index": inp["input_index"],
                "private_key": private_key,
                "public_key": public_key,
                "prevout_txid": inp["previous_txid"][::-1].hex(),
                "prevout_index": inp["prevout_index"],
                "amount": inp["amount"],
                **utxo_field,
                "sequence": inp["sequence"],
                "signed": inp["input_index"] in signed_input_indices,
            }
            material = inp.get("key_material")
            if material is not None:
                # private_key/public_key are the raw key at the path (the P2TR internal key);
                # a signer applies any BIP-341 tweak itself. A decoy SP key stays as it is,
                # since the PSBT carries the decoy.
                if not inp.get("sp_key_decoy"):
                    if input_key["private_key"]:
                        input_key["private_key"] = material.derivation_private_key.hex
                    input_key["public_key"] = material.derivation_public_key.hex
                # The key origin is only for vectors that use it: a workflow step, the held keys of
                # a sign vector, a foreign origin, or a decoy derivation.
                if (
                    origin_all
                    or (scenario.task == "sign" and input_key["private_key"])
                    or "origin_fingerprint" in inp
                    or "decoy_derivation_pubkey" in inp
                ):
                    input_key.update({
                        "owner": inp.get("owner", "wallet"),
                        "master_fingerprint": material.fingerprint.hex(),
                        "derivation_path": material.path_string,
                    })
            input_keys.append(input_key)

        scan_keys = []
        for _, (scan_pub, spend_pub) in psbt_data["scan_keys"].items():
            scan_key = {
                "scan_pubkey": scan_pub.hex if hasattr(scan_pub, "hex") else str(scan_pub),
                "spend_pubkey": spend_pub.hex if hasattr(spend_pub, "hex") else str(spend_pub),
            }
            scan_keys.append(scan_key)

        global_scan_keys = psbt_data["scenario"].use_global_ecdh or []

        expected_ecdh_shares = []
        # Global ECDH shares: one summed entry per scan key, no input_index
        if global_scan_keys:
            global_sums = {}  # scan_key_id -> summed ecdh_result
            global_priv_sums = {}  # scan_key_id -> summed private key
            for (input_idx, scan_key_id), (ecdh_result, _) in psbt_data["ecdh_data"].items():
                if scan_key_id in global_scan_keys and scan_key_id in psbt_data["scan_keys"]:
                    if scan_key_id not in global_sums:
                        global_sums[scan_key_id] = ecdh_result
                    else:
                        global_sums[scan_key_id] += ecdh_result
                    # Sum private keys for DLEQ proof
                    for inp in psbt_data["input_data"]:
                        if inp["input_index"] == input_idx and inp.get("is_eligible"):
                            if scan_key_id not in global_priv_sums:
                                global_priv_sums[scan_key_id] = inp["private_key"]
                            else:
                                global_priv_sums[scan_key_id] = global_priv_sums[scan_key_id] + inp["private_key"]
            for scan_key_id, summed_ecdh in global_sums.items():
                scan_pub = psbt_data["scan_keys"][scan_key_id][0]
                entry = {
                    "scan_key": scan_pub.hex if hasattr(scan_pub, "hex") else str(scan_pub),
                    "ecdh_share": summed_ecdh.to_bytes_compressed().hex(),
                }
                if scan_key_id in global_priv_sums and not scenario.missing_global_dleq:
                    global_dleq_proof = self.builder._compute_global_dleq_proof(
                        scan_key_id, global_priv_sums[scan_key_id], scan_pub
                    )
                    entry["dleq_proof"] = global_dleq_proof.hex()
                expected_ecdh_shares.append(entry)

        # Per-input ECDH shares: one entry per (input, scan_key), with input_index
        for (input_idx, scan_key_id), (ecdh_result, dleq_proof) in psbt_data["ecdh_data"].items():
            if scan_key_id in global_scan_keys:
                continue
            if scan_key_id in psbt_data["scan_keys"]:
                ecdh_share = {
                    "scan_key": psbt_data["scan_keys"][scan_key_id][0].hex
                    if hasattr(psbt_data["scan_keys"][scan_key_id][0], "hex")
                    else str(psbt_data["scan_keys"][scan_key_id][0]),
                    "ecdh_share": ecdh_result.to_bytes_compressed().hex(),
                    "dleq_proof": dleq_proof.hex() if dleq_proof else None,
                    "input_index": input_idx,
                }
                expected_ecdh_shares.append(ecdh_share)

        expected_outputs = []
        for out in psbt_data["output_data"]:
            output = {
                "output_index": out["output_index"],
                "amount": out["amount"],
            }

            if out["output_type"] == OutputType.SILENT_PAYMENT:
                scan_pub = out["scan_pubkey"]
                spend_pub = out["spend_pubkey"]
                output["sp_v0_info"] = (scan_pub.bytes + spend_pub.bytes).hex()
                if out.get("label") is not None:
                    output["sp_v0_label"] = out["label"]
                if out.get("script") is not None:
                    output["script"] = out["script"].hex()
            else:
                output["script"] = out["script"].hex()
                material = out.get("key_material")
                if material is not None and (origin_all or out.get("add_bip32_derivation")):
                    output.update({
                        "master_fingerprint": material.fingerprint.hex(),
                        "derivation_path": material.path_string,
                        "private_key": material.private_key.hex,
                        "public_key": material.public_key.hex,
                    })

            expected_outputs.append(output)

        verify_no_empty_output_script_headers(serialized_psbt, scenario.description)
        all_material = {
            "inputs": input_keys,
            "sp_proofs": expected_ecdh_shares,
            "outputs": expected_outputs,
        }
        for key in scenario.exclude_material:
            all_material.pop(key, None)
        if scenario.validation_result == ValidationResult.VALID:
            all_material["psbt_unique_id"] = compute_psbt_unique_id(
                psbt_data["input_data"], psbt_data["output_data"]
            )
        return all_material


# ============================================================================
# Workflow Vector Generator Section
# ============================================================================


class WorkflowVectorGenerator:
    """Generate step-by-step workflow vectors via the PSBT backend's high-level roles.

    Reuses the deterministic Wallet/InputFactory and supplementary builder from
    ConfigBasedTestGenerator, then replays the same material through the
    SilentPaymentPsbt role methods, capturing the PSBT after each step. Each step
    is emitted as its own atomic vector whose supplementary block is scoped to the
    material that becomes meaningful at that step.
    """

    # Internal stage -> BIP-375 role. The Signer spans several stages because it acts
    # once per party and its duties differ depending on whether every eligible input
    # already carries an ECDH share.
    _ROLE = {
        "create": "create",
        "update": "update",
        "sign_all": "sign",
        "sign_share": "sign",
        "sign_scripts": "sign",
        "sign_sig": "sign",
        "finalize": "finalize",
        "extract": "extract",
    }

    _DESC = {
        "create": "Creator adds inputs and SP outputs",
        "update": "Updater adds UTXO and BIP32 derivation data",
        "sign_all": (
            "Signer adds the ECDH shares and DLEQ proofs, computes the silent payment output "
            "scripts, signs every eligible input"
        ),
        "sign_share": (
            "Signer adds its ECDH share and DLEQ proof, wait for every eligible input to have a share before signing"
        ),
        "sign_scripts": (
            "Signer adds its ECDH share and DLEQ proof, verifies other DLEQ proofs, computes the silent payment output scripts, signs its input"
        ),
        "sign_sig": "Signer verifies the DLEQ proofs and the output scripts, signs its input",
        "finalize": "Input Finalizer builds the final scriptwitness",
        "extract": "Extractor produces the raw transaction",
    }

    # Role -> which supplementary columns exist at all. Which of those columns hold a
    # value *yet* is not a property of the role: it is read back off the emitted PSBT,
    # so the supplementary can never contradict the bytes it ships with.
    _SCOPE = {
        "create": {
            "inputs": ["input_index", "prevout_txid", "prevout_index", "sequence"],
            "outputs": ["output_index", "amount", "sp_v0_info"],
        },
        # The Updater is not assumed to hold private keys, and the ECDH shares it once
        # carried here are Signer material. prevout fields, amount and sequence are set
        # from `create`'s expected.psbt already, so the Updater does not repeat them.
        "update": {
            "inputs": [
                "input_index",
                "public_key",
                "witness_utxo",
                "non_witness_utxo",
                "master_fingerprint",
                "derivation_path",
            ],
        },
        # signed, sp_proofs and outputs are all derivable from expected.psbt, which the
        # sign step already carries; the Signer needs only the keys it acts with and the
        # randomness its own DLEQ proofs must reproduce (see dleq_aux_rand in emit()).
        "sign": {
            "inputs": ["input_index", "private_key"],
        },
        # Everything the Finalizer's output states is in expected.psbt already.
        "finalize": {},
        # Everything the Extractor's output states is in expected.psbt / expected.tx
        # already; the workflow validator recomputes and verifies from those.
        "extract": {},
    }

    def __init__(self, seed: str = "bip375_deterministic_seed", key_profile: str = "current"):
        self.cfg = ConfigBasedTestGenerator(seed, key_profile)
        self.key_profile = key_profile

    def generate(self) -> List[Dict[str, Any]]:
        """Build workflow vectors from the data-driven test_configs/workflows configs."""
        workflows: List[Dict[str, Any]] = []
        workflows_dir = Path(__file__).parent / "test_configs" / "workflows"
        for config_file in sorted(workflows_dir.glob("*.yaml")):
            for scenario in self.cfg.load_test_scenarios_from_config(str(config_file)):
                workflows.extend(self._generate_scenario_steps(scenario))
        return workflows

    def _generate_scenario_steps(self, scenario: TestScenario) -> List[Dict[str, Any]]:
        """Replay a single scenario through the BIP-375 roles, one vector per step.

        A global-share scenario has one Signer step; a per-input-share scenario has one
        Signer step per party per round. Shares come from the backend role methods
        (single_signer for global, multi_signer for per-input); DLEQ proofs are
        overwritten with the builder's deterministic proofs from full_supp so vectors
        are reproducible.
        """
        steps: List[Dict[str, Any]] = []
        # The backend's global-share call covers every scan key, so a workflow cannot mix share modes.
        if scenario.use_global_ecdh and set(scenario.use_global_ecdh) != {sk.key_id for sk in scenario.scan_keys}:
            raise ValueError(f"{scenario.description}: workflow use_global_ecdh must cover every scan key")

        # Reuse the deterministic build to obtain key material + supplementary.
        psbt_data = self.cfg.builder.build_psbt(scenario)
        serialized_psbt = normalize_psbt_field_order(psbt_data["psbt"].serialize())
        full_supp = self.cfg._build_supplementary(psbt_data, scenario, serialized_psbt, origin_all=True)
        psbt_unique_id = compute_psbt_unique_id(psbt_data["input_data"], psbt_data["output_data"])

        input_data = psbt_data["input_data"]
        num_inputs = len(input_data)
        num_outputs = len(psbt_data["output_data"])
        utxos = [
            Utxo(
                txid=inp["previous_txid"][::-1].hex(),  # display (RPC) byte order
                vout=inp["prevout_index"],
                amount=inp["amount"],
                script_pubkey=inp["script_pubkey"],
                sequence=inp["sequence"],
                public_key=inp["public_key"].bytes,
                master_fingerprint=inp["origin_fingerprint"] if "origin_fingerprint" in inp else (inp["key_material"].fingerprint if inp.get("key_material") else None),
                derivation_path=list(inp["key_material"].path) if inp.get("key_material") else None,
            )
            for inp in input_data
        ]
        sp_outs = [
            PsbtOutput.SILENT_PAYMENT(
                amount=out["amount"],
                address=SilentPaymentAddress(scan_key=out["scan_pubkey"].bytes, spend_key=out["spend_pubkey"].bytes),
                label=out.get("label"),
            )
            for out in psbt_data["output_data"]
            if out["output_type"] == OutputType.SILENT_PAYMENT
        ]

        def snapshot(p: SilentPaymentPsbt) -> str:
            serialized = normalize_psbt_field_order(p.serialize())
            return base64.b64encode(serialized).decode()

        def emit(
            stage: str,
            p: SilentPaymentPsbt,
            tx: Optional[str] = None,
            psbt_in: Optional[str] = "",
            acting: Optional[int] = None,
            desc_suffix: str = "",
        ):
            """Emit one step vector.

            The one fact the emitted PSBT bytes cannot supply is which party is acting:
            `acting` names the input whose private key that party holds, and every other
            key is withheld. None means the party holds them all (single global signer).
            """
            serialized = normalize_psbt_field_order(p.serialize())
            verify_no_empty_output_script_headers(serialized, f"{scenario.description} [{stage}]")

            expected = {"psbt": base64.b64encode(serialized).decode()}
            if stage != "create":
                expected["psbt_unique_id"] = psbt_unique_id
            if tx is not None:
                expected["tx"] = tx

            supplementary = self._scope(full_supp, stage)
            for row in supplementary.get("inputs", []):
                if acting is not None and row["input_index"] != acting and "private_key" in row:
                    row["private_key"] = ""

            if stage in ("sign_all", "sign_share", "sign_scripts"):
                # Only the proofs the acting party contributes in this step: the DLEQ
                # randomness a reference Signer needs to reproduce them byte for byte.
                supplementary["dleq_aux_rand"] = self._dleq_aux_rand_entries(
                    psbt_data, scenario, acting_input_idx=acting
                )

            steps.append(
                {
                    "psbt": psbt_in,
                    "description": f"{scenario.description}: {self._DESC[stage]}{desc_suffix}",
                    "task": self._ROLE[stage],
                    "supplementary": supplementary,
                    "expected": expected,
                }
            )

        def inject_deterministic_dleq(proof: Dict[str, Any]) -> None:
            # The backend emits a random-aux DLEQ; overwrite it with the builder's
            # deterministic proof so the vectors are reproducible.
            if not proof.get("dleq_proof"):
                return
            scan_key = bytes.fromhex(proof["scan_key"])
            dleq = bytes.fromhex(proof["dleq_proof"])
            if "input_index" in proof:
                add_raw_input_field(p, proof["input_index"], PSBTKeyType.PSBT_IN_SP_DLEQ, scan_key, dleq)
            else:
                add_raw_global_field(p, PSBTKeyType.PSBT_GLOBAL_SP_DLEQ, scan_key, dleq)

        # TX_MODIFIABLE = 0x03 (Inputs + Outputs Modifiable): the Creator leaves both
        # flags set so the Updater can add UTXO data. The Signer clears them once it sets
        # the output scripts.
        p = SilentPaymentPsbt.create(num_inputs, num_outputs)
        p.set_tx_modifiable(0x03)
        p.add_inputs(utxos)
        p.add_outputs(sp_outs)
        emit("create", p)

        # Builder's deterministic DLEQ proofs (full_supp is overwritten by refresh, so
        # snapshot the canonical proofs first). Per-input keyed by input_index; global
        # is a single list.
        builder_proofs = {proof["input_index"]: proof for proof in full_supp["sp_proofs"] if "input_index" in proof}
        global_proofs = [proof for proof in full_supp["sp_proofs"] if "input_index" not in proof]

        # The Updater only adds UTXO and derivation data; it is not assumed to hold any
        # private key. The backend requires every input's UTXO data present before share generation.
        psbt_in = snapshot(p)
        p.update_inputs(utxos)
        emit("update", p, psbt_in=psbt_in)

        # BIP-375 gives the Signer the ECDH shares, the DLEQ proofs and the output scripts.
        # It may only set PSBT_OUT_SCRIPT once every eligible input carries a share, and it
        # must not sign before the scripts are set.
        psbt_in = snapshot(p)
        if scenario.use_global_ecdh:
            # One signer owns every input and holds each input's key, so the global share,
            # the output scripts and every signature all land in a single step.
            p.generate_single_signer_ecdh_shares_with_keys([inp["private_key"].bytes for inp in input_data])
            for proof in global_proofs:
                inject_deterministic_dleq(proof)
            p.compute_sp_output_scripts()
            p.set_tx_modifiable(0x00)
            for inp in input_data:
                p.sign_input(inp["input_index"], inp["private_key"].bytes)
            emit("sign_all", p, psbt_in=psbt_in)
        else:
            n = len(input_data)
            # Round 1: each signer contributes its share. The last to do so is the first
            # party to see a share on every eligible input, so it computes the output
            # scripts, clears the modifiable flags, and may then sign its own input.
            for k, inp in enumerate(input_data):
                idx = inp["input_index"]
                p.generate_multi_signer_ecdh_shares(inp["private_key"].bytes)
                if idx in builder_proofs:
                    inject_deterministic_dleq(builder_proofs[idx])
                elif inp.get("owner") == "foreign":
                    # The builder only proves for wallet inputs; pin the cosigner's proof too so the
                    # vectors are reproducible
                    for scan_pub, _ in psbt_data["scan_keys"].values():
                        aux = hashlib.sha256(
                            f"{self.cfg.builder.input_factory.base_seed}_foreign_dleq_{idx}".encode()
                        ).digest()
                        dleq = spdk_psbt.dleq_generate_proof(inp["private_key"].bytes, scan_pub.bytes, aux)
                        add_raw_input_field(p, idx, PSBTKeyType.PSBT_IN_SP_DLEQ, scan_pub.bytes, dleq)
                last = k == n - 1
                if last:
                    p.compute_sp_output_scripts()
                    p.set_tx_modifiable(0x00)
                    p.sign_input(idx, inp["private_key"].bytes)
                suffix = f" (signer {k + 1} of {n})" if n > 1 else ""
                emit(
                    "sign_scripts" if last else "sign_share",
                    p,
                    psbt_in=psbt_in,
                    acting=idx,
                    desc_suffix=suffix,
                )
                psbt_in = snapshot(p)

            # Round 2: the output scripts are set, so the signers that had to defer can sign.
            for k, inp in enumerate(input_data[:-1]):
                idx = inp["input_index"]
                p.sign_input(idx, inp["private_key"].bytes)
                emit("sign_sig", p, psbt_in=psbt_in, acting=idx, desc_suffix=f" (signer {k + 1} of {n})")
                psbt_in = snapshot(p)

        psbt_in = snapshot(p)
        p.finalize()
        emit("finalize", p, psbt_in=psbt_in)

        # BIP-375 requires the Transaction Extractor to recompute every silent payment output
        # script from the ECDH shares and DLEQ proofs and fail if they disagree. The backend's
        # finalize() retains PSBT_IN_SP_ECDH_SHARE/PSBT_IN_SP_DLEQ and extract_transaction()
        # does not mutate the PSBT, so the extract vector carries the shares + proofs and the
        # workflow validator performs the recompute-and-verify (the backend's extractor does not).
        psbt_in = snapshot(p)
        emit("extract", p, tx=p.extract_transaction().hex(), psbt_in=psbt_in)

        return steps

    def _dleq_aux_rand_entries(
        self,
        psbt_data: Dict[str, Any],
        scenario: TestScenario,
        acting_input_idx: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """The DLEQ randomness the acting party contributes in a sign step.

        A global signer contributes one proof per scan key it shares with; a
        per-input signer contributes one proof, for the input whose key it holds.
        """
        scan_keys = psbt_data["scan_keys"]
        entries: List[Dict[str, Any]] = []

        if scenario.use_global_ecdh:
            if scenario.missing_global_dleq:
                return entries
            for scan_key_id in scenario.use_global_ecdh:
                if scan_key_id not in scan_keys:
                    continue
                entries.append({
                    "scan_key": scan_keys[scan_key_id][0].hex,
                    "aux_rand": self.cfg.builder._dleq_aux_rand(scan_key_id).hex(),
                })
            return entries

        for (input_idx, scan_key_id), (_, dleq_proof) in psbt_data["ecdh_data"].items():
            if dleq_proof is None:
                continue
            if acting_input_idx is not None and input_idx != acting_input_idx:
                continue
            if scan_key_id not in scan_keys:
                continue
            entries.append({
                "scan_key": scan_keys[scan_key_id][0].hex,
                "input_index": input_idx,
                "aux_rand": self.cfg.builder._dleq_aux_rand(scan_key_id, input_idx).hex(),
            })
        return entries

    def _scope(self, full_supp: Dict[str, Any], stage: str) -> Dict[str, Any]:
        """Project the full supplementary down to the fields kept for this stage."""
        role = self._ROLE[stage]
        scoped: Dict[str, Any] = {}
        for section, keep in self._SCOPE[role].items():
            scoped[section] = [{k: row[k] for k in keep if k in row} for row in full_supp.get(section, [])]
        return scoped


# ============================================================================
# Test Vector Generator Section
# ============================================================================


def _jade_expected_scripts(psbt_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The output scripts Jade should produce when it resolves an accepted case."""
    input_data = psbt_data["input_data"]
    eligible = [inp for inp in input_data if inp.get("is_eligible", False)]
    if not eligible:
        return []

    outpoints, outpoint_to_input = _sorted_outpoints_and_input_map(input_data, eligible)
    summed_pubkey = _sum_pubkeys_in_outpoint_order(outpoints, outpoint_to_input)
    scripts = []
    k_map = psbt_data.get("k_map")
    if k_map is None:
        k_map = psbt_data["builder"]._canonical_k_map(psbt_data["output_data"])
    for output in psbt_data["output_data"]:
        if output["output_type"] != OutputType.SILENT_PAYMENT:
            continue
        summed_private_key = None
        for inp in eligible:
            private_key = inp["private_key"]
            summed_private_key = private_key if summed_private_key is None else summed_private_key + private_key
        scan_pub = output["scan_pubkey"]
        ecdh_share = summed_private_key * scan_pub
        spend_pub = output["base_spend_pubkey"]
        if output.get("label") is not None:
            spend_pub = psbt_data["builder"]._compute_labeled_spend_key(
                scan_pub, spend_pub, output["label"]
            )
        scripts.append({
            "output_index": output["output_index"],
            "script": compute_bip352_output_script(
                outpoints,
                summed_pubkey.bytes,
                ecdh_share.bytes,
                spend_pub.bytes,
                k_map[output["output_index"]],
            ).hex(),
        })
    return scripts


def _jade_expectation(psbt_data: Dict[str, Any], scenario: TestScenario, fixture: str) -> Dict[str, Any]:
    """What a Jade fixture needs beyond the vector: its id, file name and expected result."""
    jade = {"id": scenario.id, "fixture": fixture}
    if scenario.validation_result != ValidationResult.VALID:
        return jade
    if scenario.input_stage == "contributed":
        owned = [inp["input_index"] for inp in psbt_data["input_data"] if inp.get("owner") == "wallet"]
        jade["expected_contribution"] = {
            "share_input_indices": owned,
            "unresolved_output_indices": [
                out["output_index"] for out in psbt_data["output_data"]
                if out["output_type"] == OutputType.SILENT_PAYMENT
            ],
        }
    else:
        jade["expected_scripts"] = _jade_expected_scripts(psbt_data)
    return jade


# Optional vector sets, added with --include.
INCLUDE_CHOICES = ("workflows", "experimental", "jade")
# The sets every file includes. When workflow vectors become standard, add
# "workflows" here and bump VECTOR_VERSION.
STANDARD_INCLUDES: Tuple[str, ...] = ()
VECTOR_VERSION = "1.2.0"


class TestVectorGenerator:
    """Main class to generate test vectors from configurations and code based scenarios"""

    def __init__(
        self,
        seed: str = "bip375_deterministic_seed",
        key_profile: str = "workflow",
        include: Tuple[str, ...] = (),
    ):
        self.config_generator = ConfigBasedTestGenerator(seed, key_profile)
        self.workflow_generator = WorkflowVectorGenerator(seed, key_profile="workflow")
        self.includes = sorted(set(STANDARD_INCLUDES) | set(include))
        self.experimental = []  # (description, reason) for every experimental case seen
        self.test_vectors = {
            "description": "BIP-375 Test Vectors",
            "version": VECTOR_VERSION,
            **({"includes": self.includes} if self.includes else {}),
            "notes": [
                "Generated by https://github.com/macgyver13/bip375-test-generator/",
                "Each vector includes: base64-encoded psbt, description and task",
                "Supplementary material (inputs, outputs, sp_proofs) is included for diagnostics and should not be used for validation",
                "Invalid vectors have PSBT_OUT_SCRIPT set on every sp output unless the description says it is not set.",
            ],
            "invalid": [],
            "valid": [],
        }
        if "workflows" in self.includes:
            self.test_vectors["workflows"] = []

    def generate_all_test_vectors(self) -> Dict:
        """Generate all test vectors using configuration files"""
        # Load test configurations
        test_configs_dir = Path(__file__).parent / "test_configs"

        # Load invalid test cases
        invalid_configs = list(test_configs_dir.glob("invalid/**/*.yaml"))
        for config_file in sorted(invalid_configs):
            scenarios = self.config_generator.load_test_scenarios_from_config(str(config_file))
            for scenario in scenarios:
                if scenario.experimental:
                    self.experimental.append((scenario.description, scenario.experimental))
                    if "experimental" not in self.includes:
                        continue
                if scenario.include and scenario.include not in self.includes:
                    continue
                test_vector = self.config_generator.generate_test_vector_from_scenario(scenario)
                self.test_vectors["invalid"].append(test_vector)

        # Load valid test cases
        valid_configs = list(test_configs_dir.glob("valid/**/*.yaml"))
        for config_file in sorted(valid_configs):
            scenarios = self.config_generator.load_test_scenarios_from_config(str(config_file))
            for scenario in scenarios:
                if scenario.experimental:
                    self.experimental.append((scenario.description, scenario.experimental))
                    if "experimental" not in self.includes:
                        continue
                if scenario.include and scenario.include not in self.includes:
                    continue
                test_vector = self.config_generator.generate_test_vector_from_scenario(scenario)
                self.test_vectors["valid"].append(test_vector)

        # Jade device cases. Some are device policy rather than BIP-375 violations, so they
        # carry no violates list, and every vector in the set is labeled jade
        if "jade" in self.includes:
            for config_file in sorted(test_configs_dir.glob("jade/*.yaml")):
                scenarios = self.config_generator.load_test_scenarios_from_config(str(config_file), require_violates=False)
                for number, scenario in enumerate(scenarios):
                    test_vector = self.config_generator.generate_test_vector_from_scenario(scenario)
                    psbt_data = self.config_generator.builder.build_psbt(scenario)
                    psbt_data["builder"] = self.config_generator.builder
                    test_vector["jade"] = _jade_expectation(psbt_data, scenario, f"{config_file.stem}_{number:02d}")
                    self.test_vectors[scenario.validation_result.value].append(test_vector)

        # Generate workflow (step-by-step) vectors
        if "workflows" in self.includes:
            self.test_vectors["workflows"] = self.workflow_generator.generate()
        else:
            # expected.psbt describes a role transition, so it ships with the workflow set
            for vector in self.test_vectors["valid"]:
                vector.pop("expected", None)
        # The seeded wallets behind every input key, so any implementer can load them.
        # The current profile's keys come from no wallet, so it lists none, but the
        # workflow steps always use the workflow wallets.
        wallets = []
        profile = self.config_generator.builder.input_factory.jade_profile
        seeded = isinstance(profile, WorkflowKeyProfile)
        if seeded:
            wallets += profile.wallets
        if "workflows" in self.includes:
            wallets += [w for w in WorkflowKeyProfile().wallets if w not in wallets]
        if wallets:
            self.test_vectors["wallets"] = wallets
            # With the current profile only the workflow keys come from these wallets
            if seeded:
                input_keys, sp_keys = "Input keys", "Silent payment scan and spend keys"
            else:
                input_keys, sp_keys = "Workflow input keys", "Workflow silent payment scan and spend keys"
            self.test_vectors["notes"] += [
                f"{input_keys} are BIP32 from the wallets in this file: m/purpose'/1'/0'/branch/index",
                f"{sp_keys} are BIP-352 from the first wallet in this file: m/352'/1'/account'/1'/0 and m/352'/1'/account'/0'/0",
                "private_key and public_key are the key at the path (the internal key for P2TR); signers apply any BIP-341 tweak themselves",
            ]

        return self.test_vectors

    def save_test_vectors(self, filename: str = "test_vectors.json", include_hex: bool = False):
        """Generate and save all test vectors"""
        all_vectors = self.generate_all_test_vectors()

        if include_hex:
            for vector in all_vectors["invalid"] + all_vectors["valid"]:
                vector["supplementary"]["hex"] = base64.b64decode(vector["psbt"]).hex()

        with open(filename, "w") as f:
            json.dump(all_vectors, f, indent=2)

        workflow_count = len(all_vectors.get("workflows", []))
        print(
            f"Generated {len(all_vectors['invalid'])} invalid and {len(all_vectors['valid'])} valid test vectors"
            f" and {workflow_count} workflow steps"
        )
        print(f"Saved to {filename}")


if __name__ == "__main__":
    print(f"Using PSBT backend {spdk_psbt.BACKEND_LABEL}")

    parser = argparse.ArgumentParser(description="Generate BIP-375 test vectors")
    parser.add_argument("--key-profile", choices=("current", "jade", "workflow"), default="workflow")
    parser.add_argument(
        "--include",
        type=lambda value: tuple(item for item in value.split(",") if item),
        default=(),
        help=f"Comma-separated optional sets to add: {', '.join(INCLUDE_CHOICES)}",
    )
    parser.add_argument(
        "--hex",
        action="store_true",
        help="Add each serialized PSBT as supplementary.hex, for diagnostics",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).parent / "bip375_test_vectors.json",
        help="Where to write the vector file",
    )
    args = parser.parse_args()
    unknown = sorted(set(args.include) - set(INCLUDE_CHOICES))
    if unknown:
        parser.error(f"unknown --include value: {', '.join(unknown)}")

    # Create test configs directory structure if it doesn't exist
    test_configs_dir = Path(__file__).parent / "test_configs"
    test_configs_dir.mkdir(exist_ok=True)
    (test_configs_dir / "invalid").mkdir(exist_ok=True)
    (test_configs_dir / "valid").mkdir(exist_ok=True)

    generator = TestVectorGenerator(key_profile=args.key_profile, include=args.include)
    generator.save_test_vectors(str(args.output), include_hex=args.hex)
    if generator.experimental:
        state = "included" if "experimental" in generator.includes else "omitted"
        print(f"Experimental vectors ({len(generator.experimental)}, {state}):")
        for description, reason in generator.experimental:
            print(f"  {description} [{reason}]")
