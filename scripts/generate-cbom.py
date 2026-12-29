#!/usr/bin/env python3
"""Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for `rtci`.

Satisfies CISA, NIST IR 8547, EO 14412, OMB M-26-15, and DoD ATO supply-chain
requirements by enumerating every cryptographic algorithm, key-exchange group,
signature scheme, protocol profile, and FIPS 140-3 module boundary implemented
by the `rtci` workspace.

Zero external dependencies (Python 3 standard library only).

Usage:
    python3 scripts/generate-cbom.py --output rtci-cbom.cdx.json
    python3 scripts/generate-cbom.py --version v1.7.0 --output rtci-cbom.cdx.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import re
import sys
import uuid
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parent.parent
CARGO_TOML = ROOT / "Cargo.toml"


def read_workspace_version() -> str:
    """Extract `[workspace.package].version` from the root Cargo.toml."""
    text = CARGO_TOML.read_text(encoding="utf-8")
    in_pkg = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_pkg = stripped == "[workspace.package]"
            continue
        if in_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    return "0.0.0"


def crypto_algorithm(
    *,
    bom_ref: str,
    name: str,
    primitive: str,
    parameter_set: str | None = None,
    mode: str | None = None,
    oid: str | None = None,
    nist_quantum_security_level: int = 0,
    classical_security_level: int | None = None,
    crypto_functions: list[str] | None = None,
    description: str = "",
    cnsa_2_0: bool = False,
    fips_approved: bool = False,
) -> dict[str, Any]:
    algo_props: dict[str, Any] = {
        "primitive": primitive,
        "executionEnvironment": "software-plain-ram",
        "implementationPlatform": "rust-memory-safe",
        "certificationLevel": ["fips140-3-l1"] if fips_approved else ["none"],
        "nistQuantumSecurityLevel": nist_quantum_security_level,
    }
    if parameter_set is not None:
        algo_props["parameterSetIdentifier"] = parameter_set
    if mode is not None:
        algo_props["mode"] = mode
    if classical_security_level is not None:
        algo_props["classicalSecurityLevel"] = classical_security_level
    if crypto_functions:
        algo_props["cryptoFunctions"] = crypto_functions

    crypto_props: dict[str, Any] = {
        "assetType": "algorithm",
        "algorithmProperties": algo_props,
    }
    if oid is not None:
        crypto_props["oid"] = oid

    properties = [
        {"name": "rtci:cnsa-2.0-approved", "value": "true" if cnsa_2_0 else "false"},
        {"name": "rtci:fips-140-3-boundary", "value": "aws-lc-fips-sys" if fips_approved else "non-fips"},
    ]

    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "description": description,
        "cryptoProperties": crypto_props,
        "properties": properties,
    }


def crypto_protocol(
    *,
    bom_ref: str,
    name: str,
    protocol_type: str,
    version: str,
    cipher_suites: list[dict[str, Any]],
    crypto_ref_array: list[str],
    description: str = "",
) -> dict[str, Any]:
    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "description": description,
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {
                "type": protocol_type,
                "version": version,
                "cipherSuites": cipher_suites,
                "cryptoRefArray": crypto_ref_array,
            },
        },
    }


def build_cbom(version: str, timestamp: str | None = None) -> dict[str, Any]:
    """Build the complete CycloneDX 1.6 CBOM document for `rtci`."""
    clean_ver = version.lstrip("v")
    if timestamp is None:
        timestamp = (
            datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    # Deterministic UUIDv5 per release version so CBOM generation is reproducible.
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://rtci.dev/cbom/rtci/{clean_ver}")

    components: list[dict[str, Any]] = [
        # --- Post-Quantum Key Encapsulation (FIPS 203) ---
        crypto_algorithm(
            bom_ref="alg:ml-kem-1024",
            name="ML-KEM-1024",
            primitive="kem",
            parameter_set="1024",
            oid="2.16.840.1.101.3.4.4.3",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["keygen", "encapsulate", "decapsulate"],
            description="NIST FIPS 203 ML-KEM-1024 pure PQC key encapsulation (TLS/DTLS 1.3 group 0x0202, draft-ietf-tls-mlkem; NSA CNSA 2.0).",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:secp384r1-mlkem1024",
            name="SecP384r1MLKEM1024",
            primitive="combiner",
            parameter_set="1024",
            nist_quantum_security_level=5,
            classical_security_level=192,
            crypto_functions=["keygen", "encapsulate", "decapsulate", "keyagree"],
            description="RFC 10024 hybrid P-384 ECDHE + FIPS 203 ML-KEM-1024 key exchange (TLS/DTLS 1.3 group 0x11ED; NSA CNSA 2.0 transitional).",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:x25519-mlkem768",
            name="X25519MLKEM768",
            primitive="combiner",
            parameter_set="768",
            nist_quantum_security_level=3,
            classical_security_level=128,
            crypto_functions=["keygen", "encapsulate", "decapsulate", "keyagree"],
            description="RFC 10024 hybrid X25519 + FIPS 203 ML-KEM-768 key exchange (TLS/DTLS 1.3 group 0x11EC; browser interop; disallowed under Cnsa20Policy).",
            cnsa_2_0=False,
            fips_approved=False,
        ),
        # --- Post-Quantum Digital Signatures (FIPS 204) ---
        crypto_algorithm(
            bom_ref="alg:ml-dsa-87",
            name="ML-DSA-87",
            primitive="signature",
            parameter_set="87",
            oid="2.16.840.1.101.3.4.3.19",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["keygen", "sign", "verify"],
            description="NIST FIPS 204 ML-DSA-87 digital signature (DTLS 1.3 scheme 0x0906, X.509 RFC 9881; NSA CNSA 2.0).",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        # --- Classical Asymmetric (CNSA 2.0 Transitional & WebRTC Interop) ---
        crypto_algorithm(
            bom_ref="alg:ecdsa-p384-sha384",
            name="ECDSA-P384-SHA384",
            primitive="signature",
            parameter_set="384",
            oid="1.2.840.10045.4.3.3",
            nist_quantum_security_level=0,
            classical_security_level=192,
            crypto_functions=["keygen", "sign", "verify"],
            description="ECDSA over NIST P-384 with SHA-384 (DTLS 1.3 scheme 0x0503; permitted in Cnsa20Policy::transitional(), rejected in Cnsa20Policy::strict()).",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:ecdsa-p256-sha256",
            name="ECDSA-P256-SHA256",
            primitive="signature",
            parameter_set="256",
            oid="1.2.840.10045.4.3.2",
            nist_quantum_security_level=0,
            classical_security_level=128,
            crypto_functions=["keygen", "sign", "verify"],
            description="ECDSA over NIST P-256 with SHA-256 (default WebRTC browser interop; disallowed under Cnsa20Policy).",
            cnsa_2_0=False,
            fips_approved=True,
        ),
        # --- Symmetric AEAD & Stream Ciphers ---
        crypto_algorithm(
            bom_ref="alg:aes-256-gcm",
            name="AES-256-GCM",
            primitive="ae",
            parameter_set="256",
            mode="gcm",
            oid="2.16.840.1.101.3.4.1.46",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["encrypt", "decrypt", "tag"],
            description="NIST SP 800-38D AES-256-GCM used by DTLS 1.3 (TLS_AES_256_GCM_SHA384), SRTP (RFC 7714 SRTP_AEAD_AES_256_GCM), and SFrame (RFC 9605 AES_256_GCM_SHA512_128).",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:aes-128-gcm",
            name="AES-128-GCM",
            primitive="ae",
            parameter_set="128",
            mode="gcm",
            oid="2.16.840.1.101.3.4.1.6",
            nist_quantum_security_level=1,
            classical_security_level=128,
            crypto_functions=["encrypt", "decrypt", "tag"],
            description="AES-128-GCM for standard WebRTC DTLS/SRTP/SFrame interop (disallowed under Cnsa20Policy).",
            cnsa_2_0=False,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:aes-256-ctr",
            name="AES-256-CTR",
            primitive="stream-cipher",
            parameter_set="256",
            mode="ctr",
            oid="2.16.840.1.101.3.4.1.42",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["encrypt", "decrypt"],
            description="AES-256-CTR routed through AWS-LC FIPS boundary when crypto-aws-lc-fips is enabled.",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        # --- Hash, MAC, KDF ---
        crypto_algorithm(
            bom_ref="alg:sha-384",
            name="SHA-384",
            primitive="hash",
            parameter_set="384",
            oid="2.16.840.1.101.3.4.2.2",
            nist_quantum_security_level=5,
            classical_security_level=192,
            crypto_functions=["digest"],
            description="NIST FIPS 180-4 SHA-384 used for DTLS 1.3 transcript/HKDF, SDP fingerprints (a=fingerprint:sha-384), and CNSA 2.0 integrity.",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:sha-512",
            name="SHA-512",
            primitive="hash",
            parameter_set="512",
            oid="2.16.840.1.101.3.4.2.3",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["digest"],
            description="NIST FIPS 180-4 SHA-512 used for SFrame AES_256_GCM_SHA512_128 HKDF and SDP sha-512 fingerprint verification.",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:hmac-sha-384",
            name="HMAC-SHA-384",
            primitive="mac",
            parameter_set="384",
            oid="1.2.840.113549.2.10",
            nist_quantum_security_level=5,
            classical_security_level=192,
            crypto_functions=["tag", "keygen"],
            description="HMAC-SHA-384 / HKDF-SHA-384 inside DTLS 1.3 key schedule.",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:hmac-sha-256",
            name="HMAC-SHA-256",
            primitive="mac",
            parameter_set="256",
            oid="1.2.840.113549.2.9",
            nist_quantum_security_level=3,
            classical_security_level=128,
            crypto_functions=["tag"],
            description="RFC 8489 STUN/TURN MESSAGE-INTEGRITY-SHA256 and PASSWORD-ALGORITHM=SHA-256 (enforced by rtci-turn Server::with_require_sha256_auth(true)).",
            cnsa_2_0=False,
            fips_approved=True,
        ),
        crypto_algorithm(
            bom_ref="alg:sp800-90a-drbg",
            name="CTR_DRBG-AES-256",
            primitive="drbg",
            parameter_set="256",
            nist_quantum_security_level=5,
            classical_security_level=256,
            crypto_functions=["generate"],
            description="NIST SP 800-90A DRBG provided by aws-lc-fips-sys SystemRandom when crypto-aws-lc-fips is active.",
            cnsa_2_0=True,
            fips_approved=True,
        ),
        # --- Protocol Profiles ---
        crypto_protocol(
            bom_ref="proto:dtls-1.3-cnsa2",
            name="DTLS 1.3 (NSA CNSA 2.0 Profile)",
            protocol_type="tls",
            version="DTLS 1.3 (RFC 9147)",
            cipher_suites=[
                {
                    "name": "TLS_AES_256_GCM_SHA384",
                    "algorithms": [
                        "alg:aes-256-gcm",
                        "alg:sha-384",
                        "alg:hmac-sha-384",
                        "alg:ml-kem-1024",
                        "alg:secp384r1-mlkem1024",
                        "alg:ml-dsa-87",
                    ],
                    "identifiers": ["0x13, 0x02"],
                }
            ],
            crypto_ref_array=[
                "alg:ml-kem-1024",
                "alg:secp384r1-mlkem1024",
                "alg:ml-dsa-87",
                "alg:ecdsa-p384-sha384",
                "alg:aes-256-gcm",
                "alg:sha-384",
                "alg:hmac-sha-384",
            ],
            description="Sans-I/O DTLS 1.3 transport in rtci-dtls with Cnsa20Policy::strict_pure_pqc() / strict() / transitional() and RFC 9266 tls-exporter channel binding.",
        ),
        crypto_protocol(
            bom_ref="proto:srtp-aead-aes256",
            name="DTLS-SRTP (RFC 5764 / RFC 7714 AES-256-GCM)",
            protocol_type="other",
            version="SRTP_AEAD_AES_256_GCM (0x0008)",
            cipher_suites=[
                {
                    "name": "SRTP_AEAD_AES_256_GCM",
                    "algorithms": ["alg:aes-256-gcm"],
                    "identifiers": ["0x00, 0x08"],
                }
            ],
            crypto_ref_array=["alg:aes-256-gcm"],
            description="Real-time RTP/RTCP media protection in rtci-srtp locked to SRTP_AEAD_AES_256_GCM under Cnsa20Policy.",
        ),
        crypto_protocol(
            bom_ref="proto:sframe-aes256",
            name="SFrame End-to-End Media Encryption (RFC 9605)",
            protocol_type="other",
            version="RFC 9605",
            cipher_suites=[
                {
                    "name": "AES_256_GCM_SHA512_128",
                    "algorithms": ["alg:aes-256-gcm", "alg:sha-512"],
                    "identifiers": ["0x00, 0x05"],
                }
            ],
            crypto_ref_array=["alg:aes-256-gcm", "alg:sha-512"],
            description="Zero-trust end-to-end media encryption across untrusted SFUs in rtci-sframe.",
        ),
        crypto_protocol(
            bom_ref="proto:turn-tls-cnsa2",
            name="TURN-over-TLS 1.3 (RFC 8656 / RFC 7350 CNSA 2.0 + mTLS)",
            protocol_type="tls",
            version="TLS 1.3",
            cipher_suites=[
                {
                    "name": "TLS_AES_256_GCM_SHA384",
                    "algorithms": [
                        "alg:aes-256-gcm",
                        "alg:sha-384",
                        "alg:hmac-sha-256",
                        "alg:ml-kem-1024",
                        "alg:secp384r1-mlkem1024",
                    ],
                    "identifiers": ["0x13, 0x02"],
                }
            ],
            crypto_ref_array=[
                "alg:aes-256-gcm",
                "alg:sha-384",
                "alg:hmac-sha-256",
                "alg:ml-kem-1024",
                "alg:secp384r1-mlkem1024",
            ],
            description="Native turns: server/client in rtci-turn supporting TlsServerConfig::with_cnsa_2_0(), mTLS client CA verification, and RFC 8489 SHA-256-only auth.",
        ),
        # --- Cryptographic Module Boundary ---
        {
            "type": "library",
            "bom-ref": "module:aws-lc-fips-sys",
            "name": "aws-lc-fips-sys",
            "description": "AWS-LC FIPS 140-3 validated cryptographic module activated by `--features crypto-aws-lc-fips` and runtime-enforced by `with_require_fips(true)`.",
            "properties": [
                {"name": "rtci:cargo-feature", "value": "crypto-aws-lc-fips"},
                {"name": "rtci:runtime-guard", "value": "SettingEngineBuilder::with_require_fips(true)"},
                {"name": "rtci:runtime-probe", "value": "rtci::crypto::providers::is_fips_mode()"},
            ],
        },
    ]

    dependencies = [
        {
            "ref": f"pkg:cargo/rtci@{clean_ver}",
            "dependsOn": [
                "proto:dtls-1.3-cnsa2",
                "proto:srtp-aead-aes256",
                "proto:sframe-aes256",
                "proto:turn-tls-cnsa2",
                "module:aws-lc-fips-sys",
            ],
        }
    ]

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "rtci-generate-cbom",
                        "version": clean_ver,
                    }
                ]
            },
            "component": {
                "type": "library",
                "bom-ref": f"pkg:cargo/rtci@{clean_ver}",
                "name": "rtci",
                "version": clean_ver,
                "purl": f"pkg:cargo/rtci@{clean_ver}",
                "licenses": [
                    {"expression": "MIT OR Apache-2.0"},
                ],
                "description": "Pure-Rust sans-I/O WebRTC, DTLS 1.3, SRTP, SCTP, ICE, STUN, TURN, and MoQ stack with NSA CNSA 2.0 and FIPS 140-3 support.",
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.6 CBOM for rtci")
    parser.add_argument(
        "--version",
        default=None,
        help="Release version (defaults to workspace.package.version in Cargo.toml)",
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="Override metadata.timestamp (RFC 3339 UTC) for deterministic output",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="Output JSON path (or '-' for stdout)",
    )
    args = parser.parse_args(argv)

    version = args.version or read_workspace_version()
    doc = build_cbom(version=version, timestamp=args.timestamp)
    rendered = json.dumps(doc, indent=2) + "\n"

    if args.output == "-":
        sys.stdout.write(rendered)
    else:
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
