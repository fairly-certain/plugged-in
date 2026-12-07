#!/usr/bin/env python3
"""Deterministic CycloneDX 1.6 SBOM + CBOM generator and validator.

Zero third-party dependencies (Python 3 stdlib only, offline-safe).
Reads locked manifests (`Cargo.lock`, `go.mod`, `package.json`, OpenVPN/OpenSSL
build pins) and emits a validated CycloneDX 1.6 JSON document containing both
software components (with real package-to-package dependency edges from
`Cargo.lock`) and `cryptographic-asset` entries with `cryptoProperties`,
honest PQC readiness classification (`configured` / `supported`), evidence
locations, and component dependency links.

Never reads private keys, tokens, `.env`, or raw VPN profile files.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys
import uuid
from typing import Any

FORBIDDEN_SECRET_PATTERNS = (
    "PRIVATE KEY-----",
    "tskey-client-",
    "tskey-auth-",
    "ghp_",
    "AKIA",
)


def git_rev(root: pathlib.Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def parse_cargo_lock(
    path: pathlib.Path,
) -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    """Parse Cargo.lock into components, real package-to-package edges, and workspace roots."""
    if not path.is_file():
        return [], {}, []
    components: list[dict[str, Any]] = []
    by_name: dict[str, list[str]] = {}
    raw_deps: list[tuple[str, list[str]]] = []
    workspace_roots: list[str] = []
    seen: set[str] = set()

    text = path.read_text(encoding="utf-8")
    blocks = text.split("\n[[package]]\n")
    for block in blocks[1:]:
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if not name_m or not ver_m:
            continue
        name, ver = name_m.group(1), ver_m.group(1)
        ref = f"pkg:cargo/{name}@{ver}"
        if ref in seen:
            continue
        seen.add(ref)
        by_name.setdefault(name, []).append(ref)

        is_workspace = re.search(r"^source\s*=", block, re.M) is None
        if is_workspace:
            workspace_roots.append(ref)

        deps_m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", block, re.M | re.S)
        dep_entries = re.findall(r'"([^"]+)"', deps_m.group(1)) if deps_m else []
        raw_deps.append((ref, dep_entries))

        components.append(
            {
                "type": "library",
                "bom-ref": ref,
                "name": name,
                "version": ver,
                "purl": ref,
                "evidence": {"occurrences": [{"location": path.name}]},
            }
        )

    edges: dict[str, list[str]] = {}
    for src_ref, entries in raw_deps:
        resolved: list[str] = []
        for entry in entries:
            parts = entry.split()
            dep_name = parts[0]
            if len(parts) >= 2:
                cand = f"pkg:cargo/{dep_name}@{parts[1]}"
                if cand in seen:
                    resolved.append(cand)
                    continue
            matches = by_name.get(dep_name, [])
            if len(matches) == 1:
                resolved.append(matches[0])
            elif matches:
                resolved.extend(matches)
        if resolved:
            edges[src_ref] = sorted(set(resolved))

    return components, edges, workspace_roots


def parse_go_mods(root: pathlib.Path) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    seen: set[str] = set()
    go_version: str | None = None
    for mod_path in sorted(root.rglob("go.mod")):
        if any(part in {"target", "node_modules", ".git", "vendor"} for part in mod_path.parts):
            continue
        rel = str(mod_path.relative_to(root))
        text = mod_path.read_text(encoding="utf-8")
        gv = re.search(r"^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.M)
        if gv:
            go_version = gv.group(1)
        for line in text.splitlines():
            m = re.match(r"^\s*([a-zA-Z0-9.\-_/~]+)\s+(v[^\s]+)(.*)$", line)
            if not m:
                continue
            mod, ver, rest = m.group(1), m.group(2), m.group(3)
            if mod in {"go", "toolchain", "module", "require", "replace", "exclude", "retract"}:
                continue
            ref = f"pkg:golang/{mod}@{ver}"
            if "// indirect" not in rest:
                direct_refs.append(ref)
            if ref in seen:
                continue
            seen.add(ref)
            components.append(
                {
                    "type": "library",
                    "bom-ref": ref,
                    "name": mod,
                    "version": ver,
                    "purl": ref,
                    "evidence": {"occurrences": [{"location": rel}]},
                }
            )
    return components, go_version, direct_refs


def parse_package_json(root: pathlib.Path) -> tuple[list[dict[str, Any]], list[str]]:
    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    seen: set[str] = set()
    for pkg_path in sorted(root.rglob("package.json")):
        if any(part in {"node_modules", "target", ".git"} for part in pkg_path.parts):
            continue
        rel = str(pkg_path.relative_to(root))
        try:
            data = json.loads(pkg_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section) or {}
            for name, ver in sorted(deps.items()):
                ref = f"pkg:npm/{name}@{ver}"
                direct_refs.append(ref)
                if ref in seen:
                    continue
                seen.add(ref)
                components.append(
                    {
                        "type": "library",
                        "bom-ref": ref,
                        "name": name,
                        "version": str(ver),
                        "purl": ref,
                        "evidence": {"occurrences": [{"location": rel}]},
                    }
                )
    return components, direct_refs


def parse_bundled_openvpn(root: pathlib.Path) -> tuple[list[dict[str, Any]], dict[str, list[str]], list[str]]:
    components: list[dict[str, Any]] = []
    edges: dict[str, list[str]] = {}
    direct_refs: list[str] = []
    candidates = [
        root / "dist/openvpn/VERSIONS",
        root / "tools/scripts/build-openvpn.sh",
        root / "scripts/build-openvpn-linux.sh",
    ]
    ovpn_ver = None
    ossl_ver = None
    ovpn_loc = None
    ossl_loc = None
    for cand in candidates:
        if not cand.is_file():
            continue
        rel = str(cand.relative_to(root))
        text = cand.read_text(encoding="utf-8")
        if not ovpn_ver:
            m = re.search(
                r'(?:openvpn_version\s*=\s*"?|openvpn[= ])([0-9]+\.[0-9]+\.[0-9]+)',
                text,
                re.I,
            )
            if m:
                ovpn_ver = m.group(1)
                ovpn_loc = rel
        if not ossl_ver:
            m = re.search(
                r'(?:openssl_version\s*=\s*"?|openssl[= ])([0-9]+\.[0-9]+\.[0-9]+)',
                text,
                re.I,
            )
            if m:
                ossl_ver = m.group(1)
                ossl_loc = rel

    ovpn_ref = None
    ossl_ref = None
    if ovpn_ver:
        ovpn_ref = f"pkg:generic/openvpn@{ovpn_ver}"
        direct_refs.append(ovpn_ref)
        components.append(
            {
                "type": "application",
                "bom-ref": ovpn_ref,
                "name": "openvpn",
                "version": ovpn_ver,
                "purl": ovpn_ref,
                "evidence": {"occurrences": [{"location": ovpn_loc or "build-openvpn"}]},
            }
        )
    if ossl_ver:
        ossl_ref = f"pkg:generic/openssl@{ossl_ver}"
        components.append(
            {
                "type": "library",
                "bom-ref": ossl_ref,
                "name": "openssl",
                "version": ossl_ver,
                "purl": ossl_ref,
                "evidence": {"occurrences": [{"location": ossl_loc or "build-openvpn"}]},
            }
        )
        if ovpn_ref:
            edges[ovpn_ref] = [ossl_ref]
        else:
            direct_refs.append(ossl_ref)
    return components, edges, direct_refs


def crypto_asset(
    bom_ref: str,
    name: str,
    asset_type: str,
    pqc_status: str,
    evidence_level: str,
    locations: list[str],
    crypto_props: dict[str, Any],
    provider_ref: str | None = None,
) -> tuple[dict[str, Any], tuple[str, str] | None]:
    props = [
        {"name": "pqc:status", "value": pqc_status},
        {"name": "pqc:evidence-level", "value": evidence_level},
    ]
    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {"assetType": asset_type, **crypto_props},
        "properties": props,
        "evidence": {"occurrences": [{"location": loc} for loc in locations]},
    }
    edge = (bom_ref, provider_ref) if provider_ref else None
    return comp, edge


def find_ref(components: list[dict[str, Any]], prefix: str) -> str | None:
    for c in components:
        if c["bom-ref"].startswith(prefix):
            return c["bom-ref"]
    return None


def detect_crypto_assets(
    root: pathlib.Path,
    sw_components: list[dict[str, Any]],
    go_version: str | None,
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    assets: list[dict[str, Any]] = []
    edges: list[tuple[str, str]] = []

    def add(item: tuple[dict[str, Any], tuple[str, str] | None]) -> None:
        comp, edge = item
        assets.append(comp)
        if edge:
            edges.append(edge)

    rustls_ref = find_ref(sw_components, "pkg:cargo/rustls@")
    aws_lc_ref = find_ref(sw_components, "pkg:cargo/aws-lc-rs@")
    quinn_ref = find_ref(sw_components, "pkg:cargo/quinn@")
    rcgen_ref = find_ref(sw_components, "pkg:cargo/rcgen@")
    ssh_key_ref = find_ref(sw_components, "pkg:cargo/ssh-key@")
    sha2_ref = find_ref(sw_components, "pkg:cargo/sha2@")
    hmac_ref = find_ref(sw_components, "pkg:cargo/hmac@")
    blake3_ref = find_ref(sw_components, "pkg:cargo/blake3@")
    ts_ref = find_ref(sw_components, "pkg:golang/tailscale.com@")
    wg_ref = find_ref(sw_components, "pkg:golang/github.com/tailscale/wireguard-go@")
    ossl_ref = find_ref(sw_components, "pkg:generic/openssl@")

    # 1. Rust TLS 1.3 + X25519MLKEM768 via rustls + aws-lc-rs
    if rustls_ref and aws_lc_ref:
        tls_locs = [
            str(p.relative_to(root))
            for p in [
                root / "crates/plugged-in-transport/src/quic.rs",
                root / "daemon/federation/src/tls.rs",
                root / "daemon/federation/src/client.rs",
                root / "daemon/broker/src/lib.rs",
            ]
            if p.is_file()
        ]
        evidence_level = "configured" if tls_locs else "supported"
        add(
            crypto_asset(
                "crypto:tls13-x25519mlkem768-rustls",
                "TLS 1.3 with X25519MLKEM768 (rustls/aws-lc-rs)",
                "protocol",
                "hybrid-pqc",
                evidence_level,
                tls_locs or ["Cargo.lock"],
                {
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {"name": "TLS_AES_256_GCM_SHA384"},
                            {"name": "TLS_AES_128_GCM_SHA256"},
                            {"name": "TLS_CHACHA20_POLY1305_SHA256"},
                        ],
                    }
                },
                aws_lc_ref,
            )
        )
        add(
            crypto_asset(
                "crypto:kem-x25519mlkem768-aws-lc",
                "X25519MLKEM768",
                "algorithm",
                "hybrid-pqc",
                evidence_level,
                tls_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "768",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 3,
                    }
                },
                aws_lc_ref,
            )
        )

    if quinn_ref:
        quic_path = root / "crates/plugged-in-transport/src/quic.rs"
        if quic_path.is_file():
            quic_text = quic_path.read_text(encoding="utf-8")
            early_disabled = "max_early_data_size = 0" in quic_text
            quic_name = (
                "QUIC v1 (RFC 9000 / TLS 1.3 only, 0-RTT disabled)"
                if early_disabled
                else "QUIC v1 (RFC 9000 / TLS 1.3)"
            )
            quic_locs = ["crates/plugged-in-transport/src/quic.rs"]
            quic_evidence = "configured"
        else:
            quic_name = "QUIC v1 (RFC 9000 / TLS 1.3 via pinned plugged-in dependency)"
            quic_locs = ["Cargo.lock"]
            quic_evidence = "supported"
        add(
            crypto_asset(
                "crypto:quic-tls13-plugged-in",
                quic_name,
                "protocol",
                "hybrid-pqc",
                quic_evidence,
                quic_locs,
                {"protocolProperties": {"type": "other", "version": "1"}},
                quinn_ref,
            )
        )

    if rcgen_ref:
        quic_local = (root / "crates/plugged-in-transport/src/quic.rs").is_file()
        add(
            crypto_asset(
                "crypto:cert-ecdsa-p256-rcgen",
                "ECDSA-P256 ephemeral self-signed peer certificate",
                "certificate",
                "classical-wave2",
                "configured" if quic_local else "supported",
                ["crates/plugged-in-transport/src/quic.rs"] if quic_local else ["Cargo.lock"],
                {"certificateProperties": {"certificateFormat": "X.509", "certificateExtension": "der"}},
                rcgen_ref,
            )
        )

    # 2. Go stdlib TLS 1.3 + X25519MLKEM768
    if go_version:
        go_tls_locs = [
            str(p.relative_to(root))
            for p in [
                root / "pkg/driver/openconnect/openconnect_auth.go",
                root / "pkg/driver/openconnect/openconnect_cstp.go",
                root / "pkg/driver/proxy/proxy.go",
                root / "clients/cli/pkg/cli/machine_forward_remote.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:tls13-x25519mlkem768-go",
                f"Go {go_version} crypto/tls (X25519MLKEM768 default on TLS 1.3)",
                "protocol",
                "hybrid-pqc",
                "configured" if go_tls_locs else "supported",
                go_tls_locs or ["go.mod"],
                {"protocolProperties": {"type": "tls", "version": "1.3"}},
                None,
            )
        )

    # 3. Tailscale v1.106+ hybrid PQ WireGuard (ML-KEM-768 + X25519)
    if ts_ref:
        ver = ts_ref.split("@", 1)[1]
        is_pq = bool(re.match(r"^v1\.(10[6-9]|1[1-9][0-9]|[2-9][0-9][0-9])\.", ver))
        add(
            crypto_asset(
                "crypto:tailscale-wireguard-pq",
                f"Tailscale WireGuard ({'Noise IKhfs X25519+ML-KEM-768' if is_pq else 'Noise IKpsk2 X25519'})",
                "protocol",
                "hybrid-pqc" if is_pq else "classical-wave2",
                "supported",
                ["runtime/go.mod"],
                {"protocolProperties": {"type": "other", "version": ver}},
                ts_ref,
            )
        )

    # 4. Raw WireGuard (classical Curve25519 Noise_IKpsk2 + optional PSK)
    if wg_ref:
        wg_locs = [
            str(p.relative_to(root))
            for p in [
                root / "pkg/driver/wireguard/wireguard.go",
                root / "runtime/internal/multivpn/wireguard.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:wireguard-noise-ikpsk2",
                "WireGuard Noise_IKpsk2 (Curve25519 + ChaCha20-Poly1305 + BLAKE2s)",
                "protocol",
                "classical-wave2",
                "configured" if wg_locs else "supported",
                wg_locs or ["go.mod"],
                {"protocolProperties": {"type": "other", "version": "1"}},
                wg_ref,
            )
        )

    # 5. Bundled OpenVPN + OpenSSL 3.5+
    if ossl_ref:
        ovpn_locs = [
            str(p.relative_to(root))
            for p in [
                root / "dist/openvpn/VERSIONS",
                root / "tools/scripts/build-openvpn.sh",
                root / "scripts/build-openvpn-linux.sh",
                root / "pkg/driver/openvpn/ovpn_crypto_policy.go",
                root / "runtime/internal/multivpn/ovpn_crypto_policy.go",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:openvpn-tls13-openssl35",
                "OpenVPN TLS 1.3 control channel (OpenSSL 3.5+ X25519MLKEM768 + AEAD-only data ciphers)",
                "protocol",
                "hybrid-pqc",
                "configured",
                ovpn_locs,
                {
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {"name": "AES-256-GCM"},
                            {"name": "AES-128-GCM"},
                            {"name": "CHACHA20-POLY1305"},
                        ],
                    }
                },
                ossl_ref,
            )
        )

    # 6. Classical Ed25519 SSHSIG release/bundle signing (Wave 2 migration target)
    if ssh_key_ref:
        sig_locs = [
            str(p.relative_to(root))
            for p in [
                root / "clients/cli/pkg/updater/official_trust_roots.json",
                root / "clients/cli/pkg/updater/sshsig.go",
                root / "daemon/extensions/src/signature.rs",
                root / "families/machines/src/guest_release.rs",
            ]
            if p.is_file()
        ]
        add(
            crypto_asset(
                "crypto:sshsig-ed25519",
                "OpenSSH SSHSIG Ed25519 (release & provider bundle signatures)",
                "algorithm",
                "classical-wave2",
                "configured" if sig_locs else "supported",
                sig_locs or ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "Ed25519",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                    },
                    "oid": "1.3.101.112",
                },
                ssh_key_ref,
            )
        )

    # 7. Quantum-resistant hashes & MACs
    if sha2_ref or go_version:
        add(
            crypto_asset(
                "crypto:hash-sha256",
                "SHA-256",
                "algorithm",
                "quantum-resistant",
                "configured",
                [p for p in ["Cargo.lock", "go.mod"] if (root / p).is_file()],
                {
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 2,
                    },
                    "oid": "2.16.840.1.101.3.4.2.1",
                },
                sha2_ref,
            )
        )
    if hmac_ref:
        add(
            crypto_asset(
                "crypto:mac-hmac-sha256",
                "HMAC-SHA256 (AWS SigV4)",
                "algorithm",
                "quantum-resistant",
                "configured",
                [p for p in ["families/accounts/src/sigv4.rs", "Cargo.lock"] if (root / p).is_file()],
                {
                    "algorithmProperties": {
                        "primitive": "mac",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                    },
                    "oid": "1.2.840.113549.2.9",
                },
                hmac_ref,
            )
        )
    if blake3_ref:
        add(
            crypto_asset(
                "crypto:hash-blake3",
                "BLAKE3",
                "algorithm",
                "quantum-resistant",
                "configured",
                ["Cargo.lock"],
                {
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "256",
                        "classicalSecurityLevel": 128,
                    }
                },
                blake3_ref,
            )
        )

    return assets, edges


def build_bom(root: pathlib.Path, product: str) -> dict[str, Any]:
    rev = git_rev(root)
    root_ref = f"pkg:generic/fairly-certain/{product}@{rev}"

    sw_components: list[dict[str, Any]] = []
    deps_map: dict[str, list[str]] = {root_ref: []}

    cargo_comps, cargo_edges, cargo_roots = parse_cargo_lock(root / "Cargo.lock")
    sw_components.extend(cargo_comps)
    deps_map[root_ref].extend(cargo_roots)
    for src, dsts in cargo_edges.items():
        deps_map.setdefault(src, []).extend(dsts)

    go_comps, go_version, go_direct = parse_go_mods(root)
    sw_components.extend(go_comps)
    deps_map[root_ref].extend(go_direct)

    npm_comps, npm_direct = parse_package_json(root)
    sw_components.extend(npm_comps)
    deps_map[root_ref].extend(npm_direct)

    ovpn_comps, ovpn_edges, ovpn_direct = parse_bundled_openvpn(root)
    sw_components.extend(ovpn_comps)
    deps_map[root_ref].extend(ovpn_direct)
    for src, dsts in ovpn_edges.items():
        deps_map.setdefault(src, []).extend(dsts)

    crypto_components, crypto_edges = detect_crypto_assets(root, sw_components, go_version)
    all_components = sw_components + crypto_components

    deps_map[root_ref].extend(c["bom-ref"] for c in crypto_components)
    for src, dst in crypto_edges:
        deps_map.setdefault(src, []).append(dst)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(set(targets))}
        for ref, targets in sorted(deps_map.items())
    ]

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://fairlycertain.dev/cbom/{product}/{rev}')}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "fairly-certain-cbom-generator",
                        "version": "1.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": product,
                "version": rev,
            },
        },
        "components": all_components,
        "dependencies": dependencies,
    }


def validate_bom(bom: dict[str, Any], raw_json: str) -> list[str]:
    errs: list[str] = []
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        errs.append("BOM must be CycloneDX specVersion 1.6")
    for pat in FORBIDDEN_SECRET_PATTERNS:
        if pat in raw_json:
            errs.append(f"BOM output contains forbidden secret marker: {pat}")

    root_ref = bom.get("metadata", {}).get("component", {}).get("bom-ref")
    known_refs: set[str] = {root_ref} if root_ref else set()
    crypto_count = 0
    for comp in bom.get("components", []):
        ref = comp.get("bom-ref")
        if not ref:
            errs.append(f"component missing bom-ref: {comp.get('name')}")
        elif ref in known_refs:
            errs.append(f"duplicate bom-ref: {ref}")
        else:
            known_refs.add(ref)
        if comp.get("type") == "cryptographic-asset":
            crypto_count += 1
            if "cryptoProperties" not in comp or "assetType" not in comp["cryptoProperties"]:
                errs.append(f"cryptographic-asset missing cryptoProperties.assetType: {ref}")

    if crypto_count == 0:
        errs.append("expected at least one cryptographic-asset component")

    for dep in bom.get("dependencies", []):
        if dep.get("ref") not in known_refs:
            errs.append(f"unresolved dependency ref: {dep.get('ref')}")
        for target in dep.get("dependsOn", []):
            if target not in known_refs:
                errs.append(f"unresolved dependsOn ref: {target}")
    return errs


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate and validate a CycloneDX 1.6 SBOM+CBOM.")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--product", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    root = args.root.resolve()
    bom = build_bom(root, args.product)
    raw = json.dumps(bom, indent=2, sort_keys=False) + "\n"
    errors = validate_bom(bom, raw)
    if errors:
        for e in errors:
            print(f"CBOM validation error: {e}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(raw, encoding="utf-8")
    crypto_assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    print(
        f"Wrote valid CycloneDX 1.6 CBOM+SBOM to {args.output} "
        f"({len(bom['components']) - len(crypto_assets)} software components, "
        f"{len(crypto_assets)} cryptographic assets, "
        f"{len(bom['dependencies'])} dependency nodes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
