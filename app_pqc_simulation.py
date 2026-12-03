import base64
import datetime
import io
import json
import os
import statistics
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import streamlit as st
from streamlit.web import cli as stcli

# ------------------------------------------------------------------------------
# 0. AUTO-LAUNCH STREAMLIT WHEN RUN VIA: python app_pqc_simulation.py
# ------------------------------------------------------------------------------
if __name__ == "__main__" and not st.runtime.exists():
    PORT = "8888"
    print("=========================================================================")
    print("   KHOI CHAY MO PHONG ML-DSA (NIST FIPS 204)")
    print("=========================================================================")
    print(f"Mo trinh duyet tai: http://localhost:{PORT}  (Ctrl + C de dung)\n")
    sys.argv = ["streamlit", "run", sys.argv[0], "--server.port", PORT]
    sys.exit(stcli.main())

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa
from cryptography.x509.oid import NameOID

import hashlib
import math
from typing import Any

# ------------------------------------------------------------------------------
# 0B. CORE POST-QUANTUM ENGINE (INLINED — SINGLE-FILE STANDALONE APP)
# ------------------------------------------------------------------------------
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

    HAS_DILITHIUM_PY = True
except ImportError:  # pragma: no cover - defensive fallback
    ML_DSA_44 = ML_DSA_65 = ML_DSA_87 = None
    HAS_DILITHIUM_PY = False


# ------------------------------------------------------------------------------
# 1. VERIFIED NIST FIPS 203 (ML-KEM) & FIPS 204 (ML-DSA) REFERENCE SPECS
# ------------------------------------------------------------------------------
ML_KEM_CLASSES = {
    "ML-KEM-768": mlkem.MLKEM768PrivateKey,
    "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
}

ML_KEM_PUB_CLASSES = {
    "ML-KEM-768": mlkem.MLKEM768PublicKey,
    "ML-KEM-1024": mlkem.MLKEM1024PublicKey,
}

ML_DSA_CLASSES = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}

ML_DSA_PUB_CLASSES = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}

WHITEBOX_SCHEMES = {
    "ML-DSA-44": ML_DSA_44,
    "ML-DSA-65": ML_DSA_65,
    "ML-DSA-87": ML_DSA_87,
}

# Exact NIST FIPS 204 signature packing offsets (bytes)
# sig = c_tilde (c_tilde_bytes) || z (bit_pack_z) || h (k + omega)
ML_DSA_SIG_LAYOUT = {
    "ML-DSA-44": {"c_tilde": 32, "h_tail": 84, "sig_len": 2420},
    "ML-DSA-65": {"c_tilde": 48, "h_tail": 61, "sig_len": 3309},
    "ML-DSA-87": {"c_tilde": 64, "h_tail": 83, "sig_len": 4627},
}


# ------------------------------------------------------------------------------
# 2. HYBRID ML-KEM + ML-DSA MITM PROTOCOL SIMULATION (100% REAL CRYPTO)
# ------------------------------------------------------------------------------
def flip_signature_region(sig: bytes, dsa_name: str, region: str) -> tuple[bytes, int, str]:
    """Flip 1 bit inside a specific FIPS 204 region ('c_tilde', 'z', or 'h')."""
    layout = ML_DSA_SIG_LAYOUT[dsa_name]
    buf = bytearray(sig)
    if region == "c_tilde":
        idx = 0
        label = f"vùng Challenge c_tilde (Byte 0 / {layout['c_tilde']}B)"
    elif region == "z":
        idx = layout["c_tilde"] + 2
        label = f"vùng Vector phản hồi z (Byte {idx})"
    else:
        idx = len(buf) - 1
        label = f"vùng Hint h (Byte {idx} / {layout['h_tail']}B cuối)"
    buf[idx] ^= 0x01
    return bytes(buf), idx, label


def run_hybrid_mitm_simulation(
    kem_name: str,
    dsa_name: str,
    payload_bytes: bytes,
    tampered_payload_bytes: bytes,
    enable_mldsa: bool = True,
    attack_mode: str = "none",
    sig_tamper_region: str = "c_tilde",
    server_id: str = "core-gateway.anm.local",
    enable_mlkem: bool = True,
) -> dict[str, Any]:
    """
    Simulate 3 real-crypto protection modes against an active network Hacker (MITM):
      1. ML-KEM only (enable_mlkem=True, enable_mldsa=False):
         Encrypted with ML-KEM + AES-256-GCM, no server signature -> Hacker swaps pk_KEM,
         decrypts 100% plaintext, and injects forged payload silently.
      2. ML-DSA only (enable_mlkem=False, enable_mldsa=True):
         Signed with ML-DSA, sent without ML-KEM/AES encryption -> Hacker CANNOT tamper/forge
         (ML-DSA blocks), BUT Hacker passively sniffs 100% plaintext!
      3. Full Hybrid (enable_mlkem=True, enable_mldsa=True):
         ML-DSA authenticates (Transcript || pk_KEM), ML-KEM + AES-256-GCM encrypts payload ->
         Both confidentiality and integrity/authentication hold.
    """
    if kem_name not in ML_KEM_CLASSES:
        raise ValueError(f"Unsupported KEM: {kem_name}")
    if dsa_name not in ML_DSA_CLASSES:
        raise ValueError(f"Unsupported DSA: {dsa_name}")

    kem_cls = ML_KEM_CLASSES[kem_name]
    kem_pub_cls = ML_KEM_PUB_CLASSES[kem_name]
    dsa_cls = ML_DSA_CLASSES[dsa_name]

    timeline: list[str] = []
    timings: dict[str, float] = {}

    # ------------------------------------------------------------------
    # MODE: ML-DSA ONLY (NO ML-KEM / NO AES ENCRYPTION)
    # ------------------------------------------------------------------
    if not enable_mlkem:
        t0 = time.perf_counter()
        client_dsa_sk = dsa_cls.generate()
        client_dsa_pk = client_dsa_sk.public_key()
        client_dsa_pk_raw = client_dsa_pk.public_bytes_raw()
        client_dsa_pk_fp = hashlib.sha256(client_dsa_pk_raw).hexdigest()[:16]
        timings["dsa_keygen_ms"] = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        payload_sig = client_dsa_sk.sign(payload_bytes)
        timings["dsa_sign_ms"] = (time.perf_counter() - t0) * 1000.0
        timeline.append(
            f"[CLIENT] Ký trực tiếp gói tin bằng {dsa_name} (PK FP={client_dsa_pk_fp}, "
            f"Sig={len(payload_sig):,} B, {timings['dsa_sign_ms']:.3f} ms) và gửi ở dạng bản rõ (không mã hóa)."
        )

        # Adversary passively observes plaintext on the wire
        hacker_sniffed = payload_bytes
        timeline.append(
            f"[WIRE/MITM] Nghe lén kênh truyền -> đọc trực tiếp {len(hacker_sniffed)} B bản rõ "
            "vì không có tầng mã hóa ML-KEM + AES-256-GCM."
        )

        wire_payload = payload_bytes
        wire_sig = payload_sig
        wire_dsa_pk_fp = client_dsa_pk_fp
        flipped_info = None
        if attack_mode in ("mitm_kem_swap", "mitm_payload"):
            wire_payload = tampered_payload_bytes
            timeline.append(
                "[WIRE/MITM] Sửa trực tiếp nội dung bản rõ trên đường truyền (không có Private Key ML-DSA)."
            )
        elif attack_mode == "forged_dsa_key":
            rogue_dsa_sk = dsa_cls.generate()
            rogue_dsa_pk_raw = rogue_dsa_sk.public_key().public_bytes_raw()
            wire_dsa_pk_fp = hashlib.sha256(rogue_dsa_pk_raw).hexdigest()[:16]
            wire_payload = tampered_payload_bytes
            wire_sig = rogue_dsa_sk.sign(wire_payload)
            timeline.append(
                f"[WIRE/MITM] Sửa nội dung gói tin và tự ký lại bằng cặp khóa {dsa_name} giả (FP={wire_dsa_pk_fp})."
            )
        elif attack_mode == "sig_bitflip":
            wire_sig, flip_idx, flip_label = flip_signature_region(payload_sig, dsa_name, sig_tamper_region)
            flipped_info = {"byte_index": flip_idx, "region": sig_tamper_region, "label": flip_label}
            timeline.append(f"[WIRE/MITM] Đảo 1 bit trong chữ ký {dsa_name} tại {flip_label}.")

        t0 = time.perf_counter()
        try:
            client_dsa_pk.verify(wire_sig, wire_payload)
            mldsa_ok = True
        except InvalidSignature:
            mldsa_ok = False
        timings["dsa_verify_ms"] = (time.perf_counter() - t0) * 1000.0

        if mldsa_ok:
            timeline.append(
                f"[SERVER] Xác minh {dsa_name} hợp lệ ({timings['dsa_verify_ms']:.3f} ms) -> "
                "Dữ liệu nguyên vẹn, nhưng bản rõ đã bị lộ trên đường truyền."
            )
        else:
            timeline.append(
                f"[SERVER] Xác minh {dsa_name} thất bại (InvalidSignature, {timings['dsa_verify_ms']:.3f} ms) -> "
                "Từ chối gói tin bị chỉnh sửa (tuy nhiên bản rõ ban đầu vẫn bị lộ khi truyền)."
            )

        total_hs = len(client_dsa_pk_raw) + len(payload_sig)
        return {
            "kem_name": kem_name,
            "dsa_name": dsa_name,
            "enable_mlkem": False,
            "enable_mldsa": True,
            "attack_mode": attack_mode,
            "flipped_info": flipped_info,
            "mldsa_verified": mldsa_ok,
            "handshake_aborted": False,
            "attack_blocked": (attack_mode != "none") and (not mldsa_ok),
            "blocked_by": f"ML-DSA ({dsa_name})" if not mldsa_ok else None,
            "compromised": False,
            "confidentiality_leaked": True,
            "client_ss_hex": None,
            "mallory_ss_hex": None,
            "mallory_to_server_ss_hex": None,
            "server_ss_hex": None,
            "mallory_decrypted": hacker_sniffed,
            "mitm_forged_payload": tampered_payload_bytes,
            "server_received": wire_payload if mldsa_ok else None,
            "aes_tag_valid": None,
            "server_kem_pk_fp": None,
            "wire_kem_pk_fp": None,
            "server_dsa_pk_fp": client_dsa_pk_fp,
            "wire_dsa_pk_fp": wire_dsa_pk_fp,
            "wire_sig_hex": wire_sig[:32].hex(),
            "wire_sig_len": len(wire_sig),
            "wire_kem_ct_hex": None,
            "wire_aes_nonce_hex": None,
            "wire_aes_ct_hex": None,
            "wire_aes_tag_hex": None,
            "tampered_byte_info": None,
            "timings": {**timings, "kem_keygen_ms": 0.0, "kem_encap_ms": 0.0, "kem_decap_ms": 0.0},
            "wire_metrics": {
                "pk_kem_bytes": 0,
                "ct_kem_bytes": 0,
                "pk_dsa_bytes": len(client_dsa_pk_raw),
                "sig_dsa_bytes": len(payload_sig),
                "total_handshake_bytes": total_hs,
                "tcp_segments": math.ceil(total_hs / 1460),
                "initcwnd_pct": (total_hs / 14600.0) * 100.0,
            },
            "transcript_sha256_server": hashlib.sha256(payload_bytes).hexdigest()[:24],
            "transcript_sha256_client": hashlib.sha256(wire_payload).hexdigest()[:24],
            "timeline": timeline,
        }

    # 1. Server prepares long-term ML-DSA identity key & ephemeral ML-KEM key
    t0 = time.perf_counter()
    server_kem_sk = kem_cls.generate()
    server_kem_pk = server_kem_sk.public_key()
    server_kem_pk_raw = server_kem_pk.public_bytes_raw()
    server_kem_pk_fp = hashlib.sha256(server_kem_pk_raw).hexdigest()[:16]
    timings["kem_keygen_ms"] = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    server_dsa_sk = dsa_cls.generate()
    server_dsa_pk = server_dsa_sk.public_key()
    server_dsa_pk_raw = server_dsa_pk.public_bytes_raw()
    server_dsa_pk_fp = hashlib.sha256(server_dsa_pk_raw).hexdigest()[:16]
    timings["dsa_keygen_ms"] = (time.perf_counter() - t0) * 1000.0

    session_nonce = os.urandom(16)
    server_transcript = (
        f"TLS1.3-PQC-HANDSHAKE||server={server_id}||kem={kem_name}||nonce=".encode("utf-8")
        + session_nonce
        + b"||pk_kem="
        + server_kem_pk_raw
    )
    timeline.append(
        f"[SERVER] ServerHello: sinh khóa phiên {kem_name} (PK={len(server_kem_pk_raw):,} B, "
        f"FP={server_kem_pk_fp}, {timings['kem_keygen_ms']:.3f} ms)."
    )

    server_sig: bytes | None = None
    if enable_mldsa:
        t0 = time.perf_counter()
        server_sig = server_dsa_sk.sign(server_transcript)
        timings["dsa_sign_ms"] = (time.perf_counter() - t0) * 1000.0
        timeline.append(
            f"[SERVER] CertificateVerify: ký biên bản bắt tay + pk_KEM bằng {dsa_name} "
            f"(Identity FP={server_dsa_pk_fp}, Sig={len(server_sig):,} B, {timings['dsa_sign_ms']:.3f} ms)."
        )
    else:
        timings["dsa_sign_ms"] = 0.0
        timeline.append(
            "[SERVER] Lưu ý: Tắt ML-DSA — khóa pk_KEM được gửi đi không kèm chữ ký xác thực danh tính."
        )

    # 2. Transit Server -> Client (MITM interception)
    wire_kem_pk_raw = server_kem_pk_raw
    wire_kem_pk_fp = server_kem_pk_fp
    wire_dsa_pk_fp = server_dsa_pk_fp if enable_mldsa else None
    wire_sig = server_sig
    hacker_kem_sk = None
    flipped_info = None

    if attack_mode == "mitm_kem_swap":
        hacker_kem_sk = kem_cls.generate()
        hacker_kem_pk_raw = hacker_kem_sk.public_key().public_bytes_raw()
        wire_kem_pk_raw = hacker_kem_pk_raw
        wire_kem_pk_fp = hashlib.sha256(hacker_kem_pk_raw).hexdigest()[:16]
        timeline.append(
            f"[WIRE/MITM] Chặn ServerHello -> tráo pk_KEM_Server ({server_kem_pk_fp}) "
            f"thành pk_KEM_Adversary ({wire_kem_pk_fp})."
        )
    elif attack_mode == "forged_dsa_key" and enable_mldsa:
        hacker_kem_sk = kem_cls.generate()
        hacker_kem_pk_raw = hacker_kem_sk.public_key().public_bytes_raw()
        wire_kem_pk_raw = hacker_kem_pk_raw
        wire_kem_pk_fp = hashlib.sha256(hacker_kem_pk_raw).hexdigest()[:16]
        rogue_dsa_sk = dsa_cls.generate()
        rogue_dsa_pk_raw = rogue_dsa_sk.public_key().public_bytes_raw()
        wire_dsa_pk_fp = hashlib.sha256(rogue_dsa_pk_raw).hexdigest()[:16]
        forged_transcript = (
            f"TLS1.3-PQC-HANDSHAKE||server={server_id}||kem={kem_name}||nonce=".encode("utf-8")
            + session_nonce
            + b"||pk_kem="
            + wire_kem_pk_raw
        )
        wire_sig = rogue_dsa_sk.sign(forged_transcript)
        timeline.append(
            f"[WIRE/MITM] Chặn ServerHello -> tráo pk_KEM ({wire_kem_pk_fp}) và tự ký lại bằng "
            f"cặp khóa {dsa_name} giả (Rogue FP={wire_dsa_pk_fp})."
        )
    elif attack_mode == "sig_bitflip" and enable_mldsa and wire_sig is not None:
        wire_sig, flip_idx, flip_label = flip_signature_region(wire_sig, dsa_name, sig_tamper_region)
        flipped_info = {"byte_index": flip_idx, "region": sig_tamper_region, "label": flip_label}
        timeline.append(
            f"[WIRE/MITM] Giữ nguyên pk_KEM nhưng đảo 1 bit chữ ký {dsa_name} tại {flip_label}."
        )

    # 3. Client verifies ML-DSA signature over (Transcript || received pk_KEM)
    client_transcript = (
        f"TLS1.3-PQC-HANDSHAKE||server={server_id}||kem={kem_name}||nonce=".encode("utf-8")
        + session_nonce
        + b"||pk_kem="
        + wire_kem_pk_raw
    )

    mldsa_verified: bool | None = None
    if enable_mldsa:
        t0 = time.perf_counter()
        try:
            assert wire_sig is not None
            server_dsa_pk.verify(wire_sig, client_transcript)
            mldsa_verified = True
        except InvalidSignature:
            mldsa_verified = False
        timings["dsa_verify_ms"] = (time.perf_counter() - t0) * 1000.0

        if not mldsa_verified:
            timeline.append(
                f"[CLIENT] Xác minh {dsa_name} theo Public Key tin cậy ({server_dsa_pk_fp}) thất bại "
                f"(InvalidSignature, {timings['dsa_verify_ms']:.3f} ms)."
            )
            timeline.append(
                "[CLIENT] Ngắt kết nối ngay tại bước bắt tay — không đóng gói ML-KEM và không gửi dữ liệu."
            )
            sig_len = len(server_sig) if server_sig else 0
            _, sample_ct = server_kem_pk.encapsulate()
            total_hs = len(server_kem_pk_raw) + len(sample_ct) + len(server_dsa_pk_raw) + sig_len
            return {
                "kem_name": kem_name,
                "dsa_name": dsa_name,
                "enable_mlkem": True,
                "enable_mldsa": enable_mldsa,
                "attack_mode": attack_mode,
                "flipped_info": flipped_info,
                "mldsa_verified": False,
                "handshake_aborted": True,
                "attack_blocked": True,
                "blocked_by": f"ML-DSA ({dsa_name})",
                "compromised": False,
                "confidentiality_leaked": False,
                "client_ss_hex": None,
                "mallory_ss_hex": None,
                "mallory_to_server_ss_hex": None,
                "server_ss_hex": None,
                "mallory_decrypted": None,
                "mitm_forged_payload": tampered_payload_bytes,
                "server_received": None,
                "aes_tag_valid": None,
                "server_kem_pk_fp": server_kem_pk_fp,
                "wire_kem_pk_fp": wire_kem_pk_fp,
                "server_dsa_pk_fp": server_dsa_pk_fp,
                "wire_dsa_pk_fp": wire_dsa_pk_fp,
                "wire_sig_hex": wire_sig[:32].hex() if wire_sig else None,
                "wire_sig_len": len(wire_sig) if wire_sig else 0,
                "wire_kem_ct_hex": None,
                "wire_aes_nonce_hex": None,
                "wire_aes_ct_hex": None,
                "wire_aes_tag_hex": None,
                "tampered_byte_info": None,
                "timings": {**timings, "kem_encap_ms": 0.0, "kem_decap_ms": 0.0},
                "wire_metrics": {
                    "pk_kem_bytes": len(server_kem_pk_raw),
                    "ct_kem_bytes": len(sample_ct),
                    "pk_dsa_bytes": len(server_dsa_pk_raw),
                    "sig_dsa_bytes": sig_len,
                    "total_handshake_bytes": total_hs,
                    "tcp_segments": math.ceil(total_hs / 1460),
                    "initcwnd_pct": (total_hs / 14600.0) * 100.0,
                },
                "transcript_sha256_server": hashlib.sha256(server_transcript).hexdigest()[:24],
                "transcript_sha256_client": hashlib.sha256(client_transcript).hexdigest()[:24],
                "timeline": timeline,
            }
        timeline.append(
            f"[CLIENT] Xác minh {dsa_name} hợp lệ ({timings['dsa_verify_ms']:.3f} ms) "
            f"-> Xác nhận pk_KEM ({wire_kem_pk_fp}) thuộc về Server thật."
        )
    else:
        timings["dsa_verify_ms"] = 0.0
        timeline.append(
            f"[CLIENT] Không có chữ ký ML-DSA để kiểm chứng -> chấp nhận trực tiếp pk_KEM ({wire_kem_pk_fp})."
        )

    # 4. Client runs ML-KEM Encapsulation & AES-256-GCM encryption
    received_kem_pk = kem_pub_cls.from_public_bytes(wire_kem_pk_raw)
    t0 = time.perf_counter()
    client_ss, ct_client = received_kem_pk.encapsulate()
    timings["kem_encap_ms"] = (time.perf_counter() - t0) * 1000.0

    aes_nonce = os.urandom(12)
    aes_ct_client = AESGCM(client_ss).encrypt(aes_nonce, payload_bytes, associated_data=b"PQC-DATA")
    timeline.append(
        f"[CLIENT] Encapsulate {kem_name} (CT={len(ct_client):,} B, {timings['kem_encap_ms']:.3f} ms) "
        f"-> Khóa phiên AES-256 `{client_ss[:8].hex()}...`, mã hóa {len(payload_bytes)} B dữ liệu."
    )

    # 5. Transit Client -> Server (Adversary acts if MITM succeeded or payload tamper selected)
    hacker_ss: bytes | None = None
    hacker_to_server_ss: bytes | None = None
    hacker_decrypted: bytes | None = None
    wire_ct_to_server = ct_client
    wire_nonce_to_server = aes_nonce
    wire_aes_to_server = aes_ct_client
    tampered_byte_info: str | None = None

    if attack_mode == "mitm_kem_swap" and not enable_mldsa and hacker_kem_sk is not None:
        hacker_ss = hacker_kem_sk.decapsulate(ct_client)
        assert hacker_ss == client_ss
        hacker_decrypted = AESGCM(hacker_ss).decrypt(aes_nonce, aes_ct_client, associated_data=b"PQC-DATA")
        timeline.append(
            f"[WIRE/MITM] Giải gói CT bằng sk_KEM_Adversary -> khớp khóa phiên với Client `{hacker_ss[:8].hex()}...`."
        )
        timeline.append(
            f"[WIRE/MITM] Giải mã toàn bộ bản rõ ({len(hacker_decrypted)} B) và thay thế bằng nội dung giả mạo."
        )
        hacker_to_server_ss, wire_ct_to_server = server_kem_pk.encapsulate()
        wire_nonce_to_server = os.urandom(12)
        wire_aes_to_server = AESGCM(hacker_to_server_ss).encrypt(
            wire_nonce_to_server, tampered_payload_bytes, associated_data=b"PQC-DATA"
        )
        timeline.append(
            f"[WIRE/MITM] Lập phiên riêng với Server thật (khóa `{hacker_to_server_ss[:8].hex()}...`), "
            "mã hóa lại gói tin giả mạo và chuyển tiếp."
        )
    elif attack_mode == "mitm_payload":
        corrupted = bytearray(wire_aes_to_server)
        orig_byte = corrupted[0]
        corrupted[0] ^= 0xFF
        tampered_byte_info = f"Byte 0: 0x{orig_byte:02x} -> 0x{corrupted[0]:02x}"
        wire_aes_to_server = bytes(corrupted)
        timeline.append(
            f"[WIRE/MITM] Không có khóa phiên -> đảo bit trực tiếp trong bản mã AES-256-GCM ({tampered_byte_info})."
        )

    # 6. Server decapsulates ML-KEM & decrypts AES-256-GCM
    t0 = time.perf_counter()
    server_ss = server_kem_sk.decapsulate(wire_ct_to_server)
    timings["kem_decap_ms"] = (time.perf_counter() - t0) * 1000.0

    server_received: bytes | None = None
    aes_tag_valid = False
    try:
        server_received = AESGCM(server_ss).decrypt(
            wire_nonce_to_server, wire_aes_to_server, associated_data=b"PQC-DATA"
        )
        aes_tag_valid = True
        timeline.append(
            f"[SERVER] Decapsulate {kem_name} ({timings['kem_decap_ms']:.3f} ms) và giải mã AES-256-GCM thành công "
            f"(Khóa phiên `{server_ss[:8].hex()}...`)."
        )
    except InvalidTag:
        aes_tag_valid = False
        timeline.append(
            f"[SERVER] Decapsulate {kem_name} ({timings['kem_decap_ms']:.3f} ms) nhưng xác thực thẻ AES-256-GCM thất bại (InvalidTag) -> hủy gói tin."
        )

    compromised = (hacker_decrypted is not None) and aes_tag_valid and (server_received != payload_bytes)
    if compromised:
        timeline.append(
            "[KẾT LUẬN] Server tiếp nhận gói tin giả mạo mà không phát hiện — "
            "chứng minh ML-KEM + AES khi thiếu ML-DSA không ngăn được tấn công MITM tráo khóa."
        )

    attack_blocked = (attack_mode != "none") and (not compromised) and (not aes_tag_valid)
    blocked_by = "AES-256-GCM Integrity Tag" if (attack_mode == "mitm_payload" and not aes_tag_valid) else None

    pk_dsa_len = len(server_dsa_pk_raw) if enable_mldsa else 0
    sig_dsa_len = len(server_sig) if (enable_mldsa and server_sig is not None) else 0
    total_hs = len(server_kem_pk_raw) + len(ct_client) + pk_dsa_len + sig_dsa_len

    return {
        "kem_name": kem_name,
        "dsa_name": dsa_name,
        "enable_mlkem": True,
        "enable_mldsa": enable_mldsa,
        "attack_mode": attack_mode,
        "flipped_info": flipped_info,
        "mldsa_verified": mldsa_verified,
        "handshake_aborted": False,
        "attack_blocked": attack_blocked,
        "blocked_by": blocked_by,
        "compromised": compromised,
        "confidentiality_leaked": hacker_decrypted is not None,
        "client_ss_hex": client_ss.hex(),
        "mallory_ss_hex": hacker_ss.hex() if hacker_ss else None,
        "mallory_to_server_ss_hex": hacker_to_server_ss.hex() if hacker_to_server_ss else None,
        "server_ss_hex": server_ss.hex(),
        "mallory_decrypted": hacker_decrypted,
        "mitm_forged_payload": tampered_payload_bytes,
        "server_received": server_received,
        "aes_tag_valid": aes_tag_valid,
        "server_kem_pk_fp": server_kem_pk_fp,
        "wire_kem_pk_fp": wire_kem_pk_fp,
        "server_dsa_pk_fp": server_dsa_pk_fp if enable_mldsa else None,
        "wire_dsa_pk_fp": wire_dsa_pk_fp,
        "wire_sig_hex": wire_sig[:32].hex() if wire_sig else None,
        "wire_sig_len": len(wire_sig) if wire_sig else 0,
        "wire_kem_ct_hex": ct_client[:32].hex(),
        "wire_aes_nonce_hex": aes_nonce.hex(),
        "wire_aes_ct_hex": aes_ct_client[:-16].hex(),
        "wire_aes_tag_hex": aes_ct_client[-16:].hex(),
        "tampered_byte_info": tampered_byte_info,
        "timings": timings,
        "wire_metrics": {
            "pk_kem_bytes": len(server_kem_pk_raw),
            "ct_kem_bytes": len(ct_client),
            "pk_dsa_bytes": pk_dsa_len,
            "sig_dsa_bytes": sig_dsa_len,
            "total_handshake_bytes": total_hs,
            "tcp_segments": math.ceil(total_hs / 1460),
            "initcwnd_pct": (total_hs / 14600.0) * 100.0,
        },
        "transcript_sha256_server": hashlib.sha256(server_transcript).hexdigest()[:24],
        "transcript_sha256_client": hashlib.sha256(client_transcript).hexdigest()[:24],
        "timeline": timeline,
    }


# ------------------------------------------------------------------------------
# 3. WHITE-BOX MODULE-LATTICE TRACER (REAL FIPS 204 ALG 7 & 8 VIA DILITHIUM_PY)
# ------------------------------------------------------------------------------
def _centered_coeffs(poly, q: int) -> list[int]:
    half_q = (q - 1) // 2
    return [c - q if c > half_q else c for c in poly.coeffs]


def _vector_inf_norm(vec, q: int) -> int:
    half_q = (q - 1) // 2
    max_val = 0
    for row in vec._data:
        for poly in row:
            for c in poly.coeffs:
                v = abs(c - q if c > half_q else c)
                if v > max_val:
                    max_val = v
    return max_val


def _sample_poly_centered(vec, q: int, count: int = 8) -> list[int]:
    return _centered_coeffs(vec[0, 0], q)[:count]


def trace_keygen_whitebox(dsa_name: str, xi_seed: bytes) -> dict[str, Any]:
    """
    Execute NIST FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal) transparently from a
    32-byte seed `xi_seed`, returning exact intermediate lattice objects and byte
    layout for both Public Key (rho || t1) and Expanded Private Key (rho||K||tr||s1||s2||t0).
    """
    if not HAS_DILITHIUM_PY or dsa_name not in WHITEBOX_SCHEMES:
        raise RuntimeError(f"dilithium_py unavailable or unsupported scheme: {dsa_name}")
    if len(xi_seed) != 32:
        raise ValueError("FIPS 204 KeyGen seed xi must be exactly 32 bytes.")

    scheme = WHITEBOX_SCHEMES[dsa_name]
    q = scheme.R.q

    # Step 1: SHAKE-256 domain-separated seed expansion: (rho, rho', K) <- H(xi || k || l, 128)
    seed_bytes = scheme._h(xi_seed + bytes([scheme.k, scheme.l]), 128)
    rho, rho_prime, k_seed = seed_bytes[:32], seed_bytes[32:96], seed_bytes[96:]

    # Step 2: Expand public matrix A ∈ R_q^(k x l) and short secret vectors s1, s2
    A_hat = scheme._expand_matrix_from_seed(rho)
    s1, s2 = scheme._expand_vector_from_seed(rho_prime)

    # Step 3: Module-LWE equation t = A*s1 + s2 (mod q), then Power2Round(t, d=13) -> (t1, t0)
    t = (A_hat @ s1.to_ntt()).from_ntt() + s2
    t1, t0 = t.power_2_round(scheme.d)

    # Step 4: Pack PK = rho || t1 and Expanded SK = rho || K || tr || s1 || s2 || t0
    t1_bytes = t1.bit_pack_t1()
    pk_bytes = rho + t1_bytes
    tr = scheme._h(pk_bytes, 64)
    s1_bytes = s1.bit_pack_s(scheme.eta)
    s2_bytes = s2.bit_pack_s(scheme.eta)
    t0_bytes = t0.bit_pack_t0()
    sk_expanded = rho + k_seed + tr + s1_bytes + s2_bytes + t0_bytes

    return {
        "dsa_name": dsa_name,
        "params": {"k": scheme.k, "l": scheme.l, "eta": scheme.eta, "d": scheme.d, "q": q},
        "xi_hex": xi_seed.hex(),
        "rho_hex": rho.hex(),
        "rho_prime_hex": rho_prime.hex(),
        "k_hex": k_seed.hex(),
        "tr_hex": tr.hex(),
        "sk_expanded_hex": sk_expanded.hex(),
        "samples": {
            "s1_0": _sample_poly_centered(s1, q, 6),
            "s2_0": _sample_poly_centered(s2, q, 6),
            "t_0": _sample_poly_centered(t, q, 6),
            "t1_0": _sample_poly_centered(t1, q, 6),
            "t0_0": _sample_poly_centered(t0, q, 6),
        },
        "pk_bytes": pk_bytes,
        "pk_layout": {"rho": len(rho), "t1": len(t1_bytes), "total": len(pk_bytes)},
        "sk_layout": {
            "seed_xi": len(xi_seed),
            "rho": len(rho),
            "K": len(k_seed),
            "tr": len(tr),
            "s1": len(s1_bytes),
            "s2": len(s2_bytes),
            "t0": len(t0_bytes),
            "expanded_total": len(sk_expanded),
        },
    }


def _trace_alg7_loop(
    scheme,
    sk: bytes,
    m_prime: bytes,
    rnd: bytes,
) -> dict[str, Any]:
    """Run FIPS 204 Algorithm 7 Rejection Sampling loop and return full trace + final sig."""
    q = scheme.R.q
    z_bound = scheme.gamma_1 - scheme.beta
    r0_bound = scheme.gamma_2 - scheme.beta
    ct0_bound = scheme.gamma_2
    omega = scheme.omega
    alpha = scheme.gamma_2 << 1

    rho, k_seed, tr, s1, s2, t0_vec = scheme._unpack_sk(sk)
    s1_hat = s1.to_ntt()
    s2_hat = s2.to_ntt()
    t0_hat = t0_vec.to_ntt()
    A_hat = scheme._expand_matrix_from_seed(rho)

    mu = scheme._h(tr + m_prime, 64)
    rho_prime = scheme._h(k_seed + rnd + mu, 64)

    kappa = 0
    attempt = 0
    attempt_logs: list[dict[str, Any]] = []
    accepted_sample: dict[str, Any] = {}
    sig_bytes = b""

    while True:
        attempt += 1
        cur_kappa = kappa
        y = scheme._expand_mask_vector(rho_prime, kappa)
        y_hat = y.to_ntt()
        w = (A_hat @ y_hat).from_ntt()
        kappa += scheme.l

        w1 = w.high_bits(alpha)
        w1_bytes = w1.bit_pack_w(scheme.gamma_2)
        c_tilde = scheme._h(mu + w1_bytes, scheme.c_tilde_bytes)
        c = scheme.R.sample_in_ball(c_tilde, scheme.tau)
        c_hat = c.to_ntt()

        c_s1 = s1_hat.scale(c_hat).from_ntt()
        z = y + c_s1
        z_norm = _vector_inf_norm(z, q)
        if z.check_norm_bound(z_bound):
            attempt_logs.append(
                {
                    "Lần thử": attempt,
                    "kappa": cur_kappa,
                    "||z||_inf": z_norm,
                    "Ngưỡng z (γ1-β)": z_bound,
                    "||r0||_inf": None,
                    "Ngưỡng r0 (γ2-β)": r0_bound,
                    "||c·t0||_inf": None,
                    "Hint sum(h)": None,
                    "Kết quả": f"ABORT (||z||_inf = {z_norm:,} >= {z_bound:,})",
                }
            )
            continue

        c_s2 = s2_hat.scale(c_hat).from_ntt()
        r0 = (w - c_s2).low_bits(alpha)
        r0_norm = _vector_inf_norm(r0, q)
        if r0.check_norm_bound(r0_bound):
            attempt_logs.append(
                {
                    "Lần thử": attempt,
                    "kappa": cur_kappa,
                    "||z||_inf": z_norm,
                    "Ngưỡng z (γ1-β)": z_bound,
                    "||r0||_inf": r0_norm,
                    "Ngưỡng r0 (γ2-β)": r0_bound,
                    "||c·t0||_inf": None,
                    "Hint sum(h)": None,
                    "Kết quả": f"ABORT (||r0||_inf = {r0_norm:,} >= {r0_bound:,})",
                }
            )
            continue

        c_t0 = t0_hat.scale(c_hat).from_ntt()
        ct0_norm = _vector_inf_norm(c_t0, q)
        if c_t0.check_norm_bound(ct0_bound):
            attempt_logs.append(
                {
                    "Lần thử": attempt,
                    "kappa": cur_kappa,
                    "||z||_inf": z_norm,
                    "Ngưỡng z (γ1-β)": z_bound,
                    "||r0||_inf": r0_norm,
                    "Ngưỡng r0 (γ2-β)": r0_bound,
                    "||c·t0||_inf": ct0_norm,
                    "Hint sum(h)": None,
                    "Kết quả": f"ABORT (||c·t0||_inf = {ct0_norm:,} >= {ct0_bound:,})",
                }
            )
            continue

        h = (-c_t0).make_hint(w - c_s2 + c_t0, alpha)
        h_weight = h.sum_hint()
        if h_weight > omega:
            attempt_logs.append(
                {
                    "Lần thử": attempt,
                    "kappa": cur_kappa,
                    "||z||_inf": z_norm,
                    "Ngưỡng z (γ1-β)": z_bound,
                    "||r0||_inf": r0_norm,
                    "Ngưỡng r0 (γ2-β)": r0_bound,
                    "||c·t0||_inf": ct0_norm,
                    "Hint sum(h)": h_weight,
                    "Kết quả": f"ABORT (sum(h) = {h_weight} > ω={omega})",
                }
            )
            continue

        attempt_logs.append(
            {
                "Lần thử": attempt,
                "kappa": cur_kappa,
                "||z||_inf": z_norm,
                "Ngưỡng z (γ1-β)": z_bound,
                "||r0||_inf": r0_norm,
                "Ngưỡng r0 (γ2-β)": r0_bound,
                "||c·t0||_inf": ct0_norm,
                "Hint sum(h)": h_weight,
                "Kết quả": "ACCEPT (Thỏa mãn toàn bộ biên mạng lưới)",
            }
        )
        sig_bytes = scheme._pack_sig(c_tilde, z, h)
        accepted_sample = {
            "s1_poly0": _sample_poly_centered(s1, q, 8),
            "y_poly0": _sample_poly_centered(y, q, 8),
            "w1_poly0": _sample_poly_centered(w1, q, 8),
            "c_poly": _centered_coeffs(c, q)[:16],
            "z_poly0": _sample_poly_centered(z, q, 8),
            "c_tilde_hex": c_tilde.hex(),
            "rho_prime_hex": rho_prime.hex(),
            "hint_weight": h_weight,
        }
        break

    return {
        "mu": mu,
        "tr": tr,
        "rho_prime": rho_prime,
        "attempt_logs": attempt_logs,
        "total_attempts": attempt,
        "aborts": attempt - 1,
        "accepted_sample": accepted_sample,
        "sig_bytes": sig_bytes,
    }


def inspect_tab1_sign_detail(
    dsa_name: str,
    pub_raw: bytes,
    xi_seed: bytes,
    sig_bytes: bytes,
    message_bytes: bytes,
) -> dict[str, Any] | None:
    """
    Inspect the real OpenSSL signature (tr, mu, c_tilde, z, h norms) paired with
    an Algorithm 7 white-box attempt trace on the exact Tab 1 key seed `xi_seed`.
    """
    if not HAS_DILITHIUM_PY or dsa_name not in WHITEBOX_SCHEMES:
        return None
    scheme = WHITEBOX_SCHEMES[dsa_name]
    q = scheme.R.q
    z_bound = scheme.gamma_1 - scheme.beta
    m_prime = b"\x00\x00" + message_bytes

    # Giải nén trực tiếp chữ ký thật vừa được OpenSSL sinh ra
    tr_ossl = scheme._h(pub_raw, 64)
    mu_ossl = scheme._h(tr_ossl + m_prime, 64)
    c_tilde_ossl, z_ossl, h_ossl = scheme._unpack_sig(sig_bytes)
    c_ossl = scheme.R.sample_in_ball(c_tilde_ossl, scheme.tau)
    z_norm_ossl = _vector_inf_norm(z_ossl, q)
    h_sum_ossl = h_ossl.sum_hint()

    # Trace số vòng lặp Rejection Sampling thực tế trên đúng Seed ξ của Tab 1
    _, sk_wb = scheme._keygen_internal(xi_seed)
    loop_res = _trace_alg7_loop(scheme, sk_wb, m_prime, os.urandom(32))

    return {
        "q": q,
        "k": scheme.k,
        "l": scheme.l,
        "gamma_1": scheme.gamma_1,
        "gamma_2": scheme.gamma_2,
        "beta": scheme.beta,
        "tau": scheme.tau,
        "z_bound": z_bound,
        "omega": scheme.omega,
        "tr_hex": tr_ossl.hex(),
        "mu_hex": mu_ossl.hex(),
        "c_tilde_bytes_len": scheme.c_tilde_bytes,
        "c_tilde_hex": c_tilde_ossl.hex(),
        "c_coeffs_head": _centered_coeffs(c_ossl, q)[:16],
        "z_norm_inf": z_norm_ossl,
        "z_coeffs_head": _sample_poly_centered(z_ossl, q, 6),
        "h_sum": h_sum_ossl,
        "y_coeffs_head": loop_res["accepted_sample"]["y_poly0"][:6],
        "w1_coeffs_head": loop_res["accepted_sample"]["w1_poly0"][:6],
        "rho_prime_hex": loop_res["accepted_sample"]["rho_prime_hex"],
        "wb_attempts": loop_res["total_attempts"],
        "wb_aborts": loop_res["aborts"],
        "wb_logs": loop_res["attempt_logs"],
    }


def trace_mldsa_whitebox(
    dsa_name: str,
    message_bytes: bytes,
    tamper_target: str = "none",
    deterministic: bool = False,
) -> dict[str, Any]:
    """
    Execute FIPS 204 Algorithm 7 (Sign) & Algorithm 8 (Verify) transparently
    using `dilithium_py`, recording every real Rejection Sampling iteration
    and every verification condition (no hardcoded/simulated lattice logs).

    tamper_target:
      - 'none': verify authentic signature & message
      - 'message': mutate 1 byte of the message before verify
      - 'c_tilde': flip 1 bit in c_tilde region of signature
      - 'z_bound': set a bit in z bytes to push coefficients outside/alter z
      - 'h_hint': flip 1 bit in hint bytes
    """
    if not HAS_DILITHIUM_PY or dsa_name not in WHITEBOX_SCHEMES:
        raise RuntimeError(f"dilithium_py unavailable or unsupported scheme: {dsa_name}")

    scheme = WHITEBOX_SCHEMES[dsa_name]
    q = scheme.R.q
    z_bound = scheme.gamma_1 - scheme.beta
    r0_bound = scheme.gamma_2 - scheme.beta
    omega = scheme.omega
    alpha = scheme.gamma_2 << 1

    # KeyGen (real FIPS 204)
    t0 = time.perf_counter()
    pk, sk = scheme.keygen()
    kg_ms = (time.perf_counter() - t0) * 1000.0

    # Algorithm 2 domain separation (ctx = b"")
    m_prime = b"\x00\x00" + message_bytes
    rnd = bytes(32) if deterministic else os.urandom(32)

    # Algorithm 7: _sign_internal with full per-attempt tracing
    t_sign_start = time.perf_counter()
    loop_res = _trace_alg7_loop(scheme, sk, m_prime, rnd)
    sign_ms = (time.perf_counter() - t_sign_start) * 1000.0
    sig_bytes = loop_res["sig_bytes"]
    attempt = loop_res["total_attempts"]
    attempt_logs = loop_res["attempt_logs"]
    accepted_sample = loop_res["accepted_sample"]

    # Cross-check with OpenSSL native verifier before tampering!
    openssl_pub = ML_DSA_PUB_CLASSES[dsa_name].from_public_bytes(pk)
    try:
        openssl_pub.verify(sig_bytes, message_bytes)
        openssl_interop_ok = True
    except InvalidSignature:
        openssl_interop_ok = False

    # Prepare verification input (apply optional tampering)
    verify_msg = message_bytes
    verify_sig = sig_bytes
    tamper_note = "Không can thiệp (dữ liệu & chữ ký nguyên bản)"

    if tamper_target == "message":
        b = bytearray(message_bytes if message_bytes else b"X")
        b[-1] ^= 0x01
        verify_msg = bytes(b)
        tamper_note = "Lật 1 bit ở byte cuối của thông điệp M"
    elif tamper_target == "c_tilde":
        verify_sig, bidx, lbl = flip_signature_region(sig_bytes, dsa_name, "c_tilde")
        tamper_note = f"Lật 1 bit trong {lbl}"
    elif tamper_target == "z_bound":
        # Push the first coefficient of z explicitly beyond (gamma_1 - beta) by re-packing
        c_t_orig, z_orig, h_orig = scheme._unpack_sig(sig_bytes)
        # Modify coefficient 0 of polynomial z[0,0] to gamma_1 - 1 (validly packable in [-gamma_1+1, gamma_1], but >= gamma_1 - beta!)
        bad_coeffs = list(z_orig[0, 0].coeffs)
        bad_coeffs[0] = (scheme.gamma_1 - 1) % q
        z_orig._data[0][0] = scheme.R(bad_coeffs)
        verify_sig = scheme._pack_sig(c_t_orig, z_orig, h_orig)
        tamper_note = (
            f"Thay đổi hệ số z[0][0] = {scheme.gamma_1 - 1:,} "
            f"(vượt ngưỡng an toàn γ1 - β = {z_bound:,})"
        )
    elif tamper_target == "z_bitflip":
        verify_sig, bidx, lbl = flip_signature_region(sig_bytes, dsa_name, "z")
        tamper_note = f"Lật 1 bit trong {lbl} (mà chưa chắc vượt ngưỡng biên)"
    elif tamper_target == "h_hint":
        verify_sig, bidx, lbl = flip_signature_region(sig_bytes, dsa_name, "h")
        tamper_note = f"Lật 1 bit trong {lbl}"

    # Algorithm 8: _verify_internal with transparent step-by-step audit
    t_v0 = time.perf_counter()
    verify_steps: list[dict[str, Any]] = []
    verify_valid = False
    fail_stage = None

    rho_v, t1_v = scheme._unpack_pk(pk)
    unpacked_ok = False
    try:
        c_tilde_v, z_v, h_v = scheme._unpack_sig(verify_sig)
        unpacked_ok = True
    except ValueError as exc:
        verify_steps.append(
            {
                "Bước": "1. Giải nén (c̃, z, h) & kiểm tra Hint",
                "Trạng thái": "FAIL",
                "Chi tiết thật": f"Lỗi cấu trúc mã hóa chữ ký/Hint: {exc}",
            }
        )
        fail_stage = "unpack_error"

    if unpacked_ok:
        h_sum_v = h_v.sum_hint()
        if h_sum_v > omega:
            verify_steps.append(
                {
                    "Bước": "1. Giải nén (c̃, z, h) & kiểm tra Hint",
                    "Trạng thái": "FAIL",
                    "Chi tiết thật": f"Tổng số bit hint sum(h) = {h_sum_v} > ω ({omega})",
                }
            )
            fail_stage = "hint_bound"
        else:
            verify_steps.append(
                {
                    "Bước": "1. Giải nén (c̃, z, h) & kiểm tra Hint",
                    "Trạng thái": "PASS",
                    "Chi tiết thật": f"Giải nén hợp lệ; sum(h) = {h_sum_v} <= ω ({omega})",
                }
            )

            z_norm_v = _vector_inf_norm(z_v, q)
            if z_v.check_norm_bound(z_bound):
                verify_steps.append(
                    {
                        "Bước": "2. Kiểm tra biên chuẩn ||z||_∞ < γ₁ - β",
                        "Trạng thái": "FAIL",
                        "Chi tiết thật": f"VI PHẠM BIÊN LƯỚI: ||z||_∞ = {z_norm_v:,} >= {z_bound:,}",
                    }
                )
                fail_stage = "z_norm_bound"
            else:
                verify_steps.append(
                    {
                        "Bước": "2. Kiểm tra biên chuẩn ||z||_∞ < γ₁ - β",
                        "Trạng thái": "PASS",
                        "Chi tiết thật": f"||z||_∞ = {z_norm_v:,} < {z_bound:,}",
                    }
                )

                A_hat_v = scheme._expand_matrix_from_seed(rho_v)
                tr_v = scheme._h(pk, 64)
                m_prime_v = b"\x00\x00" + verify_msg
                mu_v = scheme._h(tr_v + m_prime_v, 64)
                c_v = scheme.R.sample_in_ball(c_tilde_v, scheme.tau)

                Az_minus_ct1 = ((A_hat_v @ z_v.to_ntt()) - t1_v.scale(1 << scheme.d).to_ntt().scale(c_v.to_ntt())).from_ntt()
                w1_prime = h_v.use_hint(Az_minus_ct1, alpha)
                w1_prime_bytes = w1_prime.bit_pack_w(scheme.gamma_2)
                c_tilde_recomputed = scheme._h(mu_v + w1_prime_bytes, scheme.c_tilde_bytes)

                az_sample = _sample_poly_centered(Az_minus_ct1, q, 6)
                verify_steps.append(
                    {
                        "Bước": "3. Tính đẳng thức mạng lưới A·z - c·t₁·2^d (mod q)",
                        "Trạng thái": "COMPUTED",
                        "Chi tiết thật": f"6 hệ số đầu của (A·z - c·t₁·2^d)[0]: {az_sample}",
                    }
                )

                if c_tilde_v == c_tilde_recomputed:
                    verify_valid = True
                    verify_steps.append(
                        {
                            "Bước": "4. Đối chiếu Challenge c̃' == c̃",
                            "Trạng thái": "PASS",
                            "Chi tiết thật": f"KHỚP 100%: c̃ = c̃' = {c_tilde_recomputed.hex()[:32]}...",
                        }
                    )
                else:
                    fail_stage = "challenge_mismatch"
                    verify_steps.append(
                        {
                            "Bước": "4. Đối chiếu Challenge c̃' == c̃",
                            "Trạng thái": "FAIL",
                            "Chi tiết thật": (
                                f"SAI LỆCH ĐẲNG THỨC LƯỚI! c̃ nhận={c_tilde_v.hex()[:24]}... "
                                f"!= c̃' tính lại={c_tilde_recomputed.hex()[:24]}..."
                            ),
                        }
                    )

    verify_ms = (time.perf_counter() - t_v0) * 1000.0

    # Double-check with scheme.verify()
    lib_verify_ok = scheme.verify(pk, verify_msg, verify_sig)
    assert lib_verify_ok == verify_valid

    return {
        "dsa_name": dsa_name,
        "params": {
            "q": q,
            "k": scheme.k,
            "l": scheme.l,
            "eta": scheme.eta,
            "tau": scheme.tau,
            "beta": scheme.beta,
            "gamma_1": scheme.gamma_1,
            "gamma_2": scheme.gamma_2,
            "omega": omega,
            "d": scheme.d,
            "z_bound": z_bound,
            "r0_bound": r0_bound,
            "pk_bytes": len(pk),
            "sk_bytes": len(sk),
            "sig_bytes": len(sig_bytes),
        },
        "kg_ms": kg_ms,
        "sign_ms": sign_ms,
        "verify_ms": verify_ms,
        "total_attempts": attempt,
        "aborts": attempt - 1,
        "attempt_logs": attempt_logs,
        "accepted_sample": accepted_sample,
        "openssl_interop_ok": openssl_interop_ok,
        "tamper_target": tamper_target,
        "tamper_note": tamper_note,
        "verify_valid": verify_valid,
        "fail_stage": fail_stage,
        "verify_steps": verify_steps,
    }


# ------------------------------------------------------------------------------
# 4. REJECTION SAMPLING EXPERIMENT (FIPS 204 ON vs ABORT BYPASS OFF)
# ------------------------------------------------------------------------------
def experiment_rejection_sampling_leak(
    dsa_name: str = "ML-DSA-44",
    num_samples: int = 40,
) -> dict[str, Any]:
    """
    Run `num_samples` real ML-DSA signings in two modes under the same keypair:
      1. Standard FIPS 204 (Rejection Sampling ON): enforces ||z||_inf < gamma_1 - beta
      2. Broken Bypass (Rejection Sampling OFF): accepts z = y + c*s1 immediately at kappa=0

    Measures:
      - Empirical distribution of centered z coefficients (first polynomial of z)
      - Fraction of coefficients exceeding the safety boundary +/-(gamma_1 - beta)
      - Sign-leak correlation P(sign(z_j) == sign((c*s1)_j)) inside vs outside boundary
      - Empirical distribution of Rejection Sampling attempts (explaining why ML-DSA
        signing latency varies while ML-KEM stays near-constant).
    """
    if not HAS_DILITHIUM_PY or dsa_name not in WHITEBOX_SCHEMES:
        raise RuntimeError(f"dilithium_py unavailable or unsupported scheme: {dsa_name}")

    scheme = WHITEBOX_SCHEMES[dsa_name]
    q = scheme.R.q
    z_bound = scheme.gamma_1 - scheme.beta
    r0_bound = scheme.gamma_2 - scheme.beta
    ct0_bound = scheme.gamma_2
    omega = scheme.omega
    alpha = scheme.gamma_2 << 1

    pk, sk = scheme.keygen()
    rho, k_seed, tr, s1, s2, t0_vec = scheme._unpack_sk(sk)
    s1_hat = s1.to_ntt()
    s2_hat = s2.to_ntt()
    t0_hat = t0_vec.to_ntt()
    A_hat = scheme._expand_matrix_from_seed(rho)

    z_safe_coeffs: list[int] = []
    z_unsafe_coeffs: list[int] = []
    attempts_list: list[int] = []
    abort_reasons = {"z_bound": 0, "r0_bound": 0, "ct0_bound": 0, "hint_bound": 0}

    # Sign agreement counters for boundary-leaking coefficients vs interior coefficients
    boundary_total = 0
    boundary_sign_match = 0
    strict_leak_total = 0
    strict_leak_sign_match = 0
    interior_total = 0
    interior_sign_match = 0
    safe_all_overflow = 0
    unsafe_all_overflow = 0

    t0 = time.perf_counter()
    for idx in range(num_samples):
        m_prime = b"\x00\x00" + f"ML-DSA-RS-EXPERIMENT-{idx}".encode("utf-8")
        mu = scheme._h(tr + m_prime, 64)
        rho_prime = scheme._h(k_seed + os.urandom(32) + mu, 64)

        kappa = 0
        attempts = 0
        while True:
            attempts += 1
            y = scheme._expand_mask_vector(rho_prime, kappa)
            w = (A_hat @ y.to_ntt()).from_ntt()
            kappa += scheme.l

            w1 = w.high_bits(alpha)
            c_tilde = scheme._h(mu + w1.bit_pack_w(scheme.gamma_2), scheme.c_tilde_bytes)
            c = scheme.R.sample_in_ball(c_tilde, scheme.tau)
            c_hat = c.to_ntt()

            c_s1 = s1_hat.scale(c_hat).from_ntt()
            z = y + c_s1

            # Capture attempt #1 as the "Rejection Sampling OFF" sample
            if attempts == 1:
                z_unsafe_coeffs.extend(_centered_coeffs(z[0, 0], q))
                for r_idx in range(scheme.l):
                    z_raw_r = _centered_coeffs(z[r_idx, 0], q)
                    cs1_r = _centered_coeffs(c_s1[r_idx, 0], q)
                    for zv, csv in zip(z_raw_r, cs1_r):
                        if abs(zv) >= z_bound:
                            unsafe_all_overflow += 1
                        if csv == 0 or zv == 0:
                            continue
                        same_sign = (zv > 0 and csv > 0) or (zv < 0 and csv < 0)
                        if abs(zv) > scheme.gamma_1:
                            strict_leak_total += 1
                            if same_sign:
                                strict_leak_sign_match += 1
                        if abs(zv) >= z_bound:
                            boundary_total += 1
                            if same_sign:
                                boundary_sign_match += 1
                        else:
                            interior_total += 1
                            if same_sign:
                                interior_sign_match += 1

            if z.check_norm_bound(z_bound):
                abort_reasons["z_bound"] += 1
                continue

            c_s2 = s2_hat.scale(c_hat).from_ntt()
            r0 = (w - c_s2).low_bits(alpha)
            if r0.check_norm_bound(r0_bound):
                abort_reasons["r0_bound"] += 1
                continue

            c_t0 = t0_hat.scale(c_hat).from_ntt()
            if c_t0.check_norm_bound(ct0_bound):
                abort_reasons["ct0_bound"] += 1
                continue

            h = (-c_t0).make_hint(w - c_s2 + c_t0, alpha)
            if h.sum_hint() > omega:
                abort_reasons["hint_bound"] += 1
                continue

            # Accepted standard FIPS 204 signature
            z_safe_coeffs.extend(_centered_coeffs(z[0, 0], q))
            for r_idx in range(scheme.l):
                for zv in _centered_coeffs(z[r_idx, 0], q):
                    if abs(zv) >= z_bound:
                        safe_all_overflow += 1
            attempts_list.append(attempts)
            break

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    total_all_coeffs = num_samples * scheme.l * 256

    return {
        "dsa_name": dsa_name,
        "num_samples": num_samples,
        "elapsed_ms": elapsed_ms,
        "gamma_1": scheme.gamma_1,
        "beta": scheme.beta,
        "z_bound": z_bound,
        "z_safe_coeffs": z_safe_coeffs,
        "z_unsafe_coeffs": z_unsafe_coeffs,
        "total_all_coeffs": total_all_coeffs,
        "safe_overflow_count": safe_all_overflow,
        "safe_overflow_pct": (safe_all_overflow / total_all_coeffs) * 100.0 if total_all_coeffs else 0.0,
        "unsafe_overflow_count": unsafe_all_overflow,
        "unsafe_overflow_pct": (unsafe_all_overflow / total_all_coeffs) * 100.0 if total_all_coeffs else 0.0,
        "boundary_total": boundary_total,
        "boundary_sign_match_pct": (boundary_sign_match / boundary_total) * 100.0 if boundary_total else 0.0,
        "strict_leak_total": strict_leak_total,
        "strict_leak_sign_match_pct": (strict_leak_sign_match / strict_leak_total) * 100.0 if strict_leak_total else 0.0,
        "interior_sign_match_pct": (interior_sign_match / interior_total) * 100.0 if interior_total else 0.0,
        "attempts_list": attempts_list,
        "avg_attempts": sum(attempts_list) / len(attempts_list) if attempts_list else 0.0,
        "max_attempts": max(attempts_list) if attempts_list else 0,
        "abort_reasons": abort_reasons,
    }

# ------------------------------------------------------------------------------
# 1. PAGE CONFIG, DESIGN TOKENS & MINIMAL LAB CSS (UI/UX PRO MAX)
# ------------------------------------------------------------------------------
st.set_page_config(
    page_title="ML-DSA (NIST FIPS 204) — Mô phỏng Mật mã Hậu lượng tử",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Semantic color tokens (Academic Dark Lab — Trust Blue + Cyan/Teal + Emerald/Amber/Crimson)
C_BLUE = "#3B82F6"
C_CYAN = "#0EA5E9"
C_TEAL = "#14B8A6"
C_GREEN = "#10B981"
C_AMBER = "#F59E0B"
C_RED = "#EF4444"
C_SLATE = "#64748B"

st.markdown(
    """
    <style>
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
        max-width: 1280px;
    }
    h2, h3, h4, h5 {
        letter-spacing: -0.015em;
        font-weight: 600;
    }
    [data-testid="stMetric"] {
        background: rgba(17, 24, 39, 0.78);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 8px;
        padding: 11px 14px;
    }
    [data-testid="stMetricValue"] {
        font-variant-numeric: tabular-nums;
        font-size: 1.35rem;
        font-weight: 600;
    }
    [data-testid="stMetricLabel"] {
        font-size: 0.78rem;
        color: #94A3B8;
    }
    [data-testid="stTabs"] button[role="tab"] {
        font-size: 0.9rem;
        font-weight: 500;
        padding: 8px 14px;
    }
    div[data-testid="stExpander"] {
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 8px;
        background: rgba(17, 24, 39, 0.42);
    }
    code {
        font-variant-numeric: tabular-nums;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Safe session state defaults
_STATE_DEFAULTS = {
    "crypto_keys": None,
    "signature_bytes": None,
    "hybrid_result": None,
    "hybrid_cache_key": None,
    "hybrid_rerun_nonce": 0,
    "whitebox_result": None,
    "rs_exp_result": None,
    "bench_results": None,
    "bench_run_count": 0,
    "bench_timestamp": None,
    "bench_logs": [],
    "pki_results": None,
    "msg_scalability": None,
}
for _k, _v in _STATE_DEFAULTS.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

MODULES = {
    "ML-DSA-65 (NIST Cấp 3 — Khuyến nghị)": {
        "cls": mldsa.MLDSA65PrivateKey,
        "name": "ML-DSA-65",
        "matrix": "6 x 5",
        "level": "Cấp 3 (192-bit)",
        "target": "Thay thế RSA-3072, AES-192",
        "pk_raw": 1952, "pk_der": 1974, "sk_seed": 32, "sk_der": 54, "sig_len": 3309,
    },
    "ML-DSA-44 (NIST Cấp 2 — Nhẹ nhất)": {
        "cls": mldsa.MLDSA44PrivateKey,
        "name": "ML-DSA-44",
        "matrix": "4 x 4",
        "level": "Cấp 2 (128-bit)",
        "target": "Thay thế RSA-2048, SHA-256",
        "pk_raw": 1312, "pk_der": 1334, "sk_seed": 32, "sk_der": 54, "sig_len": 2420,
    },
    "ML-DSA-87 (NIST Cấp 5 — Tối đa)": {
        "cls": mldsa.MLDSA87PrivateKey,
        "name": "ML-DSA-87",
        "matrix": "8 x 7",
        "level": "Cấp 5 (256-bit)",
        "target": "Thay thế RSA-4096, AES-256",
        "pk_raw": 2592, "pk_der": 2614, "sk_seed": 32, "sk_der": 54, "sig_len": 4627,
    },
}

# ------------------------------------------------------------------------------
# 2. SIDEBAR — TECHNICAL PARAMETERS
# ------------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### Cấu hình ML-DSA")
    st.caption("NIST FIPS 204 · Module-Lattice Digital Signature")

    selected_module_key = st.selectbox(
        "Bộ tham số thí nghiệm",
        list(MODULES.keys()),
        index=0,
    )
    mod_info = MODULES[selected_module_key]

    st.divider()
    st.markdown("**Tham số toán học**")
    st.markdown(
        f"- Ma trận $k \\times \\ell$: `{mod_info['matrix']}`\n"
        f"- Vành đa thức: $R_q = \\mathbb{{Z}}_q[X]/(X^{{256}} + 1)$\n"
        f"- Modulus $q$: `8,380,417`\n"
        f"- Cấp an toàn: `{mod_info['level']}`\n"
        f"- Tương đương: `{mod_info['target']}`"
    )

    st.divider()
    st.markdown("**Kích thước chuẩn NIST**")
    st.markdown(
        f"- Public Key (Raw): **{mod_info['pk_raw']:,} B**\n"
        f"- Signature: **{mod_info['sig_len']:,} B**\n"
        f"- Private Key Seed: **{mod_info['sk_seed']} B**"
    )

# ------------------------------------------------------------------------------
# 2B. SHARED MINIMAL UI HELPERS (PONYTAIL MINDSET)
# ------------------------------------------------------------------------------
def _render_flow_cards(steps: list[tuple]) -> None:
    """Render horizontal Dark-Mode step cards (3-tuple or 5-tuple with Module/Task/Result)."""
    parts = []
    for idx, step in enumerate(steps):
        color, title = step[0], step[1]
        if len(step) == 5:
            mod_badge, task_txt, res_txt = step[2], step[3], step[4]
            body_html = (
                f'<div style="display:inline-block;padding:2px 8px;border-radius:4px;'
                f'background:rgba(15,23,42,0.85);border:1px solid {color};font-size:11px;'
                f'font-weight:600;color:#E2E8F0;margin-bottom:8px;">{mod_badge}</div>'
                f'<div style="font-size:12.5px;line-height:1.5;color:#CBD5E1;margin-bottom:7px;">'
                f'<span style="color:#94A3B8;font-weight:600;">Nhiệm vụ:</span> {task_txt}</div>'
                f'<div style="font-size:12.5px;line-height:1.5;color:#F8FAFC;'
                f'padding-top:7px;border-top:1px solid rgba(148,163,184,0.18);">'
                f'<span style="color:#94A3B8;font-weight:600;">Kết quả:</span> {res_txt}</div>'
            )
        else:
            body_html = f'<div style="font-size:12.8px;line-height:1.5;color:#E2E8F0;">{step[2]}</div>'

        arrow = (
            '<div style="display:flex;align-items:center;font-size:16px;color:#475569;padding:0 2px;">&#8594;</div>'
            if idx < len(steps) - 1
            else ""
        )
        parts.append(
            f'<div style="flex:1;min-width:190px;background:#111827;'
            f'border:1px solid rgba(148,163,184,0.2);border-top:3px solid {color};'
            f'border-radius:8px;padding:12px 14px;">'
            f'<div style="font-size:11px;font-weight:700;letter-spacing:0.04em;color:{color};margin-bottom:6px;">{title}</div>'
            f'{body_html}'
            f'</div>{arrow}'
        )
    st.markdown(
        f'<div style="display:flex;gap:8px;align-items:stretch;margin:10px 0 16px 0;flex-wrap:wrap;">{"".join(parts)}</div>',
        unsafe_allow_html=True,
    )


def _render_byte_bar(segments: list[tuple[str, int, str]]) -> None:
    """Render proportional memory breakdown bar with crisp legend."""
    total = sum(sz for _, sz, _ in segments) or 1
    bars, legends = [], []
    for label, sz, color in segments:
        pct = max(4.0, (sz / total) * 100.0)
        bars.append(
            f'<div title="{label}: {sz:,} B" style="flex:{pct:.2f};background:{color};height:14px;'
            f'display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;'
            f'color:#0B1120;overflow:hidden;white-space:nowrap;">{label if pct >= 16 else ""}</div>'
        )
        legends.append(
            f'<span style="display:inline-flex;align-items:center;gap:5px;margin-right:12px;font-size:12px;color:#CBD5E1;">'
            f'<span style="width:9px;height:9px;border-radius:2px;background:{color};display:inline-block;"></span>'
            f'<b>{label}</b>: {sz:,} B</span>'
        )
    st.markdown(
        f'<div style="display:flex;gap:2px;border-radius:4px;overflow:hidden;margin:6px 0 7px 0;">{"".join(bars)}</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;">{"".join(legends)}</div>',
        unsafe_allow_html=True,
    )


def _style_dark_fig(fig, ax) -> None:
    """Unify Matplotlib figures with the Dark Lab surface palette (WCAG AA contrast)."""
    fig.patch.set_facecolor("#0F172A")
    ax.set_facecolor("#0F172A")
    ax.tick_params(colors="#CBD5E1", labelsize=8.5)
    ax.xaxis.label.set_color("#CBD5E1")
    ax.yaxis.label.set_color("#CBD5E1")
    ax.title.set_color("#F1F5F9")
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color("#334155")
    ax.grid(axis="y", linestyle="--", color="#334155", alpha=0.55)
    leg = ax.get_legend()
    if leg:
        leg.get_frame().set_facecolor("#1E293B")
        leg.get_frame().set_edgecolor("#334155")
        for txt in leg.get_texts():
            txt.set_color("#E2E8F0")


def _generate_active_keys(info: dict) -> dict:
    """Generate real OpenSSL 3.5 ML-DSA keypair and bit-exact FIPS 204 Alg 6 white-box trace."""
    t0 = time.perf_counter()
    priv = info["cls"].generate()
    kg_time_ms = (time.perf_counter() - t0) * 1000.0
    pub = priv.public_key()
    pub_raw = pub.public_bytes_raw()
    pub_der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    priv_raw = priv.private_bytes_raw()
    priv_der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    kg_trace = trace_keygen_whitebox(info["name"], priv_raw) if HAS_DILITHIUM_PY else None
    bit_exact = (kg_trace is not None) and (kg_trace["pk_bytes"] == pub_raw)
    return {
        "name": info["name"],
        "priv": priv,
        "pub": pub,
        "pub_raw": pub_raw,
        "pub_der": pub_der,
        "priv_raw": priv_raw,
        "priv_der": priv_der,
        "kg_time_ms": kg_time_ms,
        "kg_trace": kg_trace,
        "bit_exact": bit_exact,
    }


def ensure_keys(module_key: str) -> None:
    info = MODULES[module_key]
    cur = st.session_state["crypto_keys"]
    if cur is None or cur["name"] != info["name"] or "kg_trace" not in cur:
        st.session_state["crypto_keys"] = _generate_active_keys(info)
        st.session_state["signature_bytes"] = None
        st.session_state["tab1_sig"] = None


ensure_keys(selected_module_key)

# ------------------------------------------------------------------------------
# 3. HEADER & NAVIGATION TABS (CLEAN ACADEMIC LAB — ZERO EMOJI CLUTTER)
# ------------------------------------------------------------------------------
st.markdown("## Mô phỏng & Đánh giá Thực nghiệm ML-DSA (NIST FIPS 204)")
st.caption(
    "Mật mã học Hậu lượng tử — Sinh khóa Module-Lattice, Kịch bản MITM ML-DSA vs ML-KEM, Đo hiệu năng CPU và Chuỗi PKI X.509."
)

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1. Sinh khóa",
    "2. Xác thực & Phòng thủ MITM",
    "3. Hiệu năng CPU",
    "4. Chuỗi PKI X.509",
    "5. Độ co giãn tệp",
])

# ==============================================================================
# TAB 1: KEY GENERATION SIMULATION (FIPS 204 ALGORITHM 6)
# ==============================================================================
with tab1:
    st.markdown(f"#### Quy trình Sinh khóa `{mod_info['name']}` (NIST FIPS 204 — Algorithm 6)")
    st.caption(
        "Tính toán trực tiếp từ cùng 1 Seed 32-Byte ξ; Public Key sinh bởi lõi toán học mạng lưới khớp 100% từng bit với OpenSSL Native."
    )

    k = st.session_state["crypto_keys"]
    tr = k.get("kg_trace")

    col_k1, col_k2 = st.columns([1.15, 3])
    with col_k1:
        if st.button("Sinh cặp khóa mới", type="primary", width="stretch"):
            st.session_state["crypto_keys"] = _generate_active_keys(mod_info)
            st.session_state["signature_bytes"] = None
            st.session_state["tab1_sig"] = None
            st.rerun()

    with col_k2:
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Thời gian KeyGen", f"{k['kg_time_ms']:.3f} ms")
        m2.metric("Seed gốc ξ (Lưu đĩa)", f"{len(k['priv_raw'])} B")
        m3.metric("Public Key (Raw)", f"{len(k['pub_raw']):,} B")
        if tr:
            m4.metric("Expanded SK (RAM)", f"{tr['sk_layout']['expanded_total']:,} B")
        else:
            m4.metric("Chữ ký chuẩn", f"{mod_info['sig_len']:,} B")

    if tr:
        p_kg = tr["params"]
        smp = tr["samples"]
        _render_flow_cards([
            (
                C_BLUE,
                "BƯỚC 1 · SINH SEED GỐC (32 B)",
                "SHAKE-256",
                f"Sinh 32 B ngẫu nhiên <code>ξ = {tr['xi_hex'][:10]}...</code> rồi mở rộng thành 3 hạt giống con.",
                "Tạo <code>ρ</code> (dựng ma trận), <code>ρ'</code> (tạo khóa bí mật) và <code>K</code> (dùng khi ký).",
            ),
            (
                C_CYAN,
                f"BƯỚC 2 · MA TRẬN & KHÓA BÍ MẬT",
                f"Ma trận A ({p_kg['k']}×{p_kg['l']})",
                f"Dựng ma trận công khai <b>A</b> từ <code>ρ</code>; sinh vector bí mật nhỏ <b>s₁, s₂</b> ∈ [-{p_kg['eta']}, +{p_kg['eta']}].",
                f"Ví dụ hệ số nhỏ <code>s₁</code>: <code>{smp['s1_0'][:4]}...</code> (giữ tuyệt mật).",
            ),
            (
                C_AMBER,
                "BƯỚC 3 · TÍNH & NÉN KHÓA CÔNG KHAI",
                "t = A·s₁ + s₂ (mod q)",
                "Tính hàm 1 chiều <code>t</code> (khó đảo ngược), rồi cắt lấy bit cao <code>t₁</code> để giảm dung lượng.",
                f"Công bố bit cao <code>t₁</code> (<code>{smp['t1_0'][:3]}...</code>); giữ bit thấp <code>t₀</code> trong SK.",
            ),
            (
                C_GREEN,
                "BƯỚC 4 · ĐÓNG GÓI PK & SK",
                "Khớp 100% OpenSSL",
                "Gộp <code>PK = ρ || t₁</code> để công bố; trên ổ đĩa chỉ cần lưu đúng 32 B Seed <code>ξ</code>.",
                f"PK = <b>{tr['pk_layout']['total']:,} B</b> · Đĩa = <b>32 B</b> · RAM = <b>{tr['sk_layout']['expanded_total']:,} B</b>.",
            ),
        ])

        key_tag = k["pub_raw"][:8].hex()
        col_pub_box, col_priv_box = st.columns(2)
        with col_pub_box:
            st.markdown(f"**Public Key — Khóa công khai (`{tr['pk_layout']['total']:,} B` Raw · `{len(k['pub_der']):,} B` DER)**")
            _render_byte_bar([
                ("ρ (Seed tạo A)", tr["pk_layout"]["rho"], C_CYAN),
                ("t₁ (Bit cao nén)", tr["pk_layout"]["t1"], C_BLUE),
            ])
            st.code(f"Seed ρ (32 B): {tr['rho_hex']}", language="text")
            st.text_area(
                f"Public Key Raw đầy đủ ({len(k['pub_raw']):,} B = {len(k['pub_raw'])*2:,} hex chars)",
                value=k["pub_raw"].hex(),
                height=140,
                key=f"pk_raw_full_{key_tag}",
            )
            st.text_area(
                f"Public Key DER SubjectPublicKeyInfo ({len(k['pub_der']):,} B)",
                value=k["pub_der"].hex(),
                height=95,
                key=f"pk_der_full_{key_tag}",
            )

        with col_priv_box:
            st.markdown(f"**Private Key — Seed `32 B` (`{len(k['priv_der'])} B` DER) → Expanded SK (`{tr['sk_layout']['expanded_total']:,} B` RAM)**")
            skl = tr["sk_layout"]
            _render_byte_bar([
                ("ρ", skl["rho"], C_CYAN),
                ("K", skl["K"], C_BLUE),
                ("tr", skl["tr"], C_AMBER),
                ("s₁", skl["s1"], C_RED),
                ("s₂", skl["s2"], "#FB7185"),
                ("t₀", skl["t0"], C_TEAL),
            ])
            st.code(
                f"Seed ξ (32 B lưu đĩa): {tr['xi_hex']}\n"
                f"Khóa ký nội bộ K     : {tr['k_hex']}",
                language="text",
            )
            st.text_area(
                f"Private Key Expanded đầy đủ ({skl['expanded_total']:,} B = {skl['expanded_total']*2:,} hex chars)",
                value=tr["sk_expanded_hex"],
                height=140,
                key=f"sk_exp_full_{key_tag}",
            )
            st.text_area(
                f"Private Key DER PKCS#8 ({len(k['priv_der']):,} B)",
                value=k["priv_der"].hex(),
                height=95,
                key=f"sk_der_full_{key_tag}",
            )

        st.markdown(
            """
            <div style="background:#0F172A;border:1px solid #1E293B;border-radius:10px;padding:12px 16px;margin:6px 0 12px 0;font-size:13px;line-height:1.65;color:#CBD5E1;">
              <div style="font-weight:700;color:#E2E8F0;margin-bottom:6px;">Chú thích nhanh các ký hiệu trong Public Key &amp; Private Key (FIPS 204)</div>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 24px;">
                <div><code>ξ</code> <b>(32 B):</b> Seed gốc ngẫu nhiên lưu trên đĩa, tái tạo được toàn bộ cặp khóa.</div>
                <div><code>K</code> <b>(32 B):</b> Khóa nội bộ dùng để trộn tạo số ngẫu nhiên an toàn khi ký.</div>
                <div><code>ρ</code> <b>(32 B):</b> Seed công khai dùng để sinh lại ma trận <b>A</b> (thay vì lưu cả ma trận).</div>
                <div><code>tr</code> <b>(64 B):</b> Mã băm <code>SHAKE-256(PK)</code> gắn Public Key vào chữ ký, chống tráo khóa.</div>
                <div><code>t₁</code> <b>(Bit cao):</b> Phần dữ liệu chính của Public Key sau khi cắt bỏ 13 bit thấp (<code>d=13</code>).</div>
                <div><code>s₁, s₂</code><b>:</b> Hai vector đa thức hệ số nhỏ — thành phần bí mật cốt lõi để ký.</div>
                <div><code>ρ'</code> <b>(64 B):</b> Seed bí mật trung gian dùng trong Bước 2 để sinh <code>s₁, s₂</code>.</div>
                <div><code>t₀</code> <b>(Bit thấp):</b> Phần bit lẻ bị tách khỏi <code>t</code>, lưu trong RAM để hỗ trợ tạo chữ ký.</div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        key_tag = k["pub_raw"][:8].hex()
        col_pub_fb, col_priv_fb = st.columns(2)
        with col_pub_fb:
            st.text_area(f"Public Key Raw ({len(k['pub_raw']):,} B)", value=k["pub_raw"].hex(), height=140, key=f"pk_raw_fb_{key_tag}")
            st.text_area(f"Public Key DER ({len(k['pub_der']):,} B)", value=k["pub_der"].hex(), height=95, key=f"pk_der_fb_{key_tag}")
        with col_priv_fb:
            st.text_area(f"Private Seed ξ ({len(k['priv_raw']):,} B)", value=k["priv_raw"].hex(), height=95, key=f"sk_seed_fb_{key_tag}")
            st.text_area(f"Private Key DER PKCS#8 ({len(k['priv_der']):,} B)", value=k["priv_der"].hex(), height=95, key=f"sk_der_fb_{key_tag}")

    # --- LIVE SIGN & VERIFY RIGHT INSIDE TAB 1 (REAL CRYPTO — NIST FIPS 204) ---
    st.divider()
    st.markdown(f"#### Ký số & Xác thực thực tế với `{mod_info['name']}` (Người gửi ↔ Người nhận)")
    st.caption(
        "Người nhận chỉ cần 3 thứ: tệp, chữ ký, public key. "
        "Toàn bộ phép ký và xác minh chạy trực tiếp trên OpenSSL 3.5 / cryptography chuẩn NIST FIPS 204."
    )

    CONTRACT_TEMPLATE = (
        "HOP DONG MUA BAN\n"
        "Ben A: Cong ty A\n"
        "Ben B: Cong ty B\n"
        "Gia tri: 500,000,000 VND\n"
        "Thanh toan vao TK: 1029384756\n"
    )

    def _bench_sign_median(priv_obj, data_bytes: bytes, runs: int = 20) -> tuple[bytes, float]:
        times_ms: list[float] = []
        sig_out = b""
        for _ in range(runs):
            t0 = time.perf_counter()
            sig_out = priv_obj.sign(data_bytes)
            times_ms.append((time.perf_counter() - t0) * 1000.0)
        return sig_out, statistics.median(times_ms)

    def _bench_verify_median(pub_obj, sig_in: bytes, data_bytes: bytes, runs: int = 20) -> tuple[bool, float]:
        times_ms: list[float] = []
        ok_out = False
        for _ in range(runs):
            t0 = time.perf_counter()
            try:
                pub_obj.verify(sig_in, data_bytes)
                ok_out = True
            except InvalidSignature:
                ok_out = False
            times_ms.append((time.perf_counter() - t0) * 1000.0)
        return ok_out, statistics.median(times_ms)

    def _build_tampered_bytes(orig_b: bytes, is_txt: bool) -> tuple[bytes, str]:
        if is_txt:
            orig_s = orig_b.decode("utf-8", errors="replace")
            if "1029384756" in orig_s:
                tamp_s = orig_s.replace("1029384756", "9999888877")
            else:
                tamp_s = (orig_s[:-1] + ("X" if orig_s[-1] != "X" else "Y")) if orig_s else "X"
            return tamp_s.encode("utf-8"), tamp_s
        mut_b = bytearray(orig_b if orig_b else b"\x00")
        mut_b[-1] ^= 0x01
        return bytes(mut_b), ""

    # Luồng 3 bước rõ ràng: Công ty A -> Ký xuất 3 tệp -> Công ty B xác minh độc lập
    st_c1, st_c2, st_c3 = st.columns(3)
    for col_step, color_step, title_step, body_step in [
        (
            st_c1,
            C_BLUE,
            "BƯỚC 1 · Công ty A đã có cặp khóa",
            f"Mức chuẩn: <b>{mod_info['name']}</b><br>"
            f"Public Key: <b>{len(k['pub_raw']):,} B</b> · Seed SK: <b>{len(k['priv_raw'])} B</b><br>"
            f"Thời gian KeyGen: <b>{k['kg_time_ms']:.3f} ms</b>",
        ),
        (
            st_c2,
            C_CYAN,
            "BƯỚC 2 · Công ty A ký hợp đồng bằng Private Key",
            f"Ký trực tiếp bằng SK → xuất <b>3 tệp gửi đi</b>:<br>"
            f"<code>hopdong.txt</code> (tệp gốc) · <code>.sig</code> ({mod_info['sig_len']:,} B) · <code>public.pem</code>",
        ),
        (
            st_c3,
            C_GREEN,
            "BƯỚC 3 · Công ty B xác minh độc lập, chỉ cần PK",
            "Không cần Private Key của Công ty A.<br>"
            "<i>Người nhận chỉ cần 3 thứ: tệp, chữ ký, public key.</i>",
        ),
    ]:
        col_step.markdown(
            f'<div style="background:#0F172A;border:1px solid {color_step};border-top:3px solid {color_step};'
            f'border-radius:8px;padding:10px 12px;margin:4px 0 12px 0;min-height:92px;">'
            f'<div style="font-size:12.5px;font-weight:700;color:{color_step};margin-bottom:4px;">{title_step}</div>'
            f'<div style="font-size:12px;color:#CBD5E1;line-height:1.5;">{body_step}</div></div>',
            unsafe_allow_html=True,
        )

    col_sv_l, col_sv_r = st.columns([1.15, 1.35])

    # --------------------------------------------------------------------------
    # PHÍA NGƯỜI GỬI (CÔNG TY A — DÙNG PRIVATE KEY SK)
    # --------------------------------------------------------------------------
    with col_sv_l:
        st.markdown("**Phía Người gửi — Công ty A (dùng Private Key SK)**")
        scenario_choice = st.selectbox(
            "Kịch bản",
            [
                "Hợp đồng mua bán A→B",
                "Văn bản tự nhập",
                "Tệp tin thật (PDF, DOCX, TXT, BIN...)",
            ],
            index=0,
            key=f"tab1_scenario_{key_tag}",
        )

        sign_payload: bytes | None = None
        sign_label = ""
        is_text_mode = scenario_choice != "Tệp tin thật (PDF, DOCX, TXT, BIN...)"

        if scenario_choice == "Hợp đồng mua bán A→B":
            contract_key = f"tab1_contract_src_{key_tag}"
            if contract_key not in st.session_state:
                st.session_state[contract_key] = CONTRACT_TEMPLATE
            msg_input = st.text_area(
                "Nội dung hợp đồng (hopdong.txt)",
                height=130,
                key=contract_key,
            )
            sign_payload = msg_input.encode("utf-8")
            sign_label = "hopdong.txt"
        elif scenario_choice == "Văn bản tự nhập":
            custom_key = f"tab1_custom_src_{key_tag}"
            if custom_key not in st.session_state:
                st.session_state[custom_key] = "Post Quantum Crypto"
            msg_input = st.text_area(
                "Nội dung văn bản cần ký (message.txt)",
                height=130,
                key=custom_key,
            )
            sign_payload = msg_input.encode("utf-8")
            sign_label = "message.txt"
        else:
            up_file = st.file_uploader(
                "Tải lên tệp tin thật cần ký số",
                key=f"tab1_file_up_{key_tag}",
            )
            if up_file is not None:
                sign_payload = up_file.getvalue()
                sign_label = up_file.name
                st.caption(
                    f"Tệp đã nạp: `{sign_label}` ({len(sign_payload):,} B) · "
                    f"SHA-256: `{hashlib.sha256(sign_payload).hexdigest()[:20]}...`"
                )

        sig_state = st.session_state.get("tab1_sig")
        has_active_sig = bool(sig_state and sig_state.get("key_tag") == key_tag)

        b_sign, b_resign = st.columns([1.35, 1.0])
        with b_sign:
            do_sign = st.button(
                "Ký số bằng Private Key (Sign)",
                type="primary",
                width="stretch",
                disabled=(sign_payload is None),
                key=f"tab1_sign_btn_{key_tag}",
            )
        with b_resign:
            do_resign = st.button(
                "Ký lại lần nữa",
                width="stretch",
                disabled=(not has_active_sig),
                key=f"tab1_resign_btn_{key_tag}",
            )

        if do_sign and sign_payload is not None:
            sig_bytes, sign_med_ms = _bench_sign_median(k["priv"], sign_payload, runs=20)
            pub_pem = k["pub"].public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode("ascii")
            priv_pem = k["priv"].private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ).decode("ascii")

            # Tạo khóa kẻ tấn công (tình huống 4) & khóa thực thể khác (tình huống 5)
            attacker_sk = mod_info["cls"].generate()
            attacker_pub = attacker_sk.public_key()
            attacker_pub_fp = hashlib.sha256(attacker_pub.public_bytes_raw()).hexdigest()[:16]
            tampered_b, tampered_s = _build_tampered_bytes(sign_payload, is_text_mode)
            attacker_sig = attacker_sk.sign(tampered_b)

            wrong_pub = mod_info["cls"].generate().public_key()
            signed_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            sha256_orig = hashlib.sha256(sign_payload).hexdigest()
            sign_detail = inspect_tab1_sign_detail(
                mod_info["name"], k["pub_raw"], k["priv_raw"], sig_bytes, sign_payload
            )

            st.session_state["tab1_sig"] = {
                "key_tag": key_tag,
                "is_text": is_text_mode,
                "source_name": sign_label,
                "orig_bytes": sign_payload,
                "orig_text": sign_payload.decode("utf-8", errors="replace") if is_text_mode else "",
                "tampered_bytes": tampered_b,
                "tampered_text": tampered_s,
                "sha256": sha256_orig,
                "signed_at": signed_at,
                "sig": sig_bytes,
                "sign_ms": sign_med_ms,
                "sign_detail": sign_detail,
                "pub_raw": k["pub_raw"],
                "priv_raw": k["priv_raw"],
                "sk_expanded_bytes": bytes.fromhex(tr["sk_expanded_hex"]) if tr else k["priv_raw"],
                "pub_pem": pub_pem,
                "priv_pem": priv_pem,
                "pub_fp": hashlib.sha256(k["pub_raw"]).hexdigest()[:16],
                "attacker_sk": attacker_sk,
                "attacker_pub_fp": attacker_pub_fp,
                "attacker_sig": attacker_sig,
                "wrong_pub": wrong_pub,
                "wrong_pub_fp": hashlib.sha256(wrong_pub.public_bytes_raw()).hexdigest()[:16],
                "hedged_demo": None,
            }
            if is_text_mode:
                st.session_state[f"tab1_recv_msg_{key_tag}"] = tampered_s
            st.rerun()

        if do_resign and has_active_sig:
            assert sig_state is not None
            sig_first = sig_state["sig"]
            sig_second, sign2_med_ms = _bench_sign_median(k["priv"], sig_state["orig_bytes"], runs=20)
            v1_ok, v1_ms = _bench_verify_median(k["pub"], sig_first, sig_state["orig_bytes"], runs=20)
            v2_ok, v2_ms = _bench_verify_median(k["pub"], sig_second, sig_state["orig_bytes"], runs=20)
            sig_state["hedged_demo"] = {
                "sig1_hex32": sig_first[:16].hex(),
                "sig2_hex32": sig_second[:16].hex(),
                "different": sig_first != sig_second,
                "v1_ok": v1_ok,
                "v2_ok": v2_ok,
                "v1_ms": v1_ms,
                "v2_ms": v2_ms,
                "sign2_ms": sign2_med_ms,
            }

        if has_active_sig and sig_state is not None:
            st.caption(
                f"Đã ký `{sig_state['source_name']}` lúc `{sig_state['signed_at']}` · "
                f"Sign: `{sig_state['sign_ms']:.3f} ms` (trung vị 20 lần) · "
                f"SHA-256: `{sig_state['sha256'][:16]}...`"
            )
            dl1, dl2, dl3 = st.columns(3)
            with dl1:
                st.download_button(
                    f"1. Tệp gốc ({sig_state['source_name']})",
                    data=sig_state["orig_bytes"],
                    file_name=sig_state["source_name"],
                    mime="text/plain" if sig_state["is_text"] else "application/octet-stream",
                    width="stretch",
                    key=f"dl_orig_{key_tag}",
                )
            with dl2:
                st.download_button(
                    "2. Chữ ký (.sig)",
                    data=sig_state["sig"],
                    file_name=f"{sig_state['source_name']}.sig",
                    mime="application/octet-stream",
                    width="stretch",
                    key=f"dl_sig_{key_tag}",
                )
            with dl3:
                st.download_button(
                    "3. Public Key (.pem)",
                    data=sig_state["pub_pem"].encode("ascii"),
                    file_name=f"{mod_info['name'].lower()}_public.pem",
                    mime="application/x-pem-file",
                    width="stretch",
                    key=f"dl_pem_{key_tag}",
                )

            hd = sig_state.get("hedged_demo")
            if hd is not None:
                if hd["different"] and hd["v1_ok"] and hd["v2_ok"]:
                    st.success(
                        "**Chứng minh ký Hedged (FIPS 204):** Cùng nội dung & cùng Private Key nhưng sinh ra "
                        "**2 chữ ký khác nhau hoàn toàn**, và **CẢ HAI đều Verify hợp lệ (VALID)**."
                    )
                st.code(
                    f"Chữ ký lần 1 (32 hex đầu): {hd['sig1_hex32']}  -> Verify: {'VALID' if hd['v1_ok'] else 'INVALID'} ({hd['v1_ms']:.3f} ms, trung vị 20 lần)\n"
                    f"Chữ ký lần 2 (32 hex đầu): {hd['sig2_hex32']}  -> Verify: {'VALID' if hd['v2_ok'] else 'INVALID'} ({hd['v2_ms']:.3f} ms, trung vị 20 lần)\n"
                    f"So sánh 2 chữ ký         : {'KHÁC NHAU (Hedged randomness 32 B)' if hd['different'] else 'TRÙNG NHAU'}",
                    language="text",
                )

    # --------------------------------------------------------------------------
    # PHÍA NGƯỜI NHẬN (CÔNG TY B — CHỈ DÙNG PUBLIC KEY PK)
    # --------------------------------------------------------------------------
    ver_ms_display: float | None = None
    with col_sv_r:
        st.markdown("**Phía Người nhận — Công ty B (chỉ dùng Public Key PK)**")
        verify_mode = st.radio(
            "Cách thức xác minh",
            ["Kiểm thử nhanh các tình huống", "Xác minh độc lập từ tệp tải lên (.sig + .pem)"],
            horizontal=True,
            key=f"tab1_ver_mode_{key_tag}",
        )

        if verify_mode.startswith("Kiểm thử nhanh"):
            if has_active_sig and sig_state is not None:
                test_case = st.selectbox(
                    "Tình huống kiểm chứng phía Người nhận",
                    [
                        "1. Nguyên vẹn (Hợp đồng gốc + Chữ ký gốc + PK Công ty A)",
                        "2. Giả mạo 1: Đổi số tài khoản trong hợp đồng (giữ chữ ký gốc)",
                        "3. Giả mạo 2: Đảo 1 bit trong chữ ký σ (chọn vùng c̃ / z / h)",
                        "4. Giả mạo 3: Kẻ tấn công TỰ KÝ nội dung giả bằng khóa của hacker",
                        "5. Kiểm chứng thêm: Dùng sai Public Key (PK của thực thể khác)",
                    ],
                    key=f"tab1_ver_case_{key_tag}",
                )

                recv_bytes = sig_state["orig_bytes"]
                used_sig = sig_state["sig"]
                used_pub = k["pub"]
                used_pk_fp = sig_state["pub_fp"]
                signer_pk_fp_display = sig_state["pub_fp"]
                tamper_desc = "Dữ liệu, chữ ký và Public Key Công ty A đều khớp hoàn toàn với bản đã ký."
                sig_flip_info: dict[str, Any] | None = None

                if test_case.startswith("2."):
                    if sig_state["is_text"]:
                        recv_key = f"tab1_recv_msg_{key_tag}"
                        if recv_key not in st.session_state:
                            st.session_state[recv_key] = sig_state["tampered_text"]
                        recv_txt = st.text_area(
                            "Nội dung Công ty B nhận được (mặc định đã đổi TK 1029384756 → 9999888877; có thể sửa trực tiếp)",
                            height=115,
                            key=recv_key,
                        )
                        recv_bytes = recv_txt.encode("utf-8")
                    else:
                        recv_bytes = sig_state["tampered_bytes"]
                        st.caption("Đã tự động đảo 1 bit ở byte cuối cùng của tệp tin nhận được (`b[-1] XOR 0x01`).")
                    tamper_desc = (
                        "Nội dung đã khôi phục khớp hoàn toàn với bản gốc đã ký."
                        if recv_bytes == sig_state["orig_bytes"]
                        else "Kẻ tấn công đã thay đổi nội dung (đổi số tài khoản / 1 bit dữ liệu) nhưng không có Private Key của Công ty A nên giữ chữ ký cũ → hàm băm thử thách c̃ không còn khớp."
                    )
                elif test_case.startswith("3."):
                    sig_len_cur = len(sig_state["sig"])
                    layout_cur = ML_DSA_SIG_LAYOUT[mod_info["name"]]
                    region_options = {
                        f"Vùng c̃ — Challenge (Byte 0 / phạm vi 0–{layout_cur['c_tilde'] - 1})": (
                            0,
                            f"c̃ (Challenge · Byte 0–{layout_cur['c_tilde'] - 1})",
                        ),
                        f"Vùng z — Vector phản hồi (Byte {layout_cur['c_tilde'] + 2} / phạm vi {layout_cur['c_tilde']}–{sig_len_cur - layout_cur['h_tail'] - 1})": (
                            layout_cur["c_tilde"] + 2,
                            f"z (Vector phản hồi · Byte {layout_cur['c_tilde']}–{sig_len_cur - layout_cur['h_tail'] - 1})",
                        ),
                        f"Vùng h — Hint (Byte cuối {sig_len_cur - 1} / phạm vi {sig_len_cur - layout_cur['h_tail']}–{sig_len_cur - 1})": (
                            sig_len_cur - 1,
                            f"h (Hint · Byte {sig_len_cur - layout_cur['h_tail']}–{sig_len_cur - 1})",
                        ),
                    }
                    region_choice = st.selectbox(
                        "Chọn vùng chữ ký σ bị đảo 1 bit",
                        list(region_options.keys()),
                        index=0,
                        key=f"tab1_flip_region_{key_tag}",
                    )
                    flip_byte_idx, region_name = region_options[region_choice]
                    flip_bit_idx = 0
                    mut_sig = bytearray(sig_state["sig"])
                    orig_byte = mut_sig[flip_byte_idx]
                    bit_mask = 1 << flip_bit_idx
                    mut_sig[flip_byte_idx] = orig_byte ^ bit_mask
                    corrupt_byte = mut_sig[flip_byte_idx]
                    used_sig = bytes(mut_sig)

                    sig_flip_info = {
                        "byte_idx": flip_byte_idx,
                        "bit_idx": flip_bit_idx,
                        "bit_mask": bit_mask,
                        "orig_byte": orig_byte,
                        "corrupt_byte": corrupt_byte,
                        "region_name": region_name,
                        "sig_len": sig_len_cur,
                    }
                    tamper_desc = (
                        f"Dữ liệu gốc không đổi nhưng 1 bit tại Byte #{flip_byte_idx} (Bit #0, vùng {region_name.split(' ')[0]}) "
                        "của chữ ký σ bị sai lệch → phép kiểm tra lưới Module-Lattice (c̃ / z / Hint) thất bại ngay lập tức."
                    )
                elif test_case.startswith("4."):
                    recv_bytes = sig_state["tampered_bytes"]
                    used_sig = sig_state["attacker_sig"]
                    used_pub = k["pub"]  # Công ty B luôn verify bằng PK Công ty A
                    used_pk_fp = sig_state["pub_fp"]
                    signer_pk_fp_display = sig_state["attacker_pub_fp"]
                    if sig_state["is_text"]:
                        st.code(sig_state["tampered_text"], language="text")
                    else:
                        st.caption("Kẻ tấn công sửa 1 bit ở byte cuối tệp tin rồi tự ký lại bằng cặp khóa ML-DSA.")
                    tamper_desc = (
                        "Hacker sửa nội dung và TỰ KÝ bằng cặp khóa ML-DSA mới , "
                        "nhưng Công ty B xác minh bằng Public Key của Công ty A → chữ ký không khớp khóa công khai của A."
                    )
                elif test_case.startswith("5."):
                    used_pub = sig_state["wrong_pub"]
                    used_pk_fp = sig_state["wrong_pub_fp"]
                    tamper_desc = "Dữ liệu và chữ ký gốc không đổi nhưng xác minh bằng Public Key của một chủ thể khác."

                recv_sha256 = hashlib.sha256(recv_bytes).hexdigest()
                is_valid, ver_ms_display = _bench_verify_median(used_pub, used_sig, recv_bytes, runs=20)

                if is_valid:
                    st.success(
                        f"**XÁC THỰC HỢP LỆ (VALID)** · Verify: `{ver_ms_display:.3f} ms` (trung vị 20 lần) · {tamper_desc}"
                    )
                else:
                    st.error(
                        f"**TỪ CHỐI CHỮ KÝ (`InvalidSignature`)** · Verify: `{ver_ms_display:.3f} ms` (trung vị 20 lần) · {tamper_desc}"
                    )

                if sig_flip_info is not None:
                    b_idx = sig_flip_info["byte_idx"]
                    bit_i = sig_flip_info["bit_idx"]
                    o_b = sig_flip_info["orig_byte"]
                    c_b = sig_flip_info["corrupt_byte"]
                    o_bin = f"{o_b:08b}"
                    c_bin = f"{c_b:08b}"
                    pos_in_str = 7 - bit_i

                    def _hl_bin(bits_str: str, color: str) -> str:
                        return (
                            f"{bits_str[:pos_in_str]}"
                            f'<span style="background:{color};color:#0B1120;font-weight:800;'
                            f'padding:0 3px;border-radius:3px;">{bits_str[pos_in_str]}</span>'
                            f"{bits_str[pos_in_str + 1:]}"
                        )

                    win_start = max(0, b_idx - 4)
                    win_end = min(sig_flip_info["sig_len"], b_idx + 6)
                    orig_win_parts = []
                    corr_win_parts = []
                    for i_w in range(win_start, win_end):
                        h_o = f"{sig_state['sig'][i_w]:02x}"
                        h_c = f"{used_sig[i_w]:02x}"
                        if i_w == b_idx:
                            orig_win_parts.append(
                                f'<span style="background:{C_GREEN};color:#0B1120;font-weight:800;'
                                f'padding:0 3px;border-radius:3px;">{h_o}</span>'
                            )
                            corr_win_parts.append(
                                f'<span style="background:{C_RED};color:#FFFFFF;font-weight:800;'
                                f'padding:0 3px;border-radius:3px;">{h_c}</span>'
                            )
                        else:
                            orig_win_parts.append(h_o)
                            corr_win_parts.append(h_c)
                    prefix_dots = "... " if win_start > 0 else ""
                    suffix_dots = " ..." if win_end < sig_flip_info["sig_len"] else ""

                    st.markdown(
                        f'<div style="background:#0F172A;border:1px solid {C_RED};border-left:4px solid {C_RED};'
                        f'border-radius:8px;padding:10px 14px;margin:6px 0 10px 0;'
                        f'font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.65;color:#E2E8F0;">'
                        f'<div style="font-weight:700;color:#FCA5A5;margin-bottom:4px;">'
                        f'SOI VỊ TRÍ 1 BIT BỊ ĐẢO TRONG CHỮ KÝ σ ({sig_flip_info["sig_len"]:,} B = {sig_flip_info["sig_len"] * 8:,} bits)</div>'
                        f'<div>Vị trí hỏng  : <b>Byte #{b_idx}</b> · <b>Bit #{bit_i}</b> (XOR <code>0x{sig_flip_info["bit_mask"]:02x}</code>) · Vùng <b>{sig_flip_info["region_name"]}</b></div>'
                        f'<div>Byte gốc     : <code>0x{o_b:02x}</code> &nbsp;=&nbsp; {_hl_bin(o_bin, C_GREEN)}</div>'
                        f'<div>Byte bị hỏng : <code>0x{c_b:02x}</code> &nbsp;=&nbsp; {_hl_bin(c_bin, C_RED)} &nbsp;<span style="color:#FCA5A5;">(lệch đúng 1 bit)</span></div>'
                        f'<div style="margin-top:6px;padding-top:6px;border-top:1px solid #1E293B;">'
                        f'<div>Hex gốc  [{win_start}..{win_end - 1}]: {prefix_dots}{" ".join(orig_win_parts)}{suffix_dots}</div>'
                        f'<div>Hex hỏng [{win_start}..{win_end - 1}]: {prefix_dots}{" ".join(corr_win_parts)}{suffix_dots}</div>'
                        f'</div></div>',
                        unsafe_allow_html=True,
                    )

                hash_match = recv_sha256 == sig_state["sha256"]
                pk_lines = [
                    f"SHA-256 gốc           : {sig_state['sha256'][:32]}...",
                    f"SHA-256 nhận được     : {recv_sha256[:32]}...  ({'KHỚP' if hash_match else 'SAI LỆCH'})",
                ]
                if test_case.startswith("4."):
                    pk_lines.append(f"Fingerprint PK Công ty A : {sig_state['pub_fp']}  (PK dùng để Verify)")
                    pk_lines.append(f"Fingerprint PK Kẻ tấn công: {signer_pk_fp_display}  (KHÁC NHAU — khóa ký giả)")
                else:
                    pk_match = used_pk_fp == sig_state["pub_fp"]
                    pk_lines.append(
                        f"Fingerprint PK Verify : {used_pk_fp}  ({'Đúng PK Công ty A' if pk_match else 'Sai PK — khác chủ thể'})"
                    )
                st.code("\n".join(pk_lines), language="text")
            else:
                st.info("Bấm **Ký số bằng Private Key (Sign)** ở cột trái để Công ty A ký hợp đồng, sau đó kiểm chứng ở phía Công ty B.")
        else:
            st.caption("Người nhận chỉ cần 3 thứ: 1. Tệp gốc, 2. Chữ ký `.sig`, 3. Public Key `.pem` tải từ bên trái. Thử sửa 1 ký tự trong tệp gốc rồi tải lên lại để kiểm chứng từ chối chữ ký.")
            u_data = st.file_uploader("1. Tệp dữ liệu gốc cần xác minh (vd: hopdong.txt, PDF, DOCX...)", key=f"ind_data_{key_tag}")
            u_sig = st.file_uploader("2. Tệp chữ ký rời (.sig)", key=f"ind_sig_{key_tag}")
            u_pem = st.file_uploader("3. Tệp Public Key (.pem)", key=f"ind_pem_{key_tag}")
            if st.button(
                "Xác minh độc lập (Verify)",
                type="primary",
                width="stretch",
                disabled=not (u_data and u_sig and u_pem),
                key=f"ind_ver_btn_{key_tag}",
            ):
                data_bytes = u_data.getvalue()
                sig_upload_bytes = u_sig.getvalue()
                pem_upload_bytes = u_pem.getvalue()
                data_sha = hashlib.sha256(data_bytes).hexdigest()
                try:
                    loaded_pk = serialization.load_pem_public_key(pem_upload_bytes)
                    ind_ok, ind_med_ms = _bench_verify_median(loaded_pk, sig_upload_bytes, data_bytes, runs=20)
                    ver_ms_display = ind_med_ms
                    if ind_ok:
                        st.success(
                            f"**XÁC THỰC ĐỘC LẬP HỢP LỆ (VALID)** · Verify: `{ind_med_ms:.3f} ms` (trung vị 20 lần) · "
                            f"Tệp `{u_data.name}` ({len(data_bytes):,} B · SHA-256: `{data_sha[:16]}...`) "
                            f"khớp chữ ký `{u_sig.name}` và Public Key `{u_pem.name}`."
                        )
                    else:
                        extra_hint = ""
                        if u_data.name.endswith(".signed.json"):
                            extra_hint = " (Lưu ý: bạn đang tải lên tệp `.signed.json`, không phải tệp dữ liệu gốc đã ký!)"
                        st.error(
                            f"**TỪ CHỐI CHỮ KÝ (`InvalidSignature`)** · Verify: `{ind_med_ms:.3f} ms` (trung vị 20 lần) · "
                            f"Tệp `{u_data.name}` ({len(data_bytes):,} B · SHA-256: `{data_sha[:16]}...`) "
                            f"đã bị thay đổi, chữ ký hỏng hoặc không khớp Public Key `{u_pem.name}`.{extra_hint}"
                        )
                except Exception as exc:
                    st.error(f"Không thể đọc tệp khóa/chữ ký hợp lệ: `{exc}`")

    # --------------------------------------------------------------------------
    # THÔNG SỐ & BÓC TÁCH CẤU TRÚC CHỮ KÝ σ
    # --------------------------------------------------------------------------
    if has_active_sig and sig_state is not None:
        sig_bytes = sig_state["sig"]
        layout_s = ML_DSA_SIG_LAYOUT[mod_info["name"]]
        z_len = len(sig_bytes) - layout_s["c_tilde"] - layout_s["h_tail"]

        sm1, sm2, sm3, sm4 = st.columns(4)
        sm1.metric("Thời gian Ký (trung vị 20 lần)", f"{sig_state['sign_ms']:.3f} ms")
        sm2.metric(
            "Thời gian Verify (trung vị 20 lần)",
            f"{ver_ms_display:.3f} ms" if ver_ms_display is not None else "—",
        )
        sm3.metric("Chữ ký σ", f"{len(sig_bytes):,} B")
        sm4.metric("Kích thước dữ liệu", f"{len(sig_state['orig_bytes']):,} B")

        _render_byte_bar([
            ("c̃ (Challenge)", layout_s["c_tilde"], C_AMBER),
            ("z (Vector phản hồi)", z_len, C_BLUE),
            ("h (Hint)", layout_s["h_tail"], C_GREEN),
        ])

        sd = sig_state.get("sign_detail")
        if sd is not None:
            with st.expander(f"Sign chi tiết — Quy trình bên trong FIPS 204 Algorithm 7 ({mod_info['name']})", expanded=True):
                _render_flow_cards([
                    (
                        C_BLUE,
                        "BƯỚC 1 · BĂM KHÓA & THÔNG ĐIỆP (μ)",
                        "SHAKE-256 (Alg 7.1–7.2)",
                        "Ghép <code>tr = H(PK)</code> với thông điệp mở rộng <code>M' = 0x00||0x00||M</code> và trộn <code>K || rnd</code>.",
                        f"<code>tr</code> = <code>{sd['tr_hex'][:12]}...</code> · <code>μ</code> = <code>{sd['mu_hex'][:12]}...</code>.",
                    ),
                    (
                        C_CYAN,
                        "BƯỚC 2 · MẶT NẠ y & CAM KẾT w",
                        "ExpandMask &amp; A·y",
                        "Sinh vector mặt nạ ngẫu nhiên <b>y</b> cho vòng <code>κ</code>, tính <code>w = A·y</code> và trích bit cao <code>w₁</code>.",
                        f"Mẫu <code>y[0]</code>: <code>{sd['y_coeffs_head']}</code> · <code>w₁[0]</code>: <code>{sd['w1_coeffs_head']}</code>.",
                    ),
                    (
                        C_AMBER,
                        "BƯỚC 3 · THỬ THÁCH c̃ &amp; PHẢN HỒI z",
                        "Fiat-Shamir (z = y + c·s₁)",
                        "Băm <code>c̃ = H(μ || w₁)</code> → đa thức thưa <code>c</code> ∈ {-1,0,1}; trộn khóa bí mật <b>s₁</b> thành <b>z</b>.",
                        f"<code>c̃</code> = <code>{sd['c_tilde_hex'][:12]}...</code> · <code>z[0]</code> = <code>{sd['z_coeffs_head']}</code>.",
                    ),
                    (
                        C_GREEN,
                        "BƯỚC 4 · LỌC BIÊN (REJECTION SAMPLING)",
                        f"||z||_∞ &lt; γ₁ - β ({sd['wb_attempts']} lượt)",
                        "Kiểm tra biên <code>||z||_∞</code>, <code>||r₀||_∞</code>, <code>||c·t₀||_∞</code> và <code>sum(h) ≤ ω</code> để không lộ <b>s₁</b>.",
                        f"Chữ ký thật: <code>||z||_∞ = {sd['z_norm_inf']:,} &lt; {sd['z_bound']:,}</code> · <code>sum(h) = {sd['h_sum']} ≤ {sd['omega']}</code>.",
                    ),
                ])
                st.code(
                    f"tr = SHAKE-256(PK, 64B)     : {sd['tr_hex'][:64]}...\n"
                    f"μ  = SHAKE-256(tr || M',64B): {sd['mu_hex'][:64]}...\n"
                    f"c̃  ({sd['c_tilde_bytes_len']} B, từ σ thật)      : {sd['c_tilde_hex']}\n"
                    f"Đa thức thưa c (16 hệ số đầu): {sd['c_coeffs_head']}  (tổng τ={sd['tau']} phần tử ±1)\n"
                    f"Biên phản hồi ||z||_∞ (σ thật): {sd['z_norm_inf']:,}  <  γ₁ - β = {sd['z_bound']:,}  (ĐẠT)\n"
                    f"Trọng số Hint sum(h) (σ thật) : {sd['h_sum']}  ≤  ω = {sd['omega']}  (ĐẠT)",
                    language="text",
                )
                st.caption(
                    f"Theo dõi vòng lặp Rejection Sampling bằng `dilithium_py` trên cùng Seed `ξ` & thông điệp vừa ký "
                    f"({sd['wb_attempts']} lượt thử, {sd['wb_aborts']} lần ABORT trước khi ACCEPT — OpenSSL C không xuất log các vòng bị hủy nội bộ):"
                )
                st.dataframe(sd["wb_logs"], width="stretch", hide_index=True)

        with st.expander("Xem chi tiết Chữ ký σ, Public Key & Private Key (Hex / Base64 / PEM)", expanded=False):
            fmt = st.radio(
                "Định dạng hiển thị",
                ["Hex", "Base64", "PEM (SPKI / PKCS#8)"],
                horizontal=True,
                key=f"tab1_sig_fmt_{key_tag}",
            )
            sig_disp = sig_bytes.hex() if fmt == "Hex" else base64.b64encode(sig_bytes).decode("ascii")
            sig_unit = "hex chars" if fmt == "Hex" else "Base64 chars"
            st.text_area(
                f"Chữ ký số σ cho \"{sig_state['source_name']}\" ({len(sig_bytes):,} B · {len(sig_disp):,} {sig_unit})",
                value=sig_disp,
                height=95,
                key=f"tab1_sig_out_{key_tag}_{fmt}",
            )
            c_part = sig_bytes[:layout_s["c_tilde"]]
            z_part = sig_bytes[layout_s["c_tilde"]:len(sig_bytes) - layout_s["h_tail"]]
            h_part = sig_bytes[len(sig_bytes) - layout_s["h_tail"]:]
            sp1, sp2, sp3 = st.columns(3)
            with sp1:
                st.text_area(
                    f"1) c̃ Challenge (Byte 0–{layout_s['c_tilde'] - 1} · {len(c_part)} B)",
                    value=c_part.hex(),
                    height=85,
                    key=f"tab1_sig_ct_{key_tag}",
                )
            with sp2:
                st.text_area(
                    f"2) z Vector phản hồi (Byte {layout_s['c_tilde']}–{len(sig_bytes) - layout_s['h_tail'] - 1} · {len(z_part):,} B)",
                    value=z_part.hex(),
                    height=85,
                    key=f"tab1_sig_z_{key_tag}",
                )
            with sp3:
                st.text_area(
                    f"3) h Hint (Byte {len(sig_bytes) - layout_s['h_tail']}–{len(sig_bytes) - 1} · {len(h_part)} B)",
                    value=h_part.hex(),
                    height=85,
                    key=f"tab1_sig_h_{key_tag}",
                )

            col_kout_pub, col_kout_sk = st.columns(2)
            with col_kout_pub:
                if fmt == "Hex":
                    pk_val = sig_state["pub_raw"].hex()
                    pk_lbl = f"Public Key (PK) — Raw Hex ({len(sig_state['pub_raw']):,} B)"
                elif fmt == "Base64":
                    pk_val = base64.b64encode(sig_state["pub_raw"]).decode("ascii")
                    pk_lbl = f"Public Key (PK) — Base64 ({len(sig_state['pub_raw']):,} B)"
                else:
                    pk_val = sig_state["pub_pem"]
                    pk_lbl = f"Public Key (PK) — PEM SPKI ({len(k['pub_der']):,} B DER)"
                st.text_area(pk_lbl, value=pk_val, height=130, key=f"tab1_msg_pk_{key_tag}_{fmt}")

            with col_kout_sk:
                sk_exp_b = sig_state["sk_expanded_bytes"]
                if fmt == "Hex":
                    sk_val = (
                        f"[Seed ξ (32 B lưu đĩa)]\n{sig_state['priv_raw'].hex()}\n\n"
                        f"[Expanded SK ({len(sk_exp_b):,} B trong RAM)]\n{sk_exp_b.hex()}"
                    )
                    sk_lbl = f"Private Key (SK) — Seed 32 B + Expanded SK ({len(sk_exp_b):,} B) Hex"
                elif fmt == "Base64":
                    sk_val = (
                        f"[Seed ξ (32 B lưu đĩa)]\n{base64.b64encode(sig_state['priv_raw']).decode('ascii')}\n\n"
                        f"[Expanded SK ({len(sk_exp_b):,} B trong RAM)]\n{base64.b64encode(sk_exp_b).decode('ascii')}"
                    )
                    sk_lbl = f"Private Key (SK) — Base64 ({len(sk_exp_b):,} B)"
                else:
                    sk_val = sig_state["priv_pem"]
                    sk_lbl = f"Private Key (SK) — PEM PKCS#8 ({len(k['priv_der'])} B DER)"
                st.text_area(sk_lbl, value=sk_val, height=130, key=f"tab1_msg_sk_{key_tag}_{fmt}")

    st.info(
        "ML-DSA chỉ chứng minh chữ ký do chủ khóa này tạo ra, không chứng minh khóa đó thuộc về Công ty A. "
        "Việc gắn khóa với danh tính cần chứng chỉ X.509 (xem Tab 4)."
    )

    with st.expander("Bảng đối chiếu kích thước khóa & payload: Cổ điển vs ML-KEM (FIPS 203) vs ML-DSA (FIPS 204)", expanded=True):
        key_comp_data = [
            {"Thuật toán": "RSA-2048", "Họ / Chuẩn": "Cổ điển (Số lớn)", "Ma trận / Cấp": "112-bit (Phá bởi Shor)", "Public Key": "294 B", "Private Seed / SK": "256 B / 1,216 B", "Chữ ký / Bản mã": "256 B"},
            {"Thuật toán": "ECDSA P-256", "Họ / Chuẩn": "Cổ điển (ECC)", "Ma trận / Cấp": "128-bit (Phá bởi Shor)", "Public Key": "65 B (91 B DER)", "Private Seed / SK": "32 B / 138 B", "Chữ ký / Bản mã": "71 B"},
            {"Thuật toán": "Ed25519", "Họ / Chuẩn": "Cổ điển (Edwards)", "Ma trận / Cấp": "128-bit (Phá bởi Shor)", "Public Key": "32 B (44 B DER)", "Private Seed / SK": "32 B / 48 B", "Chữ ký / Bản mã": "64 B"},
            {"Thuật toán": "ML-KEM-512", "Họ / Chuẩn": "PQC · FIPS 203 (KEM)", "Ma trận / Cấp": "2×2 · Cấp 1 (q=3,329)", "Public Key": "800 B", "Private Seed / SK": "64 B / 1,632 B", "Chữ ký / Bản mã": "768 B (CT)"},
            {"Thuật toán": "ML-KEM-768", "Họ / Chuẩn": "PQC · FIPS 203 (KEM)", "Ma trận / Cấp": "3×3 · Cấp 3 (q=3,329)", "Public Key": "1,184 B", "Private Seed / SK": "64 B / 2,400 B", "Chữ ký / Bản mã": "1,088 B (CT)"},
            {"Thuật toán": "ML-KEM-1024", "Họ / Chuẩn": "PQC · FIPS 203 (KEM)", "Ma trận / Cấp": "4×4 · Cấp 5 (q=3,329)", "Public Key": "1,568 B", "Private Seed / SK": "64 B / 3,168 B", "Chữ ký / Bản mã": "1,568 B (CT)"},
            {"Thuật toán": "ML-DSA-44", "Họ / Chuẩn": "PQC · FIPS 204 (DSA)", "Ma trận / Cấp": "4×4 · Cấp 2 (q=8,380,417)", "Public Key": "1,312 B (1,334 B DER)", "Private Seed / SK": "32 B / 2,560 B", "Chữ ký / Bản mã": "2,420 B (Sig)"},
            {"Thuật toán": "ML-DSA-65", "Họ / Chuẩn": "PQC · FIPS 204 (DSA)", "Ma trận / Cấp": "6×5 · Cấp 3 (q=8,380,417)", "Public Key": "1,952 B (1,974 B DER)", "Private Seed / SK": "32 B / 4,032 B", "Chữ ký / Bản mã": "3,309 B (Sig)"},
            {"Thuật toán": "ML-DSA-87", "Họ / Chuẩn": "PQC · FIPS 204 (DSA)", "Ma trận / Cấp": "8×7 · Cấp 5 (q=8,380,417)", "Public Key": "2,592 B (2,614 B DER)", "Private Seed / SK": "32 B / 4,896 B", "Chữ ký / Bản mã": "4,627 B (Sig)"},
        ]
        st.dataframe(key_comp_data, width="stretch", hide_index=True)

# ==============================================================================
# TAB 2: ML-DSA vs ML-KEM (MITM PROTOCOL) & MODULE-LATTICE WHITE-BOX
# ==============================================================================
with tab2:
    st.markdown("#### Phân tích vai trò bảo mật: `ML-DSA (FIPS 204)` và `ML-KEM (FIPS 203)` trước tấn công MITM")

    scenario_presets = {
        "Giao dịch chuyển khoản (A -> B, 50,000,000 VND)": {
            "short_name": "Lệnh chuyển khoản",
            "payload": (
                "LENH CHUYEN KHOAN LIEN NGAN HANG\n"
                "Ma GD   : FT263298812045\n"
                "Tu TK   : 0912345678 - Tai khoan A\n"
                "Den TK  : 1029384756 - Tai khoan B\n"
                "So tien : 50,000,000 VND\n"
                "Noi dung: A chuyen tien cho B"
            ),
            "mitm_tamper": (
                "Den TK  : 1029384756 - Tai khoan B",
                "Den TK  : 9999888877 - Tai khoan ke tan cong",
            ),
            "server_id": "api-gateway.bank.local",
            "lang": "text",
        },
        "Định tuyến Core Gateway (10.0.0.1 -> 10.0.0.2)": {
            "short_name": "Cấu hình Router R1",
            "payload": (
                "hostname Core-R1\n"
                "interface GigabitEthernet0/0/0\n"
                " ip address 192.168.1.1 255.255.255.0\n"
                "ip route 0.0.0.0 0.0.0.0 10.0.0.1"
            ),
            "mitm_tamper": (
                "10.0.0.1",
                "10.0.0.2  ! [MITM: Chuyen huong Gateway]",
            ),
            "server_id": "core-r1.gateway.local",
            "lang": "text",
        },
    }

    SHOW_TAB_2B = True  # Đổi thành False để ẩn mô phỏng 2B (Module-Lattice White-Box)
    if SHOW_TAB_2B:
        sub_tab_mitm, sub_tab_wb = st.tabs([
            "2A. Kịch bản MITM (ML-KEM vs ML-DSA)",
            "2B. Cấu trúc Module-Lattice (Rejection Sampling)",
        ])
    else:
        sub_tab_mitm, sub_tab_wb = st.container(), None

    # --------------------------------------------------------------------------
    # SUB-TAB 2A: REALISTIC TLS 1.3 PQC ATTACK & DEFENSE SIMULATION
    # --------------------------------------------------------------------------
    with sub_tab_mitm:
        c_def, c_atk = st.columns([1.15, 1.15], gap="large")
        with c_def:
            st.markdown("**1. Cấu hình hệ thống & Phòng thủ (Defense)**")
            selected_scenario_name = st.selectbox(
                "Kịch bản truyền tin",
                list(scenario_presets.keys()),
                index=0,
                key="hybrid_scenario_sel",
            )
            cur_scenario = scenario_presets[selected_scenario_name]

            defense_mode = st.radio(
                "Cơ chế bảo vệ kênh truyền",
                [
                    "Chỉ ML-KEM + AES-256-GCM (Thiếu xác thực ML-DSA)",
                    f"Chỉ {mod_info['name']} (Thiếu mã hóa ML-KEM + AES)",
                    f"TLS 1.3 PQC đầy đủ: ML-KEM + {mod_info['name']} + AES-256-GCM",
                ],
                index=0,
                key="hybrid_defense_radio",
            )
            enable_mlkem = not defense_mode.startswith(f"Chỉ {mod_info['name']}")
            enable_mldsa = not defense_mode.startswith("Chỉ ML-KEM")

        with c_atk:
            st.markdown("**2. Mô hình tấn công trên mạng (Adversary / MITM)**")
            if enable_mlkem and not enable_mldsa:
                attack_options = {
                    "MITM tráo khóa pk_KEM & sửa nội dung gói tin": "mitm_kem_swap",
                    "Nghe lén thụ động trên mạng (Passive Sniffing)": "none",
                    "Can thiệp sửa 1 byte bản mã AES-256-GCM": "mitm_payload",
                }
                atk_radio_key = "hybrid_attack_kem_only"
            elif not enable_mlkem and enable_mldsa:
                attack_options = {
                    "Nghe lén thụ động bản rõ trên mạng": "none",
                    "Sửa nội dung bản rõ trên đường truyền": "mitm_payload",
                    f"Sửa nội dung & tự ký lại bằng khóa {mod_info['name']} giả": "forged_dsa_key",
                    f"Đảo 1 bit trong chữ ký {mod_info['name']}": "sig_bitflip",
                }
                atk_radio_key = "hybrid_attack_dsa_only"
            else:
                attack_options = {
                    "MITM tráo khóa pk_KEM trong ServerHello": "mitm_kem_swap",
                    f"MITM tráo pk_KEM & tự ký giả bằng khóa {mod_info['name']} giả": "forged_dsa_key",
                    "Can thiệp sửa 1 byte bản mã AES-256-GCM": "mitm_payload",
                    f"Đảo 1 bit trong chữ ký {mod_info['name']}": "sig_bitflip",
                    "Nghe lén thụ động (Không can thiệp)": "none",
                }
                atk_radio_key = "hybrid_attack_full"

            attack_label = st.radio(
                "Hành động của bên tấn công",
                list(attack_options.keys()),
                index=0,
                key=atk_radio_key,
            )
            attack_mode = attack_options[attack_label]

            c_k1, c_k2 = st.columns([1.2, 1.0])
            with c_k1:
                selected_kem = st.selectbox(
                    "Module ML-KEM (FIPS 203)",
                    ["ML-KEM-768", "ML-KEM-1024"],
                    index=0,
                    key="hybrid_kem_sel",
                    disabled=(not enable_mlkem),
                )
            with c_k2:
                st.markdown("<div style='height:27px'></div>", unsafe_allow_html=True)
                if st.button("Chạy phiên mới (Sinh khóa)", width="stretch", key="hybrid_rerun_btn"):
                    st.session_state["hybrid_rerun_nonce"] += 1

        old_part, new_part = cur_scenario["mitm_tamper"]
        default_tampered = (
            cur_scenario["payload"].replace(old_part, new_part)
            if old_part in cur_scenario["payload"]
            else cur_scenario["payload"] + "\n[MITM_INJECTED]"
        )

        with st.expander("Tùy chỉnh nội dung gói tin gốc & gói giả mạo của MITM", expanded=False):
            ce1, ce2 = st.columns(2)
            with ce1:
                admin_payload = st.text_area(
                    "Nội dung gốc Client gửi",
                    value=cur_scenario["payload"],
                    height=135,
                    key=f"hybrid_payload_{cur_scenario['server_id']}",
                )
            with ce2:
                tampered_text = st.text_area(
                    "Nội dung giả mạo MITM muốn tiêm vào",
                    value=default_tampered,
                    height=135,
                    key=f"hybrid_tampered_{cur_scenario['server_id']}",
                )

        sig_region = "c_tilde"
        cache_key = (
            selected_scenario_name, selected_kem, mod_info["name"],
            enable_mlkem, enable_mldsa, attack_mode, sig_region,
            admin_payload, tampered_text, st.session_state["hybrid_rerun_nonce"],
        )
        if st.session_state["hybrid_cache_key"] != cache_key or st.session_state["hybrid_result"] is None:
            res = run_hybrid_mitm_simulation(
                kem_name=selected_kem,
                dsa_name=mod_info["name"],
                payload_bytes=admin_payload.encode("utf-8"),
                tampered_payload_bytes=tampered_text.encode("utf-8"),
                enable_mldsa=enable_mldsa,
                attack_mode=attack_mode,
                sig_tamper_region=sig_region,
                server_id=cur_scenario["server_id"],
                enable_mlkem=enable_mlkem,
            )
            res["original_payload_text"] = admin_payload
            res["lang"] = cur_scenario["lang"]
            st.session_state["hybrid_result"] = res
            st.session_state["hybrid_cache_key"] = cache_key

        hres = st.session_state["hybrid_result"]
        tm = hres["timings"]
        wm = hres["wire_metrics"]

        # ----------------------------------------------------------------------
        # SINGLE CLEAR VERDICT BANNER + 3-PILLAR CIA STATUS
        # ----------------------------------------------------------------------
        if not hres["enable_mlkem"]:
            if hres["attack_blocked"]:
                st.warning(
                    f"**CHẶN ĐƯỢC SỬA ĐỔI NHƯNG LỘ BẢN RÕ** — `{hres['dsa_name']}` từ chối gói tin bị chỉnh sửa "
                    f"(`InvalidSignature` trong {tm['dsa_verify_ms']:.3f} ms), nhưng toàn bộ nội dung gốc đã bị nghe lén do thiếu ML-KEM + AES."
                )
            else:
                st.warning(
                    f"**LỘ TÍNH BÍ MẬT (Thiếu ML-KEM + AES)** — `{hres['dsa_name']}` xác nhận dữ liệu nguyên vẹn, "
                    "nhưng bên nghe lén thụ động đọc được 100% bản rõ trên đường truyền."
                )
        elif hres["compromised"]:
            st.error(
                f"**TẤN CÔNG MITM THÀNH CÔNG (Thiếu ML-DSA)** — Kẻ tấn công tráo `pk_KEM` của Server "
                f"(`{hres['server_kem_pk_fp']}` → `{hres['wire_kem_pk_fp']}`), giải mã toàn bộ dữ liệu gốc và tiêm nội dung giả mạo tới Server."
            )
        elif hres["handshake_aborted"]:
            reason_txt = (
                "phát hiện `pk_KEM` bị tráo đổi"
                if hres["attack_mode"] == "mitm_kem_swap"
                else "phát hiện chữ ký từ cặp khóa giả mạo không khớp Public Key Server"
                if hres["attack_mode"] == "forged_dsa_key"
                else "phát hiện chữ ký bị đảo 1 bit"
            )
            st.success(
                f"**PHÒNG THỦ THÀNH CÔNG TẠI BƯỚC BẮT TAY** — `{hres['dsa_name']}` {reason_txt} "
                f"(`InvalidSignature` trong {tm['dsa_verify_ms']:.3f} ms). Client ngắt kết nối ngay, 0 byte dữ liệu bị rò rỉ."
            )
        elif hres["attack_blocked"]:
            st.success(
                f"**PHÁT HIỆN CAN THIỆP BẢN MÃ (`AES-256-GCM InvalidTag`)** — Kẻ tấn công không có khóa phiên nên "
                f"sửa trực tiếp bản mã ({hres['tampered_byte_info']}); Server hủy gói tin ngay khi kiểm tra thẻ xác thực."
            )
        else:
            st.success(
                f"**PHIÊN TRUYỀN TIN AN TOÀN** — `{hres['kem_name']}` + AES-256-GCM bảo vệ bí mật dữ liệu"
                + (
                    f" và `{hres['dsa_name']}` xác thực đúng danh tính Server (`{hres['server_dsa_pk_fp']}`)."
                    if hres["enable_mldsa"]
                    else " (nghe lén thụ động không giải mã được, nhưng kênh vẫn dễ tổn thương nếu có MITM tráo khóa)."
                )
            )

        # 3-Pillar CIA Assessment Cards
        conf_ok = not hres["confidentiality_leaked"]
        integ_ok = not hres["compromised"]
        auth_ok = bool(hres["enable_mldsa"])

        conf_color = C_GREEN if conf_ok else C_RED
        conf_badge = "ĐẠT" if conf_ok else "LỘ BẢN RÕ"
        conf_desc = (
            "Không có dữ liệu đi ra mạng do ngắt từ bước bắt tay."
            if hres["handshake_aborted"]
            else f"Mã hóa đầu-cuối bởi {hres['kem_name']} + AES-256-GCM."
            if conf_ok
            else "MITM giải mã được bản rõ bằng khóa giả (tráo pk_KEM)."
            if hres["compromised"]
            else "Gửi bản rõ không mã hóa vì tắt ML-KEM + AES."
        )

        integ_color = C_GREEN if integ_ok else C_RED
        integ_badge = "ĐẠT" if integ_ok else "BỊ GIẢ MẠO"
        integ_desc = (
            "Server tiếp nhận nội dung giả do MITM mã hóa lại."
            if hres["compromised"]
            else f"Phát hiện & chặn can thiệp bởi {hres['blocked_by']}."
            if hres["attack_blocked"]
            else "Dữ liệu đến Server khớp 100% với bản gốc."
        )

        auth_color = C_GREEN if auth_ok else (C_RED if hres["compromised"] else C_AMBER)
        auth_badge = "ĐẠT" if auth_ok else "KHÔNG XÁC THỰC"
        auth_desc = (
            f"Client xác minh danh tính Server bằng {hres['dsa_name']}."
            if auth_ok and hres["enable_mlkem"]
            else f"Server xác minh chữ ký nguồn gửi bằng {hres['dsa_name']}."
            if auth_ok
            else "Tắt ML-DSA: Client không thể kiểm chứng chủ sở hữu pk_KEM."
        )

        cia_cols = st.columns(3)
        for col, title, badge, desc, color in [
            (cia_cols[0], "Tính bí mật (Confidentiality)", conf_badge, conf_desc, conf_color),
            (cia_cols[1], "Tính toàn vẹn (Integrity)", integ_badge, integ_desc, integ_color),
            (cia_cols[2], "Xác thực danh tính (Authentication)", auth_badge, auth_desc, auth_color),
        ]:
            col.markdown(
                f'<div style="background:#0F172A;border:1px solid {color};border-left:4px solid {color};'
                f'border-radius:8px;padding:10px 12px;margin:4px 0 12px 0;">'
                f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">'
                f'<span style="font-size:12px;font-weight:600;color:#CBD5E1;">{title}</span>'
                f'<span style="font-size:11px;font-weight:700;color:{color};">{badge}</span></div>'
                f'<div style="font-size:12px;color:#94A3B8;line-height:1.4;">{desc}</div></div>',
                unsafe_allow_html=True,
            )

        # ----------------------------------------------------------------------
        # REALISTIC 3-NODE VIEW: CLIENT -> WIRE / MITM CAPTURE -> SERVER
        # ----------------------------------------------------------------------
        c_cli, c_mal, c_srv = st.columns(3)
        with c_cli:
            st.markdown("**1. Client (Người gửi)**")
            st.code(hres["original_payload_text"], language=hres["lang"])
            if hres["handshake_aborted"]:
                cli_meta = [
                    f"Server DSA FP (tin cậy): {hres['server_dsa_pk_fp']}",
                    f"pk_KEM nhận từ mạng   : {hres['wire_kem_pk_fp']}",
                    f"ML-DSA Verify         : THẤT BẠI ({tm['dsa_verify_ms']:.3f} ms)",
                    "Hành động             : Ngắt phiên, không gửi dữ liệu",
                ]
            elif not hres["enable_mlkem"]:
                cli_meta = [
                    f"Ký bởi {hres['dsa_name']} FP : {hres['server_dsa_pk_fp']}",
                    f"Chữ ký đính kèm       : {hres['wire_sig_len']:,} B",
                    "Mã hóa ML-KEM + AES   : TẮT (gửi bản rõ)",
                ]
            else:
                pk_warn = " (KHÓA GIẢ!)" if hres["wire_kem_pk_fp"] != hres["server_kem_pk_fp"] else " (Khớp Server)"
                verify_str = (
                    f"HỢP LỆ ({tm['dsa_verify_ms']:.3f} ms)" if hres["enable_mldsa"] else "BỎ QUA (Tắt ML-DSA)"
                )
                cli_meta = [
                    f"pk_KEM dùng đóng gói  : {hres['wire_kem_pk_fp']}{pk_warn}",
                    f"ML-DSA Verify         : {verify_str}",
                    f"Khóa AES-256 (Client) : {hres['client_ss_hex'][:20]}...",
                ]
            st.code("\n".join(cli_meta), language="text")

        with c_mal:
            st.markdown("**2. Kênh mạng & MITM (Wire Capture)**")
            if not hres["enable_mlkem"]:
                st.code(hres["mallory_decrypted"].decode("utf-8", errors="replace"), language=hres["lang"])
                wire_lines = [
                    f"[NGHE LÉN] Đọc được {len(hres['mallory_decrypted'])} B bản rõ trực tiếp trên dây mạng.",
                    f"Chữ ký trên mạng: {hres['wire_sig_hex'][:32]}... ({hres['wire_sig_len']:,} B)",
                ]
                if hres["attack_mode"] == "mitm_payload":
                    wire_lines.append("[TẤN CÔNG] Đã sửa nội dung bản rõ nhưng giữ chữ ký cũ.")
                elif hres["attack_mode"] == "forged_dsa_key":
                    wire_lines.append(f"[TẤN CÔNG] Sửa bản rõ & ký giả bằng khóa FP={hres['wire_dsa_pk_fp']}.")
                elif hres["attack_mode"] == "sig_bitflip" and hres["flipped_info"]:
                    wire_lines.append(f"[TẤN CÔNG] Đảo 1 bit chữ ký tại {hres['flipped_info']['label']}.")
                st.code("\n".join(wire_lines), language="text")
            elif hres["compromised"]:
                st.code(hres["mallory_decrypted"].decode("utf-8", errors="replace"), language=hres["lang"])
                wire_lines = [
                    f"[TRÁO KHÓA] Server pk_KEM ({hres['server_kem_pk_fp']}) -> MITM ({hres['wire_kem_pk_fp']})",
                    f"[PHIÊN 1: Client <-> MITM] AES: {hres['mallory_ss_hex'][:20]}... (Giải mã bản rõ)",
                    f"[PHIÊN 2: MITM <-> Server] AES: {hres['mallory_to_server_ss_hex'][:20]}... (Tiêm gói giả)",
                ]
                st.code("\n".join(wire_lines), language="text")
            elif hres["handshake_aborted"]:
                abort_lines = [
                    "[BẮT TAY BỊ HỦY — 0 BYTE DỮ LIỆU ỨNG DỤNG TRÊN MẠNG]",
                    "",
                    f"ServerHello pk_KEM gốc  : {hres['server_kem_pk_fp']}",
                    f"ServerHello pk_KEM mạng : {hres['wire_kem_pk_fp']}",
                ]
                if hres["attack_mode"] == "forged_dsa_key":
                    abort_lines.append(f"Chữ ký giả dùng khóa FP : {hres['wire_dsa_pk_fp']} != {hres['server_dsa_pk_fp']}")
                elif hres["attack_mode"] == "sig_bitflip" and hres["flipped_info"]:
                    abort_lines.append(f"Chữ ký bị đảo 1 bit tại : {hres['flipped_info']['label']}")
                abort_lines.append("-> Client từ chối trước khi chạy ML-KEM Encapsulate.")
                st.code("\n".join(abort_lines), language="text")
                st.code(
                    f"Chữ ký ServerHello (32B đầu): {hres['wire_sig_hex'][:32]}...\n"
                    f"Dữ liệu bản rõ thu được     : 0 bytes",
                    language="text",
                )
            else:
                ct_preview = hres["wire_aes_ct_hex"] or ""
                wire_pkt = [
                    "[GÓI TIN MÃ HÓA BẮT ĐƯỢC TRÊN MẠNG — KHÔNG ĐỌC ĐƯỢC BẢN RÕ]",
                    f"KEM CT ({wm['ct_kem_bytes']:,} B)  : {hres['wire_kem_ct_hex'][:28]}...",
                    f"AES Nonce (12 B) : {hres['wire_aes_nonce_hex']}",
                    f"Ciphertext ({len(ct_preview)//2} B): {ct_preview[:36]}...",
                    f"GCM Tag (16 B)   : {hres['wire_aes_tag_hex']}",
                ]
                if hres["tampered_byte_info"]:
                    wire_pkt.append(f"[CAN THIỆP MITM] : Sửa {hres['tampered_byte_info']} trong bản mã")
                st.code("\n".join(wire_pkt), language="text")
                st.code(
                    f"Khóa phiên Client: Không giải được (thiếu sk_KEM Server)\n"
                    f"Dữ liệu bản rõ thu được: 0 bytes",
                    language="text",
                )

        with c_srv:
            st.markdown("**3. Server (Đích nhận)**")
            if hres["server_received"] is not None:
                st.code(hres["server_received"].decode("utf-8", errors="replace"), language=hres["lang"])
                if hres["compromised"]:
                    srv_meta = [
                        f"Khóa AES-256 (Server) : {hres['server_ss_hex'][:20]}...",
                        "Đối chiếu khóa Client : KHÁC NHAU (qua Proxy MITM!)",
                        "Trạng thái            : CHẤP NHẬN DỮ LIỆU GIẢ MẠO",
                    ]
                elif not hres["enable_mlkem"]:
                    srv_meta = [
                        f"ML-DSA Verify         : HỢP LỆ ({tm['dsa_verify_ms']:.3f} ms)",
                        "Trạng thái            : Nhận đúng dữ liệu (nhưng đã lộ bản rõ)",
                    ]
                else:
                    srv_meta = [
                        f"Khóa AES-256 (Server) : {hres['server_ss_hex'][:20]}...",
                        "Đối chiếu khóa Client : TRÙNG KHỚP 100%",
                        "AES-256-GCM Tag       : HỢP LỆ — Dữ liệu nguyên vẹn",
                    ]
                st.code("\n".join(srv_meta), language="text")
            else:
                if hres["handshake_aborted"]:
                    reject_box = "[KHÔNG NHẬN ĐƯỢC DỮ LIỆU]\nClient đã ngắt kết nối ngay tại bước xác minh ML-DSA."
                    srv_meta = [
                        f"Server pk_KEM gốc     : {hres['server_kem_pk_fp']}",
                        "Trạng thái            : Chặn tấn công trước khi trao khóa",
                    ]
                elif not hres["enable_mlkem"]:
                    reject_box = "[TỪ CHỐI GÓI TIN — InvalidSignature]\nServer hủy gói tin vì chữ ký ML-DSA không khớp nội dung."
                    srv_meta = [
                        f"ML-DSA Verify         : THẤT BẠI ({tm['dsa_verify_ms']:.3f} ms)",
                        "Trạng thái            : Bảo vệ toàn vẹn (nhưng bản rõ đã lộ)",
                    ]
                else:
                    reject_box = "[TỪ CHỐI GÓI TIN — AES-256-GCM InvalidTag]\nServer hủy gói tin vì thẻ xác thực bản mã không hợp lệ."
                    srv_meta = [
                        f"Khóa AES-256 (Server) : {hres['server_ss_hex'][:20]}...",
                        f"Lỗi phát hiện         : {hres['tampered_byte_info']} làm hỏng GCM Tag",
                    ]
                st.code(reject_box, language="text")
                st.code("\n".join(srv_meta), language="text")

        # ----------------------------------------------------------------------
        # COMPACT HANDSHAKE METRICS & WIRE TRACE
        # ----------------------------------------------------------------------
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Tải ML-KEM (PK + CT)", f"{wm['pk_kem_bytes'] + wm['ct_kem_bytes']:,} B" if hres["enable_mlkem"] else "Tắt")
        m2.metric("Tải ML-DSA (PK + Sig)", f"{wm['pk_dsa_bytes'] + wm['sig_dsa_bytes']:,} B" if hres["enable_mldsa"] else "Tắt")
        m3.metric("Tổng tải bắt tay", f"{wm['total_handshake_bytes']:,} B")
        m4.metric("Thời gian Verify ML-DSA", f"{tm['dsa_verify_ms']:.3f} ms" if hres["enable_mldsa"] else "Tắt")

        with st.expander("Nhật ký giao thức (TLS 1.3 PQC Wire Trace)"):
            trace_header = [
                f"Server Transcript SHA-256: {hres['transcript_sha256_server']}...",
                f"Client Transcript SHA-256: {hres['transcript_sha256_client']}..."
                + (" (SAI LỆCH)" if hres["transcript_sha256_server"] != hres["transcript_sha256_client"] else " (KHỚP)"),
                "-" * 72,
            ]
            st.code("\n".join(trace_header + hres["timeline"]), language="shell")

    # --------------------------------------------------------------------------
    # SUB-TAB 2B: MODULE-LATTICE WHITE-BOX & REJECTION SAMPLING (TEMPORARILY OFF)
    # --------------------------------------------------------------------------
    if SHOW_TAB_2B and sub_tab_wb is not None:
        with sub_tab_wb:
            _render_flow_cards([
                (C_BLUE, "BƯỚC 1 · MẶT NẠ NGẪU NHIÊN", "ExpandMask (SHAKE-256)",
                 "Sinh vector mặt nạ ngẫu nhiên <b>y</b> cho vòng <code>kappa</code> và tính cam kết <code>w = A·y</code>.",
                 "Mỗi lần thử tạo một lớp che <b>y</b> mới để giấu khóa bí mật."),
                (C_CYAN, "BƯỚC 2 · TẠO THỬ THÁCH", "SampleInBall",
                 "Băm nội dung thông điệp cùng phần cao của <code>w</code> ra đa thức thử thách <b>c</b>.",
                 "Thu được đa thức thưa <b>c</b> chỉ gồm các hệ số <code>-1, 0, 1</code>."),
                (C_BLUE, "BƯỚC 3 · TÍNH PHẢN HỒI", "Module-Lattice (q = 8,380,417)",
                 "Trộn mặt nạ với khóa bí mật <b>s₁</b> qua công thức <code>z = y + c·s₁</code>.",
                 "Tạo ứng viên chữ ký <b>z</b> gắn chặt khóa bí mật với thông điệp."),
                (C_AMBER, "BƯỚC 4 · CỔNG LỌC ABORT", "Rejection Sampling",
                 "Kiểm tra biên <code>||z||_∞ &lt; γ₁ - β</code> và <code>||r₀||_∞ &lt; γ₂ - β</code> để không rò rỉ <b>s₁</b>.",
                 "Nếu chạm biên: <b>ABORT</b> quay lại Bước 1; nếu lọt: <b>ACCEPT</b> xuất chữ ký."),
            ])
            st.caption(
                "Điểm khác biệt gốc với ML-KEM: `ML-KEM` chạy thẳng 1 lượt không cần Bước 4; "
                "`ML-DSA` bắt buộc lặp Bước 4 (trung bình ~4–5 vòng) để giấu khóa bí mật $s_1$."
            )

            if not HAS_DILITHIUM_PY:
                st.error("Chưa cài thư viện `dilithium-py`. Vui lòng chạy `pip install dilithium-py`.")
            else:
                st.markdown("##### Phần 1. Phân tích 1 lần Ký & Xác minh FIPS 204 (`dilithium_py` + OpenSSL 3.5)")
                col_wb1, col_wb2, col_wb3 = st.columns([1.8, 1.5, 1.1])
                with col_wb1:
                    wb_msg = st.text_input(
                        "Thông điệp M cần ký",
                        value="Post Quantum Crypto",
                        key="wb_msg_input",
                    )
                with col_wb2:
                    tamper_choices = {
                        "Không can thiệp (hợp lệ 100%)": "none",
                        "Đẩy z vượt biên γ₁ - β (chặn tại bước Norm)": "z_bound",
                        "Lật 1 bit Challenge c̃ (sai đẳng thức lưới)": "c_tilde",
                        "Sửa 1 bit thông điệp M": "message",
                        "Lật 1 bit Hint h (lỗi giải nén Hint)": "h_hint",
                    }
                    wb_tamper_target = tamper_choices[st.selectbox("Kiểm thử can thiệp toán học", list(tamper_choices.keys()))]
                with col_wb3:
                    st.write("")
                    run_wb = st.button(f"Phân tích {mod_info['name']}", type="primary", width="stretch")

                if run_wb or st.session_state["whitebox_result"] is None:
                    st.session_state["whitebox_result"] = trace_mldsa_whitebox(
                        dsa_name=mod_info["name"],
                        message_bytes=wb_msg.encode("utf-8"),
                        tamper_target=wb_tamper_target,
                    )

                wb = st.session_state["whitebox_result"]
                p = wb["params"]
                w1, w2, w3, w4 = st.columns(4)
                w1.metric("Ma trận lưới A", f"{p['k']} x {p['l']}")
                w2.metric("Số vòng lặp kappa", f"{wb['total_attempts']} lượt ({wb['aborts']} ABORT)")
                w3.metric("Ngưỡng an toàn |z|", f"< {p['z_bound']:,}")
                w4.metric("Đối chiếu OpenSSL 3.5", "VALID" if wb["openssl_interop_ok"] else "MISMATCH")

                badges = []
                for row in wb["attempt_logs"]:
                    is_acc = row["Kết quả"].startswith("ACCEPT")
                    bg = "rgba(16,185,129,0.16)" if is_acc else "rgba(239,68,68,0.14)"
                    bd = C_GREEN if is_acc else C_RED
                    lbl = "ACCEPT" if is_acc else f"ABORT ({row['Kết quả'].split('(')[1].split('=')[0].strip()})"
                    badges.append(
                        f'<span style="display:inline-block;margin:3px 6px 3px 0;padding:3px 10px;'
                        f'border-radius:4px;background:{bg};border:1px solid {bd};font-size:12px;color:#F8FAFC;">'
                        f'Vòng {row["Lần thử"]} (κ={row["kappa"]}): <b>{lbl}</b></span>'
                    )
                st.markdown(f'<div style="margin:6px 0 12px 0;">{"".join(badges)}</div>', unsafe_allow_html=True)

                if wb["verify_valid"]:
                    st.success(f"**VERIFY HỢP LỆ** ({wb['verify_ms']:.1f} ms) — *{wb['tamper_note']}*")
                else:
                    st.error(f"**VERIFY TỪ CHỐI tại `{wb['fail_stage']}`** ({wb['verify_ms']:.1f} ms) — *{wb['tamper_note']}*")
                st.dataframe(wb["verify_steps"], width="stretch", hide_index=True)

                with st.expander("Chi tiết từng vòng kappa & mẫu hệ số đa thức thật (s₁, y, c, z)"):
                    st.dataframe(wb["attempt_logs"], width="stretch", hide_index=True)
                    samp = wb["accepted_sample"]
                    st.markdown(
                        f"- **$s_1[0]$ (bí mật, biên $\\pm{p['eta']}$):** `{samp['s1_poly0']}`\n"
                        f"- **$y[0]$ (mặt nạ ngẫu nhiên):** `{samp['y_poly0']}`\n"
                        f"- **$c$ (thử thách thưa, $\\tau={p['tau']}$):** `{samp['c_poly']}`\n"
                        f"- **$z[0] = (y + c\\cdot s_1)[0]$ (chữ ký):** `{samp['z_poly0']}`"
                    )

                st.divider()
                st.markdown("##### Phần 2. Thí nghiệm Bật vs Tắt Rejection Sampling")
                col_rs1, col_rs2 = st.columns([1.4, 2])
                with col_rs1:
                    rs_samples = st.slider(
                        "Số lượng chữ ký thí nghiệm thật",
                        min_value=20,
                        max_value=80,
                        value=40,
                        step=10,
                        key="rs_samples_slider",
                    )
                with col_rs2:
                    st.write("")
                    run_rs = st.button(
                        f"Chạy thí nghiệm Rejection Sampling ({mod_info['name']})",
                        type="primary",
                        width="stretch",
                    )

                if run_rs:
                    with st.spinner(f"Đang ký thật {rs_samples} thông điệp trên {mod_info['name']}..."):
                        st.session_state["rs_exp_result"] = experiment_rejection_sampling_leak(
                            dsa_name=mod_info["name"],
                            num_samples=rs_samples,
                        )

                rse = st.session_state.get("rs_exp_result")
                if rse:
                    rm1, rm2, rm3, rm4 = st.columns(4)
                    rm1.metric("Vòng lặp TB (ML-DSA)", f"{rse['avg_attempts']:.2f} lượt")
                    rm2.metric("Tràn biên (BẬT FIPS 204)", f"{rse['safe_overflow_count']}")
                    rm3.metric("Tràn biên (TẮT Rejection)", f"{rse['unsafe_overflow_count']} hệ số")
                    rm4.metric("Trùng dấu s₁ vùng biên", f"{rse['boundary_sign_match_pct']:.1f}%")

                    col_rsc1, col_rsc2 = st.columns(2)
                    with col_rsc1:
                        zb, g1, beta = rse["z_bound"], rse["gamma_1"], rse["beta"]
                        zoom_min = zb - 4 * beta
                        safe_tail = [abs(v) for v in rse["z_safe_coeffs"] if abs(v) >= zoom_min]
                        unsafe_tail = [abs(v) for v in rse["z_unsafe_coeffs"] if abs(v) >= zoom_min]

                        fig_rs1, ax_rs1 = plt.subplots(figsize=(6.4, 3.8))
                        bins = np.linspace(zoom_min, g1 + beta, 26)
                        ax_rs1.hist(unsafe_tail, bins=bins, alpha=0.65, color=C_RED, label="TẮT Rejection (tràn biên, lộ s₁)")
                        ax_rs1.hist(safe_tail, bins=bins, alpha=0.78, color=C_GREEN, label="BẬT FIPS 204 (cắt tại γ₁-β)")
                        ax_rs1.axvline(zb, color="#E2E8F0", linestyle="--", linewidth=1.4, label=f"Ngưỡng γ₁ - β = {zb:,}")
                        ax_rs1.axvline(g1, color=C_AMBER, linestyle=":", linewidth=1.4, label=f"Ngưỡng γ₁ = {g1:,}")
                        ax_rs1.set_xlabel("Trị tuyệt đối hệ số |z| vùng sát biên")
                        ax_rs1.set_ylabel("Số lượng hệ số (z[0])")
                        ax_rs1.set_title(f"Phân phối vùng biên |z| ({rse['dsa_name']}, N={rse['num_samples']})", fontsize=10, fontweight="bold")
                        ax_rs1.legend(fontsize=7.5, loc="upper right")
                        _style_dark_fig(fig_rs1, ax_rs1)
                        fig_rs1.tight_layout()
                        st.pyplot(fig_rs1)
                        plt.close(fig_rs1)

                    with col_rsc2:
                        fig_rs2, ax_rs2 = plt.subplots(figsize=(6.4, 3.8))
                        max_a = max(rse["attempts_list"])
                        att_bins = np.arange(1, max_a + 2) - 0.5
                        ax_rs2.hist(rse["attempts_list"], bins=att_bins, color=C_BLUE, edgecolor="#0F172A", alpha=0.88, label="ML-DSA (Phân phối hình học)")
                        ax_rs2.axvline(1, color=C_GREEN, linestyle="--", linewidth=1.8, label="ML-KEM (Luôn đúng 1 lượt)")
                        ax_rs2.axvline(rse["avg_attempts"], color=C_AMBER, linestyle="-.", linewidth=1.6, label=f"TB ML-DSA = {rse['avg_attempts']:.2f}")
                        ax_rs2.set_xlabel("Số vòng thử kappa để sinh 1 chữ ký")
                        ax_rs2.set_ylabel("Số chữ ký")
                        ax_rs2.set_title("Số vòng lặp sinh chữ ký: ML-DSA vs ML-KEM", fontsize=10, fontweight="bold")
                        ax_rs2.legend(fontsize=8, loc="upper right")
                        _style_dark_fig(fig_rs2, ax_rs2)
                        fig_rs2.tight_layout()
                        st.pyplot(fig_rs2)
                        plt.close(fig_rs2)

                    ab = rse["abort_reasons"]
                    st.info(
                        f"**Tóm tắt ({rse['dsa_name']}):** Số lần ABORT theo nguyên nhân — `||z||`: **{ab['z_bound']}**, "
                        f"`||r0||`: **{ab['r0_bound']}**, `||c·t0||`: **{ab['ct0_bound']}**, `hint`: **{ab['hint_bound']}**. "
                        "Tắt Rejection Sampling khiến hệ số tràn biên $\\gamma_1 - \\beta$ làm rò rỉ dấu khóa bí mật $s_1$."
                    )

# ==============================================================================
# TAB 3: CPU MICRO-BENCHMARK (CLASSICAL SIGNATURES vs ML-DSA)
# ==============================================================================
with tab3:
    st.markdown("#### Đo đạc hiệu năng CPU thực tế: Chữ ký số Cổ điển vs ML-DSA")
    cpu_cores = os.cpu_count() or 4
    st.caption(f"Môi trường: x86_64 ({cpu_cores} logical cores) · Python {sys.version.split()[0]} · OpenSSL Native (kèm 1 vòng warm-up).")

    col_bench_run, col_bench_cfg, col_bench_stat = st.columns([1, 1, 1])
    with col_bench_run:
        runs_count = st.slider("Số vòng lặp (lấy Median)", min_value=10, max_value=100, value=30, step=10)
    with col_bench_cfg:
        chart_mode = st.radio("Biểu đồ thứ 2", ["Thông lượng CPU (ops/s)", "Kích thước khóa & chữ ký (Bytes)"], index=0)
    with col_bench_stat:
        st.write("")
        start_bench = st.button("Chạy đo hiệu năng CPU", type="primary", width="stretch")

    log_container = st.empty()
    progress_bar = st.empty()

    if start_bench:
        st.session_state["bench_run_count"] += 1
        run_id = st.session_state["bench_run_count"]
        now_str = datetime.datetime.now().strftime("%H:%M:%S (%d/%m/%Y)")
        st.session_state["bench_timestamp"] = now_str

        bench_msg = b"Benchmark Network Security NIST FIPS 204"
        bench_targets = [
            ("RSA-2048", lambda: (lambda k: (k, k.public_key()))(rsa.generate_private_key(65537, 2048)),
             lambda k, m: k.sign(m, padding.PKCS1v15(), hashes.SHA256()),
             lambda p, s, m: p.verify(s, m, padding.PKCS1v15(), hashes.SHA256()), 294, 256, max(5, runs_count // 3)),
            ("RSA-3072", lambda: (lambda k: (k, k.public_key()))(rsa.generate_private_key(65537, 3072)),
             lambda k, m: k.sign(m, padding.PKCS1v15(), hashes.SHA256()),
             lambda p, s, m: p.verify(s, m, padding.PKCS1v15(), hashes.SHA256()), 422, 384, max(3, runs_count // 6)),
            ("ECDSA P-256", lambda: (lambda k: (k, k.public_key()))(ec.generate_private_key(ec.SECP256R1())),
             lambda k, m: k.sign(m, ec.ECDSA(hashes.SHA256())),
             lambda p, s, m: p.verify(s, m, ec.ECDSA(hashes.SHA256())), 91, 71, runs_count),
            ("Ed25519", lambda: (lambda k: (k, k.public_key()))(ed25519.Ed25519PrivateKey.generate()),
             lambda k, m: k.sign(m), lambda p, s, m: p.verify(s, m), 44, 64, runs_count),
            ("ML-DSA-44", lambda: (lambda k: (k, k.public_key()))(mldsa.MLDSA44PrivateKey.generate()),
             lambda k, m: k.sign(m), lambda p, s, m: p.verify(s, m), 1334, 2420, runs_count),
            ("ML-DSA-65", lambda: (lambda k: (k, k.public_key()))(mldsa.MLDSA65PrivateKey.generate()),
             lambda k, m: k.sign(m), lambda p, s, m: p.verify(s, m), 1974, 3309, runs_count),
            ("ML-DSA-87", lambda: (lambda k: (k, k.public_key()))(mldsa.MLDSA87PrivateKey.generate()),
             lambda k, m: k.sign(m), lambda p, s, m: p.verify(s, m), 2614, 4627, runs_count),
        ]

        logs = [
            f"[{datetime.datetime.now().strftime('%H:%M:%S')}] BENCHMARK RUN #{run_id}",
            f"[*] Cau hinh: {runs_count} vong lap lay Median (+1 warm-up OpenSSL) | Payload: {len(bench_msg)} B",
        ]
        log_container.code("\n".join(logs), language="shell")

        bench_out = {}
        p_bar = progress_bar.progress(0)

        for idx, (name, kg_f, sg_f, vf_f, pk_s, sig_s, actual_runs) in enumerate(bench_targets):
            w_priv, w_pub = kg_f()
            w_out = sg_f(w_priv, bench_msg)
            vf_f(w_pub, w_out, bench_msg)

            kg_l, sg_l, vf_l = [], [], []
            for _ in range(actual_runs):
                t0 = time.perf_counter(); priv, pub = kg_f(); kg_l.append((time.perf_counter() - t0) * 1000)
                t0 = time.perf_counter(); s = sg_f(priv, bench_msg); sg_l.append((time.perf_counter() - t0) * 1000)
                t0 = time.perf_counter(); vf_f(pub, s, bench_msg); vf_l.append((time.perf_counter() - t0) * 1000)

            med_kg = statistics.median(kg_l)
            med_sg = statistics.median(sg_l)
            med_vf = statistics.median(vf_l)
            sg_ops = 1000.0 / med_sg if med_sg > 0 else 0
            vf_ops = 1000.0 / med_vf if med_vf > 0 else 0

            bench_out[name] = {
                "kg_ms": med_kg, "sg_ms": med_sg, "vf_ms": med_vf,
                "sg_ops": sg_ops, "vf_ops": vf_ops, "pk_bytes": pk_s, "sig_bytes": sig_s,
            }

            logs.append(
                f"[{datetime.datetime.now().strftime('%H:%M:%S')}] [{idx+1}/{len(bench_targets)}] {name:12s} ({actual_runs:2d} runs) "
                f"-> KeyGen: {med_kg:7.3f}ms | Sign: {med_sg:6.3f}ms | Verify: {med_vf:6.3f}ms ({sg_ops:7.0f} ops/s)"
            )
            log_container.code("\n".join(logs), language="shell")
            p_bar.progress((idx + 1) / len(bench_targets))

        logs.append(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] HOAN THANH DOT DO #{run_id}.")
        log_container.code("\n".join(logs), language="shell")
        progress_bar.empty()
        st.session_state["bench_logs"] = logs
        st.session_state["bench_results"] = bench_out

    elif st.session_state.get("bench_logs"):
        with st.expander(f"Nhật ký thực nghiệm — Đợt đo #{st.session_state.get('bench_run_count', 1)}"):
            st.code("\n".join(st.session_state["bench_logs"]), language="shell")

    if st.session_state["bench_results"]:
        b = st.session_state["bench_results"]
        run_id = st.session_state.get("bench_run_count", 1)
        ts = st.session_state.get("bench_timestamp", "Vừa xong")

        st.markdown(f"##### Kết quả đợt đo #{run_id} — `{ts}`")
        bench_rows = [
            {
                "Thuật toán": name,
                "KeyGen": f"{d['kg_ms']:.3f} ms",
                "Sign": f"{d['sg_ms']:.3f} ms",
                "Verify": f"{d['vf_ms']:.3f} ms",
                "Sign (ops/s)": f"{int(d['sg_ops']):,}",
                "Verify (ops/s)": f"{int(d['vf_ops']):,}",
                "Public Key (DER)": f"{d['pk_bytes']:,} B",
                "Signature": f"{d['sig_bytes']:,} B",
            }
            for name, d in b.items()
        ]
        st.dataframe(bench_rows, width="stretch", hide_index=True)

        col_g1, col_g2 = st.columns(2)
        names = list(b.keys())
        x = np.arange(len(names))
        w = 0.26

        with col_g1:
            fig1, ax1 = plt.subplots(figsize=(6.5, 4.1))
            ax1.bar(x - w, [b[n]["kg_ms"] for n in names], w, label="KeyGen", color=C_CYAN)
            ax1.bar(x, [b[n]["sg_ms"] for n in names], w, label="Sign", color=C_AMBER)
            ax1.bar(x + w, [b[n]["vf_ms"] for n in names], w, label="Verify", color=C_GREEN)
            ax1.set_yscale("log")
            ax1.set_ylabel("Thời gian CPU (ms — thang Log)")
            ax1.set_title(f"Độ trễ CPU: Chữ ký số Cổ điển vs ML-DSA (#{run_id})", fontsize=10, fontweight="bold")
            ax1.set_xticks(x)
            ax1.set_xticklabels(names, rotation=30, ha="right", fontsize=8)
            ax1.legend(fontsize=8, loc="upper right")
            _style_dark_fig(fig1, ax1)
            fig1.tight_layout()
            st.pyplot(fig1)
            plt.close(fig1)

        with col_g2:
            fig2, ax2 = plt.subplots(figsize=(6.5, 4.1))
            if chart_mode == "Thông lượng CPU (ops/s)":
                ax2.bar(x - 0.16, [b[n]["sg_ops"] for n in names], 0.32, label="Sign (ops/s)", color=C_BLUE)
                ax2.bar(x + 0.16, [b[n]["vf_ops"] for n in names], 0.32, label="Verify (ops/s)", color=C_TEAL)
                ax2.set_ylabel("Thông lượng (ops/giây — thang Log)")
                ax2.set_title(f"Thông lượng xử lý CPU (#{run_id})", fontsize=10, fontweight="bold")
                ax2.legend(fontsize=8, loc="upper right")
            else:
                ax2.bar(x - 0.18, [b[n]["pk_bytes"] for n in names], 0.36, label="Public Key (DER)", color=C_BLUE)
                ax2.bar(x + 0.18, [b[n]["sig_bytes"] for n in names], 0.36, label="Signature", color=C_RED)
                ax2.set_ylabel("Kích thước (Bytes — thang Log)")
                ax2.set_title("Kích thước Khóa & Chữ ký (Chuẩn NIST)", fontsize=10, fontweight="bold")
                ax2.legend(fontsize=8, loc="upper left")
            ax2.set_yscale("log")
            ax2.set_xticks(x)
            ax2.set_xticklabels(names, rotation=30, ha="right", fontsize=8)
            _style_dark_fig(fig2, ax2)
            fig2.tight_layout()
            st.pyplot(fig2)
            plt.close(fig2)

        rsa_kg = b.get("RSA-2048", {}).get("kg_ms", 40.0)
        mldsa_kg = b.get("ML-DSA-65", {}).get("kg_ms", 0.4)
        ratio_rsa = rsa_kg / mldsa_kg if mldsa_kg > 0 else 0
        mldsa_sg = b.get("ML-DSA-65", {}).get("sg_ms", 0.5)
        mldsa_vf = b.get("ML-DSA-65", {}).get("vf_ms", 0.2)
        rsa_sg = b.get("RSA-2048", {}).get("sg_ms", 1.0)
        st.info(
            f"**Nhận xét thực nghiệm (Đợt #{run_id}):**\n"
            f"- **ML-DSA-65 vs RSA-2048:** KeyGen ML-DSA-65 nhanh hơn **{ratio_rsa:.1f} lần** ({rsa_kg:.2f} ms vs {mldsa_kg:.3f} ms); "
            f"tốc độ ký ({mldsa_sg:.3f} ms vs {rsa_sg:.3f} ms) ở cùng ngưỡng mili-giây.\n"
            f"- **Xác minh (Verify) ML-DSA-65:** Đạt **{mldsa_vf:.3f} ms** (~**{int(1000.0 / mldsa_vf) if mldsa_vf > 0 else 0:,} ops/s** trên 1 nhân), "
            "cho thấy chi phí xử lý CPU ở mức thấp, trong khi kích thước khóa và chữ ký (3,309 B) mới là yếu tố đánh đổi chính."
        )

        col_exp1, col_exp2 = st.columns(2)
        with col_exp1:
            with st.expander("Sao chép bảng Markdown cho báo cáo Chapter 3"):
                md_table = "| Thuật toán | KeyGen | Sign | Verify | Sign (ops/s) | Verify (ops/s) |\n"
                md_table += "|:---|:---:|:---:|:---:|:---:|:---:|\n"
                for r in bench_rows:
                    md_table += f"| **{r['Thuật toán']}** | {r['KeyGen']} | {r['Sign']} | {r['Verify']} | {r['Sign (ops/s)']} | {r['Verify (ops/s)']} |\n"
                st.code(md_table, language="markdown")

        with col_exp2:
            csv_buf = io.StringIO()
            csv_buf.write("Algorithm,KeyGen_ms,Sign_ms,Verify_ms,Sign_ops_sec,Verify_ops_sec,PublicKey_DER_bytes,Signature_bytes\n")
            for name, d in b.items():
                csv_buf.write(f"{name},{d['kg_ms']:.4f},{d['sg_ms']:.4f},{d['vf_ms']:.4f},{d['sg_ops']:.2f},{d['vf_ops']:.2f},{d['pk_bytes']},{d['sig_bytes']}\n")
            st.download_button(
                label=f"Tải tệp CSV kết quả đợt #{run_id}",
                data=csv_buf.getvalue(),
                file_name=f"benchmark_results_run_{run_id}.csv",
                mime="text/csv",
                width="stretch",
            )
    else:
        st.caption("Bấm **Chạy đo hiệu năng CPU** để đo trực tiếp trên máy hiện tại.")

# ==============================================================================
# TAB 4: 3-TIER X.509 PKI CHAIN & TLS 1.3 NETWORK IMPACT
# ==============================================================================
with tab4:
    st.markdown("#### Chuỗi chứng chỉ X.509 3 cấp & Tác động bắt tay TLS 1.3")
    st.caption("Mô phỏng PKI 3 cấp: Root CA -> Intermediate CA -> Leaf Server Certificate (RFC 9881) đối chiếu với cửa sổ TCP ban đầu (14.6 KB).")

    if st.button("Dựng chuỗi X.509 & đo kích thước TLS 1.3", type="primary", width="stretch"):
        pki_specs = [
            ("RSA-2048", lambda: rsa.generate_private_key(65537, 2048), hashes.SHA256(), 256),
            ("ECDSA P-256", lambda: ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), 71),
            ("ML-DSA-44", lambda: mldsa.MLDSA44PrivateKey.generate(), None, 2420),
            ("ML-DSA-65", lambda: mldsa.MLDSA65PrivateKey.generate(), None, 3309),
            ("ML-DSA-87", lambda: mldsa.MLDSA87PrivateKey.generate(), None, 4627),
        ]

        pki_out = {}
        now = datetime.datetime.now(datetime.timezone.utc)

        for name, gen_fn, hash_algo, sig_overhead in pki_specs:
            root_k = gen_fn()
            root_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} Root CA")])
            root_cert = (
                x509.CertificateBuilder()
                .subject_name(root_subj).issuer_name(root_subj)
                .public_key(root_k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                .sign(root_k, hash_algo)
            )

            inter_k = gen_fn()
            inter_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} Inter CA")])
            inter_cert = (
                x509.CertificateBuilder()
                .subject_name(inter_subj).issuer_name(root_subj)
                .public_key(inter_k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1825))
                .sign(root_k, hash_algo)
            )

            leaf_k = gen_fn()
            leaf_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server.network-sec.local")])
            leaf_cert = (
                x509.CertificateBuilder()
                .subject_name(leaf_subj).issuer_name(inter_subj)
                .public_key(leaf_k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
                .sign(inter_k, hash_algo)
            )

            def _extract_cert_info(cert_obj: x509.Certificate, der_b: bytes) -> dict[str, Any]:
                return {
                    "subject": cert_obj.subject.rfc4514_string(),
                    "issuer": cert_obj.issuer.rfc4514_string(),
                    "serial_hex": f"0x{cert_obj.serial_number:x}",
                    "not_before": cert_obj.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "not_after": cert_obj.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "sig_oid": cert_obj.signature_algorithm_oid.dotted_string,
                    "sig_name": cert_obj.signature_algorithm_oid._name,
                    "sig_len": len(cert_obj.signature),
                    "sha256_fp": cert_obj.fingerprint(hashes.SHA256()).hex(),
                    "der_len": len(der_b),
                    "der_hex": der_b.hex(),
                    "pem": cert_obj.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                }

            root_der = root_cert.public_bytes(serialization.Encoding.DER)
            inter_der = inter_cert.public_bytes(serialization.Encoding.DER)
            leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)

            chain_sent = len(inter_der) + len(leaf_der)
            tls_auth_bytes = chain_sent + sig_overhead
            pki_out[name] = {
                "root_b": len(root_der),
                "inter_b": len(inter_der),
                "leaf_b": len(leaf_der),
                "chain_b": chain_sent,
                "auth_b": tls_auth_bytes,
                "cwnd_pct": (tls_auth_bytes / 14600.0) * 100.0,
                "mtu_pkts": int(np.ceil(tls_auth_bytes / 1460)),
                "certs": {
                    "Root CA": _extract_cert_info(root_cert, root_der),
                    "Intermediate CA": _extract_cert_info(inter_cert, inter_der),
                    "Leaf Server Cert": _extract_cert_info(leaf_cert, leaf_der),
                },
            }

        st.session_state["pki_results"] = pki_out
        st.success("Hoàn tất dựng chuỗi chứng chỉ X.509 3 cấp.")

    if st.session_state["pki_results"]:
        p = st.session_state["pki_results"]
        pki_table = [
            {
                "Thuật toán": name,
                "Root CA (DER)": f"{d['root_b']:,} B",
                "Inter CA (DER)": f"{d['inter_b']:,} B",
                "Leaf Cert (DER)": f"{d['leaf_b']:,} B",
                "Chuỗi gửi (Inter + Leaf)": f"{d['chain_b']:,} B",
                "Tổng TLS Auth": f"{d['auth_b']:,} B",
                "% initcwnd (14.6 KB)": f"{d['cwnd_pct']:.1f}%",
                "Số gói TCP": f"{d['mtu_pkts']} gói",
            }
            for name, d in p.items()
        ]
        st.dataframe(pki_table, width="stretch", hide_index=True)

        pki_names = list(p.keys())
        auth_vals = [p[n]["auth_b"] for n in pki_names]

        fig_tls, ax_tls = plt.subplots(figsize=(8.2, 3.8))
        colors = [C_GREEN if val <= 14600 else C_RED for val in auth_vals]
        bars = ax_tls.bar(pki_names, auth_vals, color=colors, width=0.48)
        ax_tls.axhline(14600, color=C_AMBER, linestyle="--", linewidth=1.5, label="Initial TCP Window (10 MSS = 14.6 KB)")
        for bar in bars:
            h = bar.get_height()
            ax_tls.annotate(
                f"{h:,} B",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 4),
                textcoords="offset points",
                ha="center",
                fontsize=8.5,
                fontweight="bold",
                color="#F1F5F9",
            )
        ax_tls.set_ylabel("Dữ liệu xác thực TLS 1.3 (Bytes)")
        ax_tls.set_title("Tác động dữ liệu xác thực TLS 1.3 lên cửa sổ TCP khởi tạo", fontsize=10, fontweight="bold")
        ax_tls.legend(loc="upper left", fontsize=8.5)
        _style_dark_fig(fig_tls, ax_tls)
        fig_tls.tight_layout()
        st.pyplot(fig_tls)
        plt.close(fig_tls)

        st.markdown("##### Xem chi tiết Chứng chỉ X.509 thật (Root CA → Intermediate CA → Leaf Server)")
        c_cert1, c_cert2, c_cert3 = st.columns([1.2, 1.3, 1.0])
        with c_cert1:
            default_idx = pki_names.index("ML-DSA-65") if "ML-DSA-65" in pki_names else 0
            sel_cert_algo = st.selectbox("Chọn thuật toán", pki_names, index=default_idx, key="tab4_cert_algo")
        with c_cert2:
            sel_cert_tier = st.selectbox(
                "Chọn cấp chứng chỉ trong chuỗi",
                ["Leaf Server Cert", "Intermediate CA", "Root CA"],
                index=0,
                key="tab4_cert_tier",
            )
        with c_cert3:
            cert_disp_fmt = st.radio("Định dạng hiển thị", ["PEM", "DER Hex"], horizontal=True, key="tab4_cert_fmt")

        if "certs" in p[sel_cert_algo]:
            ci = p[sel_cert_algo]["certs"][sel_cert_tier]
            cert_meta_rows = [
                {"Trường X.509": "Subject (Chủ thể)", "Giá trị thực tế": ci["subject"]},
                {"Trường X.509": "Issuer (Bên cấp phát)", "Giá trị thực tế": ci["issuer"]},
                {"Trường X.509": "Signature Algorithm OID", "Giá trị thực tế": f"{ci['sig_oid']} ({ci['sig_name']})"},
                {"Trường X.509": "Kích thước chữ ký trong Cert", "Giá trị thực tế": f"{ci['sig_len']:,} B"},
                {"Trường X.509": "Tổng kích thước Cert (DER)", "Giá trị thực tế": f"{ci['der_len']:,} B"},
                {"Trường X.509": "Hiệu lực (UTC)", "Giá trị thực tế": f"{ci['not_before']}  →  {ci['not_after']}"},
                {"Trường X.509": "Serial Number", "Giá trị thực tế": ci["serial_hex"]},
                {"Trường X.509": "SHA-256 Fingerprint", "Giá trị thực tế": ci["sha256_fp"]},
            ]
            st.dataframe(cert_meta_rows, width="stretch", hide_index=True)

            cert_body = ci["pem"] if cert_disp_fmt == "PEM" else ci["der_hex"]
            st.text_area(
                f"Chứng chỉ X.509 đầy đủ: {sel_cert_algo} — {sel_cert_tier} ({cert_disp_fmt} · {ci['der_len']:,} B DER)",
                value=cert_body,
                height=190,
                key=f"tab4_cert_view_{sel_cert_algo}_{sel_cert_tier}_{cert_disp_fmt}_{ci['serial_hex'][:10]}",
            )

            full_chain_pem = (
                p[sel_cert_algo]["certs"]["Leaf Server Cert"]["pem"]
                + p[sel_cert_algo]["certs"]["Intermediate CA"]["pem"]
                + p[sel_cert_algo]["certs"]["Root CA"]["pem"]
            )
            cdl1, cdl2 = st.columns(2)
            with cdl1:
                tier_slug = sel_cert_tier.lower().replace(" ", "_")
                st.download_button(
                    f"Tải chứng chỉ {sel_cert_tier} (.pem)",
                    data=ci["pem"].encode("ascii"),
                    file_name=f"{sel_cert_algo.lower().replace(' ', '_')}_{tier_slug}.pem",
                    mime="application/x-pem-file",
                    width="stretch",
                    key=f"dl_one_cert_{sel_cert_algo}_{tier_slug}",
                )
            with cdl2:
                st.download_button(
                    f"Tải chuỗi 3 cấp {sel_cert_algo} (.chain.pem)",
                    data=full_chain_pem.encode("ascii"),
                    file_name=f"{sel_cert_algo.lower().replace(' ', '_')}_fullchain.pem",
                    mime="application/x-pem-file",
                    width="stretch",
                    key=f"dl_chain_cert_{sel_cert_algo}",
                )
        else:
            st.caption("Bấm lại **Dựng chuỗi X.509 & đo kích thước TLS 1.3** để xem nội dung chi tiết từng chứng chỉ.")

        ec_d = p["ECDSA P-256"]
        rsa_d = p["RSA-2048"]
        m44_d = p["ML-DSA-44"]
        m65_d = p["ML-DSA-65"]
        m87_d = p["ML-DSA-87"]
        m65_margin = 14600 - m65_d["auth_b"]
        m87_over = m87_d["auth_b"] - 14600

        st.markdown("##### Giải thích kết quả mô phỏng & điểm nghẽn mạng TLS 1.3")
        st.info(
            "**1. Web vừa thực hiện gì?**\n"
            "Dựng thật chuỗi chứng chỉ số HTTPS 3 cấp (`Root CA → Intermediate CA → Leaf Server`) cho cả 5 thuật toán "
            "(Root CA đã có sẵn trong máy Client nên Server không gửi qua mạng), sau đó tính tổng dữ liệu xác thực Server phải gửi khi bắt tay TLS 1.3:\n\n"
            "$$\\text{Tổng TLS Auth} = \\text{Intermediate Cert} + \\text{Leaf Cert} + \\text{Chữ ký CertificateVerify}$$\n\n"
            "Vạch đứt ngang **14,600 B (14.6 KB)** là **cửa sổ TCP khởi đầu (`initcwnd = 10` gói TCP × `1,460 B` MSS)** — "
            "lượng dữ liệu tối đa Server được phát đi trong lượt đầu tiên mà chưa cần dừng chờ Client phản hồi `ACK`."
        )
        st.warning(
            "**2. Phân tích điểm nghẽn truyền tải trên mạng:**\n\n"
            "Mặc dù thời gian xử lý CPU thấp, **kích thước gói tin và băng thông mạng mới là hạn chế chính của ML-DSA** (đo trực tiếp từ đợt dựng chuỗi vừa chạy):\n"
            f"- **ECDSA P-256:** tốn **{ec_d['auth_b']:,} B** (**{ec_d['mtu_pkts']} gói TCP**, `{ec_d['cwnd_pct']:.1f}%` cửa sổ) — kích thước rất nhỏ.\n"
            f"- **RSA-2048:** tốn **{rsa_d['auth_b']:,} B** (**{rsa_d['mtu_pkts']} gói TCP**, `{rsa_d['cwnd_pct']:.1f}%` cửa sổ).\n"
            f"- **ML-DSA-44:** tăng lên **{m44_d['auth_b']:,} B** (**{m44_d['mtu_pkts']} gói TCP**, `{m44_d['cwnd_pct']:.1f}%` cửa sổ) — vẫn nằm trọn trong lượt gửi đầu tiên.\n"
            f"- **ML-DSA-65:** đạt **{m65_d['auth_b']:,} B** (**{m65_d['mtu_pkts']} gói TCP**, `{m65_d['cwnd_pct']:.1f}%` cửa sổ) — "
            f"tiệm cận ngưỡng 14.6 KB (phần dư **{m65_margin:,} B**, dễ vượt ngưỡng nếu kèm thêm phần mở rộng chứng chỉ hoặc ML-KEM).\n"
            f"- **ML-DSA-87:** tăng lên **{m87_d['auth_b']:,} B** (**{m87_d['mtu_pkts']} gói TCP**, `{m87_d['cwnd_pct']:.1f}%` cửa sổ) — "
            f"**vượt ngưỡng 14.6 KB thêm {m87_over:,} B**, làm kết nối TLS 1.3 phát sinh thêm **1 vòng truyền nhận (+1 RTT)** mới hoàn tất bắt tay."
        )

# ==============================================================================
# TAB 5: MESSAGE LENGTH SCALABILITY (32 B -> 1 MiB)
# ==============================================================================
with tab5:
    st.markdown("#### Khảo sát độ co giãn theo chiều dài thông điệp (32 B → 1 MiB)")
    st.caption("Kiểm chứng cơ chế băm nội bộ SHAKE-256 (NIST FIPS 204) giúp thời gian ký ML-DSA ổn định khi kích thước tệp tăng mạnh.")

    if st.button("Đo độ co giãn (32 Bytes đến 1 MiB)", type="primary", width="stretch"):
        msg_sizes = [
            ("32 B", 32),
            ("1 KiB", 1024),
            ("16 KiB", 16 * 1024),
            ("256 KiB", 256 * 1024),
            ("1 MiB", 1024 * 1024),
        ]

        k_rsa = rsa.generate_private_key(65537, 2048)
        k_ec = ec.generate_private_key(ec.SECP256R1())
        k_ed = ed25519.Ed25519PrivateKey.generate()
        k_mldsa = mldsa.MLDSA65PrivateKey.generate()

        scale_res = {"RSA-2048": [], "ECDSA P-256": [], "Ed25519": [], "ML-DSA-65": []}
        for _, sz in msg_sizes:
            data = os.urandom(sz)
            t0 = time.perf_counter()
            for _ in range(5):
                k_rsa.sign(data, padding.PKCS1v15(), hashes.SHA256())
            scale_res["RSA-2048"].append((time.perf_counter() - t0) / 5 * 1000)

            t0 = time.perf_counter()
            for _ in range(10):
                k_ec.sign(data, ec.ECDSA(hashes.SHA256()))
            scale_res["ECDSA P-256"].append((time.perf_counter() - t0) / 10 * 1000)

            t0 = time.perf_counter()
            for _ in range(10):
                k_ed.sign(data)
            scale_res["Ed25519"].append((time.perf_counter() - t0) / 10 * 1000)

            t0 = time.perf_counter()
            for _ in range(10):
                k_mldsa.sign(data)
            scale_res["ML-DSA-65"].append((time.perf_counter() - t0) / 10 * 1000)

        st.session_state["msg_scalability"] = {"sizes": [l for l, _ in msg_sizes], "res": scale_res}
        st.success("Hoàn thành đo đạc độ co giãn.")

    if st.session_state["msg_scalability"]:
        sc = st.session_state["msg_scalability"]
        labels = sc["sizes"]
        res = sc["res"]

        scale_table = [
            {"Thuật toán": algo, **{l: f"{t:.3f} ms" for l, t in zip(labels, times)}}
            for algo, times in res.items()
        ]
        st.dataframe(scale_table, width="stretch", hide_index=True)

        palette = [C_SLATE, C_CYAN, C_GREEN, C_BLUE]
        fig_sc, ax_sc = plt.subplots(figsize=(8.2, 3.9))
        for (algo, times), col in zip(res.items(), palette):
            lw = 2.4 if algo == "ML-DSA-65" else 1.7
            ls = "-" if algo == "ML-DSA-65" else "--"
            ax_sc.plot(labels, times, marker="o", linewidth=lw, linestyle=ls, color=col, label=algo)
        ax_sc.set_ylabel("Thời gian ký (ms)")
        ax_sc.set_title("Độ nhạy thời gian ký khi dữ liệu tăng từ 32 B đến 1 MiB", fontsize=10.5, fontweight="bold")
        ax_sc.legend(fontsize=8.5)
        _style_dark_fig(fig_sc, ax_sc)
        fig_sc.tight_layout()
        st.pyplot(fig_sc)
        plt.close(fig_sc)

        st.info(
            "**Kết luận:** ML-DSA băm toàn bộ thông điệp qua SHAKE-256 trước khi vào vòng lặp "
            "Rejection Sampling trong $R_q$, do đó thời gian ký hầu như ổn định khi tệp tăng đến 1 MiB."
        )
