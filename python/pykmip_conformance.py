"""OASIS KMIP Baseline Server Profile conformance test using independent PyKMIP client.

Exercises CryptKeeper's KMIP 1.2-2.1 server via PyKMIP's strict TTLV parser:
  Query -> Create (AES-256) -> Get -> GetAttributeList -> GetAttributes ->
  Activate -> Encrypt/Decrypt -> Locate -> CreateKeyPair (RSA-2048) ->
  Rekey -> Revoke (KeyCompromise -> Compromised) -> Destroy.

Usage:
  python3 -m venv .venv && source .venv/bin/activate
  pip install -r requirements.txt
  KMIP_HOST=127.0.0.1 KMIP_PORT=5696 \
    KMIP_CERT=../cert.pem KMIP_KEY=../key.pem KMIP_CA=../ca.pem \
    python3 pykmip_conformance.py
"""

import os
import ssl
import sys
import time

from kmip.core import enums
from kmip.core.factories import attributes as attr_factory
from kmip.pie.client import ProxyKmipClient


def main():
    host = os.getenv("KMIP_HOST", "127.0.0.1")
    port = int(os.getenv("KMIP_PORT", "5696"))
    cert = os.getenv("KMIP_CERT", "../cert.pem")
    key = os.getenv("KMIP_KEY", "../key.pem")
    ca = os.getenv("KMIP_CA", "../ca.pem")
    kmip_ver = os.getenv("KMIP_VERSION", "1.4")

    ver_map = {
        "1.2": enums.KMIPVersion.KMIP_1_2,
        "1.3": enums.KMIPVersion.KMIP_1_3,
        "1.4": enums.KMIPVersion.KMIP_1_4,
        "2.0": enums.KMIPVersion.KMIP_2_0,
    }
    version = ver_map.get(kmip_ver, enums.KMIPVersion.KMIP_1_4)

    for label, path in [("KMIP_CERT", cert), ("KMIP_KEY", key), ("KMIP_CA", ca)]:
        if not os.path.exists(path):
            print(f"ERROR: {label}={path} not found. Issue a kmip-client cert from CryptKeeper PKI first.")
            sys.exit(1)

    insecure = os.getenv("KMIP_INSECURE", "0") in ("1", "true", "TRUE", "yes")
    print(f"Connecting PyKMIP ({version.name}) to CryptKeeper at {host}:{port}...")
    client = ProxyKmipClient(
        hostname=host,
        port=port,
        cert=cert,
        key=key,
        ca=None if insecure else ca,
        ssl_version="PROTOCOL_TLSv1_2",
        kmip_version=version,
    )
    if insecure:
        client.proxy.cert_reqs = ssl.CERT_NONE

    suffix = int(time.time())
    key_name = f"pykmip-conformance-aes-{suffix}"
    rsa_name = f"pykmip-conformance-rsa-{suffix}"

    with client:
        # 1. DiscoverVersions & Query (via underlying PyKMIP KMIPProxy)
        dv = client.proxy.discover_versions()
        assert dv.result_status.value == enums.ResultStatus.SUCCESS
        print(f"[PASS] DiscoverVersions: {[str(v) for v in dv.protocol_versions]}")

        q = client.proxy.query(
            query_functions=[
                enums.QueryFunction.QUERY_OPERATIONS,
                enums.QueryFunction.QUERY_OBJECTS,
                enums.QueryFunction.QUERY_SERVER_INFORMATION,
            ]
        )
        assert q.result_status.value == enums.ResultStatus.SUCCESS
        ops = q.operations or []
        objs = q.object_types or []
        vendor = q.vendor_identification or ""
        print(f"[PASS] Query: vendor={vendor!r}, operations={len(ops)}, object_types={len(objs)}")
        assert len(ops) >= 12, f"expected >=12 KMIP ops, got {len(ops)}"

        # 2. Create AES-256 symmetric key
        aes_uid = client.create(
            enums.CryptographicAlgorithm.AES,
            256,
            operation_policy_name=None,
            name=key_name,
            cryptographic_usage_mask=[
                enums.CryptographicUsageMask.ENCRYPT,
                enums.CryptographicUsageMask.DECRYPT,
            ],
        )
        print(f"[PASS] Create (AES-256): uid={aes_uid}")

        # 3. Get (strict OASIS KeyBlock with mandatory KeyFormatType)
        sym_key = client.get(aes_uid)
        assert sym_key.cryptographic_algorithm == enums.CryptographicAlgorithm.AES
        assert sym_key.cryptographic_length == 256
        assert len(sym_key.value) == 32, f"expected 32-byte AES-256 key, got {len(sym_key.value)}"
        print(f"[PASS] Get: alg={sym_key.cryptographic_algorithm.name}, length={sym_key.cryptographic_length}b, raw={len(sym_key.value)}B")

        # 4. GetAttributeList (required by OASIS Baseline Server Profile)
        attr_names = client.get_attribute_list(aes_uid)
        assert "Name" in attr_names and "State" in attr_names
        print(f"[PASS] GetAttributeList: {len(attr_names)} attributes ({', '.join(attr_names[:5])}...)")

        # 5. GetAttributes (filtered OASIS attributes)
        _, attrs = client.get_attributes(
            aes_uid,
            attribute_names=["Name", "State", "Cryptographic Algorithm", "Cryptographic Length"],
        )
        assert len(attrs) == 4, f"expected 4 filtered attributes, got {len(attrs)}"
        print(f"[PASS] GetAttributes: returned {len(attrs)} OASIS-compliant attributes")

        # 6. Activate
        client.activate(aes_uid)
        print(f"[PASS] Activate: uid={aes_uid}")

        # 7. Encrypt -> Decrypt round-trip
        plaintext = b"PyKMIP OASIS conformance payload!"
        ciphertext, _ = client.encrypt(plaintext, uid=aes_uid)
        decrypted = client.decrypt(ciphertext, uid=aes_uid)
        assert decrypted == plaintext, f"decrypt mismatch: {decrypted!r} != {plaintext!r}"
        print(f"[PASS] Encrypt -> Decrypt: {decrypted.decode()!r}")

        # 8. Locate by Name attribute
        f = attr_factory.AttributeFactory()
        found = client.locate(attributes=[f.create_attribute(enums.AttributeType.NAME, key_name)])
        assert aes_uid in found, f"expected {aes_uid} in locate results {found}"
        print(f"[PASS] Locate: matched {len(found)} key(s) by Name={key_name!r}")

        # 9. CreateKeyPair (RSA-2048 via CommonTemplateAttribute)
        pub_uid, priv_uid = client.create_key_pair(
            enums.CryptographicAlgorithm.RSA,
            2048,
            public_name=f"{rsa_name}-pub",
            private_name=f"{rsa_name}-priv",
            public_usage_mask=[enums.CryptographicUsageMask.VERIFY],
            private_usage_mask=[enums.CryptographicUsageMask.SIGN],
        )
        print(f"[PASS] CreateKeyPair (RSA-2048): pub={pub_uid}, priv={priv_uid}")

        # 10. Rekey
        rekeyed_uid = client.rekey(aes_uid)
        print(f"[PASS] Rekey: uid={rekeyed_uid}")

        # 11. Revoke with KEY_COMPROMISE -> verify State transitions to COMPROMISED
        client.revoke(enums.RevocationReasonCode.KEY_COMPROMISE, uid=aes_uid)
        _, state_attrs = client.get_attributes(aes_uid, attribute_names=["State"])
        state_val = state_attrs[0].attribute_value.value
        assert state_val == enums.State.COMPROMISED, f"expected COMPROMISED, got {state_val}"
        print(f"[PASS] Revoke (KEY_COMPROMISE): verified State={state_val.name}")

        # 12. Destroy cleanup
        client.destroy(aes_uid)
        client.destroy(priv_uid)
        print("[PASS] Destroy: cleaned up test keys")

    print("\nALL 12 PYKMIP OASIS CONFORMANCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
