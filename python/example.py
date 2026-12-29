"""End-to-end Python KMIP example against CryptKeeper (Classical AES-256 + Post-Quantum ML-DSA-65)."""

import os
import time
from kmip_client import (
    ALG_AES,
    ALG_ML_DSA_65,
    KMIPClient,
    OP_CREATE,
    OP_CREATE_KEY_PAIR,
    OP_DECRYPT,
    OP_DESTROY,
    OP_ENCRYPT,
    OP_QUERY,
    OP_REKEY,
    OP_REVOKE,
    OP_SIGN,
    OP_SIGNATURE_VERIFY,
    TAG_CRYPTOGRAPHIC_ALGORITHM,
    TAG_CRYPTOGRAPHIC_LENGTH,
    TAG_DATA,
    TAG_NAME,
    TAG_NAME_VALUE,
    TAG_OBJECT_TYPE,
    TAG_PRIVATE_KEY_UNIQUE_ID,
    TAG_SIGNATURE_DATA,
    TAG_TEMPLATE_ATTRIBUTE,
    TAG_UNIQUE_IDENTIFIER,
    TAG_VALIDITY_INDICATOR,
    TAG_VENDOR_IDENTIFICATION,
    bytes_item,
    enum_item,
    int_item,
    struct_item,
    text_item,
)


def main():
    host = os.getenv("KMIP_HOST", "127.0.0.1")
    port = int(os.getenv("KMIP_PORT", "5696"))
    client = KMIPClient(
        host=host,
        port=port,
        certfile=os.getenv("KMIP_CERT", ""),
        keyfile=os.getenv("KMIP_KEY", ""),
        cafile=os.getenv("KMIP_CA", ""),
    )

    try:
        print(f"Connected to CryptKeeper KMIP server at {host}:{port}")

        # 1. Query server capabilities
        q = client.call(OP_QUERY)
        vendor = q.find(TAG_VENDOR_IDENTIFICATION)
        print(f"Server: {vendor.value if vendor else 'CryptKeeper'}")

        suffix = int(time.time())

        # 2. Create AES-256 symmetric key & Encrypt/Decrypt
        created = client.call(
            OP_CREATE,
            enum_item(TAG_OBJECT_TYPE, 0x02),
            struct_item(
                TAG_TEMPLATE_ATTRIBUTE,
                enum_item(TAG_CRYPTOGRAPHIC_ALGORITHM, ALG_AES),
                int_item(TAG_CRYPTOGRAPHIC_LENGTH, 256),
                struct_item(TAG_NAME, text_item(TAG_NAME_VALUE, f"py-kmip-aes-{suffix}")),
            ),
        )
        aes_id = created.find(TAG_UNIQUE_IDENTIFIER).value
        print(f"Created AES-256 key via KMIP: {aes_id}")

        enc = client.call(OP_ENCRYPT, text_item(TAG_UNIQUE_IDENTIFIER, aes_id), bytes_item(TAG_DATA, b"hello from Python KMIP!"))
        ct = enc.find(TAG_DATA).value
        dec = client.call(OP_DECRYPT, text_item(TAG_UNIQUE_IDENTIFIER, aes_id), bytes_item(TAG_DATA, ct))
        pt = dec.find(TAG_DATA).value
        print(f"AES Encrypt -> Decrypt round-trip: {pt.decode()!r}")

        # 3. Create Post-Quantum ML-DSA-65 KeyPair & Sign/Verify over KMIP!
        pqc = client.call(
            OP_CREATE_KEY_PAIR,
            struct_item(
                TAG_TEMPLATE_ATTRIBUTE,
                enum_item(TAG_CRYPTOGRAPHIC_ALGORITHM, ALG_ML_DSA_65),
                struct_item(TAG_NAME, text_item(TAG_NAME_VALUE, f"py-kmip-mldsa65-{suffix}")),
            ),
        )
        pqc_id = pqc.find(TAG_PRIVATE_KEY_UNIQUE_ID).value
        print(f"Created Post-Quantum ML-DSA-65 key via KMIP: {pqc_id}")

        msg = b"quantum-safe message signed from Python via KMIP"
        sig_resp = client.call(OP_SIGN, text_item(TAG_UNIQUE_IDENTIFIER, pqc_id), bytes_item(TAG_DATA, msg))
        sig = sig_resp.find(TAG_SIGNATURE_DATA).value
        ver_resp = client.call(
            OP_SIGNATURE_VERIFY,
            text_item(TAG_UNIQUE_IDENTIFIER, pqc_id),
            bytes_item(TAG_DATA, msg),
            bytes_item(TAG_SIGNATURE_DATA, sig),
        )
        valid = ver_resp.find(TAG_VALIDITY_INDICATOR).value == 1
        print(f"ML-DSA-65 signature ({len(sig)} bytes) verified via KMIP: valid={valid}")

        # 4. Rekey, Revoke & Destroy demo AES key
        client.call(OP_REKEY, text_item(TAG_UNIQUE_IDENTIFIER, aes_id))
        client.call(OP_REVOKE, text_item(TAG_UNIQUE_IDENTIFIER, aes_id))
        client.call(OP_DESTROY, text_item(TAG_UNIQUE_IDENTIFIER, aes_id))
        print("Rekeyed, revoked, and destroyed demo AES key cleanly.")
    finally:
        client.close()


if __name__ == "__main__":
    main()
