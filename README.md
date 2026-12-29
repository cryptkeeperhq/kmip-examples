# CryptKeeper KMIP Examples (Go & Python)

Standalone, zero-external-dependency **Go** and **Python 3** clients demonstrating how to talk to the **CryptKeeper OASIS KMIP 1.4 / 2.1 Server** (`localhost:5696`) using the binary **TTLV** protocol over TLS/mTLS — including **Post-Quantum Cryptography (NIST FIPS 204 `ML-DSA-65`)** over KMIP.

## What Both Samples Demonstrate
1. **TLS / mTLS Handshake** to `localhost:5696` (optional client certificate from CryptKeeper PKI `kmip-client` profile).
2. **`DiscoverVersions` & `Query`** — negotiate KMIP 2.1 and inspect server capabilities.
3. **Symmetric Key Lifecycle (`AES-256`)** — `Create` → `Encrypt` → `Decrypt` → `GetAttributes` → `Rekey`.
4. **Post-Quantum Key Pair (`ML-DSA-65`)** — `CreateKeyPair` → `Sign` → `SignatureVerify` over KMIP TTLV.
5. **Cleanup** — `Locate`, `Revoke`, and `Destroy`.

---

## Prerequisites
Start CryptKeeper (listening on `localhost:5696` for KMIP):
```bash
cd ../cryptkeeper
go run ./cmd/cryptkeeper
```

---

## Run the Go Sample
```bash
cd go
go run .
```

Optional environment variables:
- `KMIP_ADDR` (default: `127.0.0.1:5696`)
- `KMIP_CERT` / `KMIP_KEY` / `KMIP_CA` (optional mTLS client cert, private key, and CA PEM from CryptKeeper **PKI & Sub-CAs**)

---

## Run the Python Samples

### Option A: Zero-Dependency PQC + Classical Example (`example.py`)
Uses only Python 3 standard library (`ssl`, `socket`, `struct`) — no `pip install` needed, includes **Post-Quantum `ML-DSA-65`** over KMIP vendor extensions:
```bash
cd python
python3 example.py
```

### Option B: Independent PyKMIP OASIS Conformance Suite (`pykmip_conformance.py`)
Uses the official independent **PyKMIP** (`ProxyKmipClient`) library to validate OASIS KMIP 1.2–2.0 Baseline Server Profile interoperability (`Query`, `Create`, `Get`, `GetAttributeList`, `GetAttributes`, `Activate`, `Encrypt`/`Decrypt`, `Locate`, `CreateKeyPair`, `Rekey`, `Revoke` with `KEY_COMPROMISE` → `COMPROMISED`, `Destroy`):
```bash
cd python
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
KMIP_HOST=127.0.0.1 KMIP_PORT=5696 \
  KMIP_CERT=../cert.pem KMIP_KEY=../key.pem KMIP_CA=../ca.pem \
  python3 pykmip_conformance.py
```

After running any sample, open **http://cryptkeeper.local/#/kmip** (or **http://localhost:3000/#/kmip**) in CryptKeeper to see the live KMIP operations stream and managed keys!
