package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"time"
)

// Minimal OASIS KMIP 1.4/2.1 TTLV Wire Types & Tags
const (
	TypeStructure   byte = 0x01
	TypeInteger     byte = 0x02
	TypeEnumeration byte = 0x05
	TypeBoolean     byte = 0x06
	TypeTextString  byte = 0x07
	TypeByteString  byte = 0x08
	TypeDateTime    byte = 0x09

	TagAttribute              uint32 = 0x420008
	TagAttributeName          uint32 = 0x42000A
	TagAttributeValue         uint32 = 0x42000B
	TagBatchCount             uint32 = 0x42000D
	TagBatchItem              uint32 = 0x42000F
	TagCryptographicAlgorithm uint32 = 0x420028
	TagCryptographicLength    uint32 = 0x42002A
	TagName                   uint32 = 0x420053
	TagNameValue              uint32 = 0x420055
	TagObjectType             uint32 = 0x420057
	TagOperation              uint32 = 0x42005C
	TagPrivateKeyUniqueID     uint32 = 0x420066
	TagProtocolVersion        uint32 = 0x420069
	TagProtocolVersionMajor   uint32 = 0x42006A
	TagProtocolVersionMinor   uint32 = 0x42006B
	TagRequestHeader          uint32 = 0x420077
	TagRequestMessage         uint32 = 0x420078
	TagRequestPayload         uint32 = 0x420079
	TagResponsePayload        uint32 = 0x42007C
	TagResultMessage          uint32 = 0x42007D
	TagResultStatus           uint32 = 0x42007F
	TagTemplateAttribute      uint32 = 0x420091
	TagUniqueIdentifier       uint32 = 0x420094
	TagValidityIndicator      uint32 = 0x42009B
	TagVendorIdentification   uint32 = 0x42009D
	TagData                   uint32 = 0x4200C2
	TagSignatureData          uint32 = 0x4200C3

	// Operations
	OpCreate           uint32 = 0x01
	OpCreateKeyPair    uint32 = 0x02
	OpRekey            uint32 = 0x04
	OpLocate           uint32 = 0x08
	OpGetAttributes    uint32 = 0x0B
	OpRevoke           uint32 = 0x13
	OpDestroy          uint32 = 0x14
	OpQuery            uint32 = 0x18
	OpDiscoverVersions uint32 = 0x1E
	OpEncrypt          uint32 = 0x1F
	OpDecrypt          uint32 = 0x20
	OpSign             uint32 = 0x21
	OpSignatureVerify  uint32 = 0x22

	// Algorithms (OASIS + CryptKeeper PQC vendor extension §9.1.3.2.13)
	AlgAES     uint32 = 0x03
	AlgMLDSA65 uint32 = 0x80000104 // NIST FIPS 204 Post-Quantum Signature
)

type Item struct {
	Tag      uint32
	Type     byte
	IntVal   int32
	EnumVal  uint32
	BoolVal  bool
	StrVal   string
	BytesVal []byte
	Children []Item
}

func Struct(tag uint32, c ...Item) Item { return Item{Tag: tag, Type: TypeStructure, Children: c} }
func Int(tag uint32, v int32) Item      { return Item{Tag: tag, Type: TypeInteger, IntVal: v} }
func Enum(tag uint32, v uint32) Item    { return Item{Tag: tag, Type: TypeEnumeration, EnumVal: v} }
func Text(tag uint32, v string) Item    { return Item{Tag: tag, Type: TypeTextString, StrVal: v} }
func Bytes(tag uint32, v []byte) Item   { return Item{Tag: tag, Type: TypeByteString, BytesVal: v} }

func (it Item) Find(tag uint32) (*Item, bool) {
	for i := range it.Children {
		if it.Children[i].Tag == tag {
			return &it.Children[i], true
		}
	}
	return nil, false
}

func encode(buf *bytes.Buffer, it Item) {
	buf.Write([]byte{byte(it.Tag >> 16), byte(it.Tag >> 8), byte(it.Tag), it.Type})
	switch it.Type {
	case TypeStructure:
		var cb bytes.Buffer
		for _, c := range it.Children {
			encode(&cb, c)
		}
		_ = binary.Write(buf, binary.BigEndian, uint32(cb.Len()))
		buf.Write(cb.Bytes())
	case TypeInteger:
		_ = binary.Write(buf, binary.BigEndian, uint32(4))
		_ = binary.Write(buf, binary.BigEndian, uint32(it.IntVal))
		buf.Write(make([]byte, 4))
	case TypeEnumeration:
		_ = binary.Write(buf, binary.BigEndian, uint32(4))
		_ = binary.Write(buf, binary.BigEndian, it.EnumVal)
		buf.Write(make([]byte, 4))
	case TypeTextString, TypeByteString:
		raw := it.BytesVal
		if it.Type == TypeTextString {
			raw = []byte(it.StrVal)
		}
		_ = binary.Write(buf, binary.BigEndian, uint32(len(raw)))
		buf.Write(raw)
		if rem := len(raw) % 8; rem != 0 {
			buf.Write(make([]byte, 8-rem))
		}
	}
}

func decode(r io.Reader) (Item, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Item{}, err
	}
	it := Item{
		Tag:  uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2]),
		Type: hdr[3],
	}
	length := binary.BigEndian.Uint32(hdr[4:8])
	switch it.Type {
	case TypeStructure:
		data := make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			return Item{}, err
		}
		cr := bytes.NewReader(data)
		for cr.Len() > 0 {
			c, err := decode(cr)
			if err != nil {
				return Item{}, err
			}
			it.Children = append(it.Children, c)
		}
	case TypeInteger, TypeEnumeration:
		var v [8]byte
		if _, err := io.ReadFull(r, v[:]); err != nil {
			return Item{}, err
		}
		if it.Type == TypeInteger {
			it.IntVal = int32(binary.BigEndian.Uint32(v[:4]))
		} else {
			it.EnumVal = binary.BigEndian.Uint32(v[:4])
		}
	case TypeBoolean, TypeDateTime:
		var v [8]byte
		if _, err := io.ReadFull(r, v[:]); err != nil {
			return Item{}, err
		}
		it.BoolVal = binary.BigEndian.Uint64(v[:]) != 0
	case TypeTextString, TypeByteString:
		padded := int(length)
		if rem := padded % 8; rem != 0 {
			padded += 8 - rem
		}
		raw := make([]byte, padded)
		if _, err := io.ReadFull(r, raw); err != nil {
			return Item{}, err
		}
		if it.Type == TypeTextString {
			it.StrVal = string(raw[:length])
		} else {
			it.BytesVal = raw[:length]
		}
	}
	return it, nil
}

func callKMIP(conn *tls.Conn, op uint32, payload ...Item) Item {
	req := Struct(TagRequestMessage,
		Struct(TagRequestHeader,
			Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 2), Int(TagProtocolVersionMinor, 1)),
			Int(TagBatchCount, 1),
		),
		Struct(TagBatchItem,
			Enum(TagOperation, op),
			Struct(TagRequestPayload, payload...),
		),
	)
	var buf bytes.Buffer
	encode(&buf, req)
	if _, err := conn.Write(buf.Bytes()); err != nil {
		log.Fatalf("write failed: %v", err)
	}
	resp, err := decode(conn)
	if err != nil {
		log.Fatalf("decode failed: %v", err)
	}
	bi, _ := resp.Find(TagBatchItem)
	st, _ := bi.Find(TagResultStatus)
	if st == nil || st.EnumVal != 0 {
		msg, _ := bi.Find(TagResultMessage)
		log.Fatalf("KMIP op 0x%02x failed: %v", op, msg)
	}
	pl, _ := bi.Find(TagResponsePayload)
	return *pl
}

func buildTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	if certFile, keyFile := os.Getenv("KMIP_CERT"), os.Getenv("KMIP_KEY"); certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Fatalf("load client cert: %v", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if caFile := os.Getenv("KMIP_CA"); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatalf("load CA: %v", err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		cfg.RootCAs = pool
		cfg.InsecureSkipVerify = false
	}
	return cfg
}

func main() {
	addr := os.Getenv("KMIP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:5696"
	}

	conn, err := tls.Dial("tcp", addr, buildTLSConfig())
	if err != nil {
		log.Fatalf("failed to connect to KMIP server at %s: %v", addr, err)
	}
	defer conn.Close()
	fmt.Printf("Connected to CryptKeeper KMIP server at %s\n", addr)

	// 1. Query server capabilities
	q := callKMIP(conn, OpQuery)
	if vendor, ok := q.Find(TagVendorIdentification); ok {
		fmt.Printf("Server: %s\n", vendor.StrVal)
	}

	// 2. Create AES-256 symmetric key & Encrypt/Decrypt
	suffix := time.Now().Unix()
	aesResp := callKMIP(conn, OpCreate,
		Enum(TagObjectType, 0x02),
		Struct(TagTemplateAttribute,
			Enum(TagCryptographicAlgorithm, AlgAES),
			Int(TagCryptographicLength, 256),
			Struct(TagName, Text(TagNameValue, fmt.Sprintf("go-kmip-aes-%d", suffix))),
		),
	)
	aesID, _ := aesResp.Find(TagUniqueIdentifier)
	fmt.Printf("Created AES-256 key via KMIP: %s\n", aesID.StrVal)

	enc := callKMIP(conn, OpEncrypt, Text(TagUniqueIdentifier, aesID.StrVal), Bytes(TagData, []byte("hello from Go KMIP client!")))
	ct, _ := enc.Find(TagData)
	dec := callKMIP(conn, OpDecrypt, Text(TagUniqueIdentifier, aesID.StrVal), Bytes(TagData, ct.BytesVal))
	pt, _ := dec.Find(TagData)
	fmt.Printf("AES Encrypt -> Decrypt round-trip: %q\n", string(pt.BytesVal))

	// 3. Create Post-Quantum ML-DSA-65 KeyPair & Sign/Verify over KMIP!
	pqcResp := callKMIP(conn, OpCreateKeyPair,
		Struct(TagTemplateAttribute,
			Enum(TagCryptographicAlgorithm, AlgMLDSA65),
			Struct(TagName, Text(TagNameValue, fmt.Sprintf("go-kmip-mldsa65-%d", suffix))),
		),
	)
	pqcID, _ := pqcResp.Find(TagPrivateKeyUniqueID)
	fmt.Printf("Created Post-Quantum ML-DSA-65 key via KMIP: %s\n", pqcID.StrVal)

	msg := []byte("quantum-safe payload signed over OASIS KMIP")
	sigResp := callKMIP(conn, OpSign, Text(TagUniqueIdentifier, pqcID.StrVal), Bytes(TagData, msg))
	sig, _ := sigResp.Find(TagSignatureData)
	verResp := callKMIP(conn, OpSignatureVerify, Text(TagUniqueIdentifier, pqcID.StrVal), Bytes(TagData, msg), Bytes(TagSignatureData, sig.BytesVal))
	valid, _ := verResp.Find(TagValidityIndicator)
	fmt.Printf("ML-DSA-65 signature (%d bytes) verified via KMIP: valid=%v\n", len(sig.BytesVal), valid.EnumVal == 1)

	// 4. Rekey, Revoke & Destroy the demo AES key
	callKMIP(conn, OpRekey, Text(TagUniqueIdentifier, aesID.StrVal))
	callKMIP(conn, OpRevoke, Text(TagUniqueIdentifier, aesID.StrVal))
	callKMIP(conn, OpDestroy, Text(TagUniqueIdentifier, aesID.StrVal))
	fmt.Println("Rekeyed, revoked, and destroyed demo AES key cleanly.")
}
