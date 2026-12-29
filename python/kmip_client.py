"""Minimal pure-Python 3 OASIS KMIP 1.4/2.1 TTLV client (zero external dependencies)."""

import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# TTLV Item Types
TYPE_STRUCTURE = 0x01
TYPE_INTEGER = 0x02
TYPE_ENUMERATION = 0x05
TYPE_BOOLEAN = 0x06
TYPE_TEXT_STRING = 0x07
TYPE_BYTE_STRING = 0x08
TYPE_DATETIME = 0x09

# Standard KMIP Tags
TAG_BATCH_COUNT = 0x42000D
TAG_BATCH_ITEM = 0x42000F
TAG_CRYPTOGRAPHIC_ALGORITHM = 0x420028
TAG_CRYPTOGRAPHIC_LENGTH = 0x42002A
TAG_NAME = 0x420053
TAG_NAME_VALUE = 0x420055
TAG_OBJECT_TYPE = 0x420057
TAG_OPERATION = 0x42005C
TAG_PRIVATE_KEY_UNIQUE_ID = 0x420066
TAG_PROTOCOL_VERSION = 0x420069
TAG_PROTOCOL_VERSION_MAJOR = 0x42006A
TAG_PROTOCOL_VERSION_MINOR = 0x42006B
TAG_REQUEST_HEADER = 0x420077
TAG_REQUEST_MESSAGE = 0x420078
TAG_REQUEST_PAYLOAD = 0x420079
TAG_RESPONSE_PAYLOAD = 0x42007C
TAG_RESULT_MESSAGE = 0x42007D
TAG_RESULT_STATUS = 0x42007F
TAG_TEMPLATE_ATTRIBUTE = 0x420091
TAG_UNIQUE_IDENTIFIER = 0x420094
TAG_VALIDITY_INDICATOR = 0x42009B
TAG_VENDOR_IDENTIFICATION = 0x42009D
TAG_DATA = 0x4200C2
TAG_SIGNATURE_DATA = 0x4200C3

# Operations
OP_CREATE = 0x01
OP_CREATE_KEY_PAIR = 0x02
OP_REKEY = 0x04
OP_LOCATE = 0x08
OP_GET_ATTRIBUTES = 0x0B
OP_REVOKE = 0x13
OP_DESTROY = 0x14
OP_QUERY = 0x18
OP_DISCOVER_VERSIONS = 0x1E
OP_ENCRYPT = 0x1F
OP_DECRYPT = 0x20
OP_SIGN = 0x21
OP_SIGNATURE_VERIFY = 0x22

# Algorithms (OASIS + CryptKeeper PQC vendor extension §9.1.3.2.13)
ALG_AES = 0x03
ALG_ML_DSA_65 = 0x80000104


@dataclass
class TTLVItem:
    tag: int
    item_type: int
    value: object = None
    children: List["TTLVItem"] = field(default_factory=list)

    def find(self, tag: int) -> Optional["TTLVItem"]:
        for c in self.children:
            if c.tag == tag:
                return c
        return None


def struct_item(tag: int, *children: TTLVItem) -> TTLVItem:
    return TTLVItem(tag, TYPE_STRUCTURE, children=list(children))


def int_item(tag: int, val: int) -> TTLVItem:
    return TTLVItem(tag, TYPE_INTEGER, value=val)


def enum_item(tag: int, val: int) -> TTLVItem:
    return TTLVItem(tag, TYPE_ENUMERATION, value=val)


def text_item(tag: int, val: str) -> TTLVItem:
    return TTLVItem(tag, TYPE_TEXT_STRING, value=val)


def bytes_item(tag: int, val: bytes) -> TTLVItem:
    return TTLVItem(tag, TYPE_BYTE_STRING, value=val)


def encode(item: TTLVItem) -> bytes:
    header_tag = item.tag.to_bytes(3, "big") + bytes([item.item_type])
    if item.item_type == TYPE_STRUCTURE:
        body = b"".join(encode(c) for c in item.children)
        return header_tag + struct.pack(">I", len(body)) + body
    if item.item_type in (TYPE_INTEGER, TYPE_ENUMERATION):
        return header_tag + struct.pack(">II4x", 4, int(item.value))
    if item.item_type in (TYPE_TEXT_STRING, TYPE_BYTE_STRING):
        raw = item.value.encode("utf-8") if item.item_type == TYPE_TEXT_STRING else bytes(item.value)
        pad = (8 - (len(raw) % 8)) % 8
        return header_tag + struct.pack(">I", len(raw)) + raw + (b"\x00" * pad)
    raise ValueError(f"Unsupported TTLV type: 0x{item.item_type:02x}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("KMIP connection closed unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def decode_from_bytes(data: bytes, offset: int = 0) -> Tuple[TTLVItem, int]:
    tag = (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]
    item_type = data[offset + 3]
    length = struct.unpack(">I", data[offset + 4 : offset + 8])[0]
    pos = offset + 8

    if item_type == TYPE_STRUCTURE:
        end = pos + length
        children = []
        while pos < end:
            child, pos = decode_from_bytes(data, pos)
            children.append(child)
        return TTLVItem(tag, item_type, children=children), pos

    if item_type in (TYPE_INTEGER, TYPE_ENUMERATION):
        val = struct.unpack(">I", data[pos : pos + 4])[0]
        return TTLVItem(tag, item_type, value=val), pos + 8

    if item_type in (TYPE_BOOLEAN, TYPE_DATETIME):
        val = struct.unpack(">Q", data[pos : pos + 8])[0]
        return TTLVItem(tag, item_type, value=val), pos + 8

    if item_type in (TYPE_TEXT_STRING, TYPE_BYTE_STRING):
        pad = (8 - (length % 8)) % 8
        raw = data[pos : pos + length]
        val = raw.decode("utf-8") if item_type == TYPE_TEXT_STRING else raw
        return TTLVItem(tag, item_type, value=val), pos + length + pad

    raise ValueError(f"Unsupported TTLV type: 0x{item_type:02x}")


def decode_socket(sock: socket.socket) -> TTLVItem:
    hdr = _recv_exact(sock, 8)
    length = struct.unpack(">I", hdr[4:8])[0]
    body = _recv_exact(sock, length)
    item, _ = decode_from_bytes(hdr + body, 0)
    return item


class KMIPClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 5696, certfile: str = "", keyfile: str = "", cafile: str = ""):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if cafile:
            ctx.load_verify_locations(cafile)
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if certfile and keyfile:
            ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        raw_sock = socket.create_connection((host, port), timeout=10)
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=host)

    def call(self, operation: int, *payload_items: TTLVItem) -> TTLVItem:
        req = struct_item(
            TAG_REQUEST_MESSAGE,
            struct_item(
                TAG_REQUEST_HEADER,
                struct_item(TAG_PROTOCOL_VERSION, int_item(TAG_PROTOCOL_VERSION_MAJOR, 2), int_item(TAG_PROTOCOL_VERSION_MINOR, 1)),
                int_item(TAG_BATCH_COUNT, 1),
            ),
            struct_item(
                TAG_BATCH_ITEM,
                enum_item(TAG_OPERATION, operation),
                struct_item(TAG_REQUEST_PAYLOAD, *payload_items),
            ),
        )
        self.sock.sendall(encode(req))
        resp = decode_socket(self.sock)
        bi = resp.find(TAG_BATCH_ITEM)
        st = bi.find(TAG_RESULT_STATUS)
        if st is None or st.value != 0:
            msg = bi.find(TAG_RESULT_MESSAGE)
            raise RuntimeError(f"KMIP op 0x{operation:02x} failed: {msg.value if msg else 'unknown error'}")
        return bi.find(TAG_RESPONSE_PAYLOAD)

    def close(self):
        self.sock.close()
