from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"SL"
VERSION = 1
HEADER_FORMAT = "!2sBBHHHHI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 16 bytes
MAX_PAYLOAD_SIZE = 1024


class PacketType(IntEnum):
    DATA = 1
    ACK = 2
    HEARTBEAT = 3


@dataclass(frozen=True)
class Packet:
    pkt_type: PacketType
    msg_id: int
    seq_num: int
    total_chunks: int
    payload: bytes = b""

    def pack(self) -> bytes:
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload exceeds {MAX_PAYLOAD_SIZE} bytes")
        checksum = zlib.crc32(self.payload) & 0xFFFFFFFF
        header = struct.pack(
            HEADER_FORMAT,
            MAGIC,
            VERSION,
            int(self.pkt_type),
            self.msg_id & 0xFFFF,
            self.seq_num & 0xFFFF,
            self.total_chunks & 0xFFFF,
            len(self.payload),
            checksum,
        )
        return header + self.payload

    @classmethod
    def unpack(cls, raw: bytes) -> "Packet":
        if len(raw) < HEADER_SIZE:
            raise ValueError("Datagram shorter than header size")
        (
            magic,
            version,
            pkt_type_val,
            msg_id,
            seq_num,
            total_chunks,
            payload_len,
            checksum,
        ) = struct.unpack(HEADER_FORMAT, raw[:HEADER_SIZE])
        if magic != MAGIC:
            raise ValueError(f"Invalid magic bytes: {magic!r}")
        if version != VERSION:
            raise ValueError(f"Unsupported protocol version: {version}")
        payload = raw[HEADER_SIZE:]
        if len(payload) != payload_len:
            raise ValueError(
                f"Length mismatch: header={payload_len}, actual={len(payload)}"
            )
        actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
        if actual_crc != checksum:
            raise ValueError("CRC32 checksum mismatch")
        return cls(
            pkt_type=PacketType(pkt_type_val),
            msg_id=msg_id,
            seq_num=seq_num,
            total_chunks=total_chunks,
            payload=payload,
        )
