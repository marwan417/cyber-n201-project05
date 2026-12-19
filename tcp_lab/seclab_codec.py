from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import struct
from abc import ABC, abstractmethod
from datetime import datetime

# Compatible with Member 4's BaseCodec if placed inside ~/udp_lab/
try:
    from codec import BaseCodec  # type: ignore
except ImportError:
    class BaseCodec(ABC):
        @abstractmethod
        def encode(self, data: bytes) -> bytes:
            """Transform outgoing plaintext bytes."""

        @abstractmethod
        def decode(self, data: bytes) -> bytes:
            """Restore incoming bytes."""


class SecLabCodec(BaseCodec):
    """
    Unified obfuscation codec (TCP / UDP default).
    Packet layout: [IV (4B)] + Encrypted([Orig_Len (4B)] + [Data] + [Random_Padding (4-16B)])
    """

    def __init__(
        self,
        shared_key: bytes = b"CYBER_N201_SECLAB",
        channel: str = "RAW",
        log_file: str | None = "metrics.csv",
    ) -> None:
        if not shared_key:
            raise ValueError("Shared key must not be empty.")
        self.shared_key = shared_key
        self.channel = channel
        self.log_file = log_file
        self.metrics_log: list[dict] = []

    def _keystream_xor(self, data: bytes, iv: bytes) -> bytes:
        """Generate a unique SHA-256 counter-mode keystream per message."""
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(data):
            block = hashlib.sha256(
                self.shared_key + iv + struct.pack("!I", counter)
            ).digest()
            keystream.extend(block)
            counter += 1
        return bytes(b ^ keystream[i] for i, b in enumerate(data))

    def _encrypt_raw(self, data: bytes) -> bytes:
        iv = os.urandom(4)
        pad_len = (os.urandom(1)[0] % 13) + 4  # 4 to 16 random bytes
        padding = os.urandom(pad_len)

        packed = struct.pack("!I", len(data)) + data + padding
        return iv + self._keystream_xor(packed, iv)

    def _decrypt_raw(self, cipher_bytes: bytes) -> bytes:
        if len(cipher_bytes) < 8:
            raise ValueError("Payload too short to contain IV and length header.")

        iv = cipher_bytes[:4]
        decrypted = self._keystream_xor(cipher_bytes[4:], iv)
        orig_len = struct.unpack("!I", decrypted[:4])[0]

        if 4 + orig_len > len(decrypted):
            raise ValueError("Corrupted payload or wrong shared key.")
        return decrypted[4 : 4 + orig_len]

    def _record_metric(self, raw_len: int, encoded_len: int) -> None:
        overhead_pct = round(((encoded_len - raw_len) / max(raw_len, 1)) * 100, 2)
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "channel": self.channel,
            "raw_bytes": raw_len,
            "encoded_bytes": encoded_len,
            "overhead_pct": overhead_pct,
        }
        self.metrics_log.append(entry)

        if self.log_file:
            file_exists = os.path.isfile(self.log_file)
            fieldnames = [
                "timestamp",
                "channel",
                "raw_bytes",
                "encoded_bytes",
                "overhead_pct",
            ]
            with open(self.log_file, mode="a", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                if not file_exists:
                    writer.writeheader()
                writer.writerow(entry)

    def encode(self, data: bytes | str) -> bytes:
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        encoded = self._encrypt_raw(raw_bytes)
        self._record_metric(len(raw_bytes), len(encoded))
        return encoded

    def decode(self, data: bytes) -> bytes:
        return self._decrypt_raw(data)


class SecLabHTTPSCodec(SecLabCodec):
    """HTTPS wrapper: Base64URL payload disguised inside a JSON telemetry body."""

    def __init__(
        self,
        shared_key: bytes = b"CYBER_N201_SECLAB",
        log_file: str | None = "metrics.csv",
    ) -> None:
        super().__init__(shared_key=shared_key, channel="HTTPS", log_file=log_file)

    def encode(self, data: bytes | str) -> bytes:
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        cipher_bytes = self._encrypt_raw(raw_bytes)
        b64_token = base64.urlsafe_b64encode(cipher_bytes).decode("ascii")
        wrapped = json.dumps({"status": "ok", "telemetry_id": b64_token}).encode("utf-8")
        self._record_metric(len(raw_bytes), len(wrapped))
        return wrapped

    def decode(self, data: bytes) -> bytes:
        body = json.loads(data.decode("utf-8"))
        cipher_bytes = base64.urlsafe_b64decode(body["telemetry_id"])
        return self._decrypt_raw(cipher_bytes)


class SecLabDNSCodec(SecLabCodec):
    """DNS wrapper: lowercase Base32 split into <=50-char subdomain labels."""

    def __init__(
        self,
        shared_key: bytes = b"CYBER_N201_SECLAB",
        base_domain: str = "lab.local",
        log_file: str | None = "metrics.csv",
    ) -> None:
        super().__init__(shared_key=shared_key, channel="DNS", log_file=log_file)
        self.base_domain = base_domain.strip(".")

    def encode(self, data: bytes | str) -> bytes:
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        cipher_bytes = self._encrypt_raw(raw_bytes)
        b32_str = base64.b32encode(cipher_bytes).decode("ascii").rstrip("=").lower()
        labels = [b32_str[i : i + 50] for i in range(0, len(b32_str), 50)]
        fqdn = ".".join(labels) + f".{self.base_domain}"
        encoded = fqdn.encode("ascii")
        self._record_metric(len(raw_bytes), len(encoded))
        return encoded

    def decode(self, data: bytes) -> bytes:
        fqdn = data.decode("ascii").strip(".")
        suffix = f".{self.base_domain}"
        if fqdn.endswith(suffix):
            fqdn = fqdn[: -len(suffix)]
        clean_b32 = fqdn.replace(".", "").upper()
        pad_needed = (8 - len(clean_b32) % 8) % 8
        cipher_bytes = base64.b32decode(clean_b32 + ("=" * pad_needed))
        return self._decrypt_raw(cipher_bytes)
