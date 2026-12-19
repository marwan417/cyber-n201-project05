from __future__ import annotations

import base64
from abc import ABC, abstractmethod


class BaseCodec(ABC):
    @abstractmethod
    def encode(self, data: bytes) -> bytes:
        """Transform outgoing plaintext bytes before chunking."""

    @abstractmethod
    def decode(self, data: bytes) -> bytes:
        """Restore incoming bytes after reassembly."""


class PlainCodec(BaseCodec):
    def encode(self, data: bytes) -> bytes:
        return data

    def decode(self, data: bytes) -> bytes:
        return data


class XorBase64Codec(BaseCodec):
    """Lightweight repeating-key XOR + Base64 codec for lab testing."""

    def __init__(self, key: bytes = b"seclab-key") -> None:
        if not key:
            raise ValueError("Key must not be empty")
        self.key = key

    def _xor(self, data: bytes) -> bytes:
        key_len = len(self.key)
        return bytes(b ^ self.key[i % key_len] for i, b in enumerate(data))

    def encode(self, data: bytes) -> bytes:
        return base64.b64encode(self._xor(data))

    def decode(self, data: bytes) -> bytes:
        return self._xor(base64.b64decode(data))
