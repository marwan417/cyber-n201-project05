from __future__ import annotations

from codec import XorBase64Codec
from transport import UDPChannel

BIND_IP = "10.10.50.10"
BIND_PORT = 4444


def main() -> None:
    channel = UDPChannel(BIND_IP, BIND_PORT, codec=XorBase64Codec())
    print(f"[*] UDP server listening on {BIND_IP}:{BIND_PORT} (Base64/XOR mode) ...")
    try:
        while True:
            payload, addr = channel.receive_message()
            text = payload.decode("utf-8", errors="replace")
            print(f"[+] From {addr[0]}:{addr[1]} ({len(payload)} B): {text[:120]}")
            reply = f"ACK_OK ({len(payload)} bytes received)".encode("utf-8")
            channel.send_message(addr, reply)
    except KeyboardInterrupt:
        print("\n[*] Server shutting down.")
    finally:
        channel.close()


if __name__ == "__main__":
    main()
