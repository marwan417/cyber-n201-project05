from __future__ import annotations

import socket
import struct
from seclab_codec import SecLabCodec

HOST = "0.0.0.0"
PORT = 4445


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def send_msg(sock: socket.socket, payload: bytes) -> None:
    header = struct.pack("!I", len(payload))
    sock.sendall(header + payload)


def recv_msg(sock: socket.socket) -> bytes | None:
    header = recv_exact(sock, 4)
    if header is None:
        return None
    (msg_len,) = struct.unpack("!I", header)
    return recv_exact(sock, msg_len)


def main() -> None:
    codec = SecLabCodec(channel="TCP")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(1)
    print(f"[*] TCP Listener listening on {HOST}:{PORT} (SecLabCodec + Framing) ...")

    conn, addr = s.accept()
    print(f"[+] Connection from {addr[0]}:{addr[1]}")
    try:
        while True:
            cmd = input("shell_seclab> ").strip()
            if not cmd:
                continue
            encoded_cmd = codec.encode(cmd)
            send_msg(conn, encoded_cmd)
            if cmd.lower() == "exit":
                break
            raw_resp = recv_msg(conn)
            if raw_resp is None:
                print("[!] Connection closed by target.")
                break
            decoded = codec.decode(raw_resp).decode("utf-8", errors="replace")
            print(decoded, end="" if decoded.endswith("\n") else "\n")
    except KeyboardInterrupt:
        print("\n[*] Listener shutting down.")
    finally:
        conn.close()
        s.close()


if __name__ == "__main__":
    main()
