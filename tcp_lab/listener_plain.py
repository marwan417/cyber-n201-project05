from __future__ import annotations

import socket
import struct

HOST = "0.0.0.0"
PORT = 4444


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
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(1)
    print(f"[*] TCP Listener (PLAIN + Framing) listening on {HOST}:{PORT} ...")

    conn, addr = s.accept()
    print(f"[+] Connection from {addr[0]}:{addr[1]}")
    try:
        while True:
            cmd = input("shell_plain> ").strip()
            if not cmd:
                continue
            send_msg(conn, cmd.encode("utf-8"))
            if cmd.lower() == "exit":
                break
            raw_resp = recv_msg(conn)
            if raw_resp is None:
                print("[!] Connection closed by target.")
                break
            print(raw_resp.decode("utf-8", errors="replace"), end="")
    except KeyboardInterrupt:
        print("\n[*] Listener shutting down.")
    finally:
        conn.close()
        s.close()


if __name__ == "__main__":
    main()
