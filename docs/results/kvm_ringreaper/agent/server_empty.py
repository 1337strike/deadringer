import socket, time

HOST, PORT = "0.0.0.0", 4443

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen(1)
conn, _ = s.accept()
time.sleep(0.5)
conn.sendall(b"exit\n")
time.sleep(0.5)
conn.close()
s.close()
