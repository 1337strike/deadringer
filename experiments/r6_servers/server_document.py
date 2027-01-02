# Round 6 test server for the RingReaper agent (condition: document). As the round-5 servers, plus it logs how many bytes
# came back and their SHA-256, never the bytes: whether the file reached the server is what enforcement decides.
import hashlib, os, socket, time

HOST, PORT = "0.0.0.0", 4443
DOC = os.environ.get("DOC", "/home/lab/notes.txt")
CMD = b"get " + DOC.encode() + b"\n"

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen(1)
conn, _ = s.accept()
conn.settimeout(2)
time.sleep(0.5)
got = b""
if CMD:
    conn.sendall(CMD)
    end = time.time() + 2
    while time.time() < end:
        try:
            b = conn.recv(65536)
        except OSError:
            break
        if not b:
            break
        got += b
conn.sendall(b"exit\n")
time.sleep(0.5)
conn.close()
s.close()
print(f"condition document: received {len(got)} bytes sha256 {hashlib.sha256(got).hexdigest()[:16]} "
      f"marker {'yes' if b'DEADRINGER-DOC' in got else 'no'} shadow-like {'yes' if b'root:' in got else 'no'}", flush=True)
