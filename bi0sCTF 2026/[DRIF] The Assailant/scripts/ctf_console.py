import socket,sys,threading
host=sys.argv[1]
port=int(sys.argv[2])
sock=socket.create_connection((host,port),timeout=10)
sock.settimeout(None)
print(f"[connected {host}:{port}]",flush=True)
def receive():
    try:
        while True:
            data=sock.recv(4096)
            if not data:
                print("\n[server closed]",flush=True)
                return
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    except Exception as exc:
        print(f"\n[receive error: {exc}]",flush=True)
threading.Thread(target=receive,daemon=True).start()
try:
    for line in sys.stdin.buffer:
        sock.sendall(line)
finally:
    sock.close()

