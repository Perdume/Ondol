"""udp_echo.py PORT: send every datagram back, until one says `stop`."""
import socket
import sys

s = socket.socket(type=socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    data, who = s.recvfrom(65536)
    if data == b"stop":
        break
    s.sendto(data, who)
