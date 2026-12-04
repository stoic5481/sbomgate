"""Verify the proxy is listening and rejects non-CONNECT traffic."""
import socket

with socket.create_connection(('127.0.0.1', 3128), timeout=2) as connection:
    connection.sendall(b'GET http://pypi.org/ HTTP/1.1\r\nHost: pypi.org\r\nConnection: close\r\n\r\n')
    status = connection.recv(4096).split(b'\r\n', 1)[0]
    if b' 403 ' not in status:
        raise SystemExit('Gateway must reject plain HTTP')
