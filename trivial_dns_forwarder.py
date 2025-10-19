# https://github.com/tigerlyb/DNS-Proxy-Server-in-Python/blob/master/DNSProxyServer.py

import socket

LOCAL_IP = '10.0.0.5' 
LOCAL_PORT = 53
UPSTREAM_IP = '8.8.8.8' 
UPSTREAM_PORT = 53
BUFFER_SIZE = 512

print(f"Starting DNS Forwarder on {LOCAL_IP}:{LOCAL_PORT}, forwarding to {UPSTREAM_IP}...")

try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOCAL_IP, LOCAL_PORT))

    print("DNS Forwarder is now listening...")

    while True:
        data, client_address = sock.recvfrom(BUFFER_SIZE)
        sock.sendto(data, (UPSTREAM_IP, UPSTREAM_PORT))
        response, _ = sock.recvfrom(BUFFER_SIZE)
        sock.sendto(response, client_address)
        
        print(f"Query from {client_address[0]} forwarded and response sent.")
except Exception as e:
    print(f"\nAn error occurred: {e}")
finally:
    if 'sock' in locals():
        sock.close()
        print("Socket closed.")