#!/usr/bin/env python3
# quick test for utils/cert_validator.py
import sys
import os

# Ensure the repo root is on sys.path so imports like "from utils..." work
REPO_ROOT = os.path.dirname(os.path.dirname(__file__))  # parent of scripts/
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from utils.cert_validator import validate_certificate, load_certificate
import os

base = os.path.join(REPO_ROOT, "certs")
ca = os.path.join(base, "ca_cert.pem")
server = os.path.join(base, "server_cert.pem")
client = os.path.join(base, "client_cert.pem")

for p in (ca, server, client):
    print("Exists:", p, os.path.exists(p))

print("\n-- server cert validation --")
print(validate_certificate(server, ca))

print("\n-- client cert validation --")
print(validate_certificate(client, ca))
