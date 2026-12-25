"""fetch.py URL CAFILE: download with Python's own TLS client; print status, size and SHA-256, or why not."""
import hashlib
import ssl
import sys
import urllib.error
import urllib.request

context = ssl.create_default_context(cafile=sys.argv[2])
context.minimum_version = ssl.TLSVersion.TLSv1_3
try:
    with urllib.request.urlopen(sys.argv[1], context=context, timeout=300) as r:
        data = r.read()
    print(r.status, len(data), hashlib.sha256(data).hexdigest())
except urllib.error.URLError as e:
    if not isinstance(e.reason, ssl.SSLCertVerificationError):
        raise
    print("refused", e.reason.verify_code, e.reason.verify_message)
