"""Post-quantum key exchange (X25519MLKEM768) for TLS; import before ssl."""

import os
import sys

PQ_OPENSSL_CONF = "/etc/ssl/openssl-pluggie-pq.cnf"

if "_ssl" in sys.modules or "_hashlib" in sys.modules:
    raise ImportError("pq_tls must be imported before ssl")

os.environ["OPENSSL_CONF"] = PQ_OPENSSL_CONF
import ssl  # noqa: E402

# OpenSSL reads the configuration once; child processes keep the default
ssl.create_default_context()
del os.environ["OPENSSL_CONF"]
