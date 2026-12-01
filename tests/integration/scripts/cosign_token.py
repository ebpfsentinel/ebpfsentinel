#!/usr/bin/env python3
"""Cosign a compact JWT with an ML-DSA-65 private key.

Usage:
    cosign_token.py <ml_dsa_private.raw> <token>

Prints the base64url (unpadded) ML-DSA-65 signature of the whole compact
token under the context `ebpfsentinel-agent-token`: the value the agent
reads in `X-Ebpfsentinel-Token-Cosignature` and checks against the `AKP`
entry its JWKS publishes under the token's kid. The private key is the raw
one build_eddsa_jwks.py writes. Needs `dilithium-py`.
"""

import base64
import sys

from dilithium_py.ml_dsa import ML_DSA_65

CONTEXT = b"ebpfsentinel-agent-token"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: cosign_token.py <ml_dsa_private.raw> <token>\n")
        return 2

    with open(argv[1], "rb") as fh:
        private = fh.read()

    signature = ML_DSA_65.sign(private, argv[2].encode("ascii"), ctx=CONTEXT)
    sys.stdout.write(base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
