"""Reject ambient identity, proxy and trust settings on the send path."""

import os


def unsafe_environment(environ=None) -> bool:
    for key in os.environ if environ is None else environ:
        name = key.upper()
        if name.startswith(("AZURE_", "IDENTITY_", "MSI_", "IMDS_")) or name in {
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "SSLKEYLOGFILE",
            "NETRC",
            "OPENSSL_CONF",
            "OPENSSL_MODULES",
            "MSAL_FORCE_REGION",
        }:
            return True
    return False
