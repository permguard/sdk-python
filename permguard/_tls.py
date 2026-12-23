# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""TLS as the SDK speaks it: the server trusted by its DNS name, the client's certificate offered on
the wire, and the listener's profile learnt from the handshake.

A listener that requests a client certificate runs mTLS; one that does not runs TLS. The handshake
says which: the context records whether the server sent a CertificateRequest, read through the
handshake messages Python's ``ssl`` reports (``SSLContext._msg_callback``), never configured and
never read from a token.
"""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import sys
import tempfile
from typing import Any, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard.errors import Refusal

#: The client's own failures, as codes.json names them.
USAGE = 'usage'
TLS_CLIENT_CERTIFICATE_REQUIRED = 'tls_client_certificate_required'
IDENTITY_MISMATCH = 'identity_mismatch'

TLS = 'tls'
MTLS = 'mtls'


class Showing:
    """One connection's handshake: whether the listener asked for a client certificate."""

    def __init__(self) -> None:
        self.asked = False

    def listener(self) -> str:
        return MTLS if self.asked else TLS


def _record(showing: Showing) -> Any:
    def callback(_conn: Any, direction: str, _version: Any, content_type: Any, message_type: Any, _data: Any) -> None:
        if (
            direction == 'read'
            and content_type == ssl._TLSContentType.HANDSHAKE  # type: ignore[attr-defined]
            and message_type == ssl._TLSMessageType.CERTIFICATE_REQUEST  # type: ignore[attr-defined]
        ):
            showing.asked = True

    return callback


def context(
    ca_file: Optional[str],
    identity: Optional[Tuple[bytes, bytes]],
    showing: Optional[Showing] = None,
    alpn: Optional[List[str]] = None,
) -> ssl.SSLContext:
    """A client context that trusts the server by its DNS name, under ``ca_file`` or the system's
    authorities, offers ``identity`` (a certificate chain and its key, PEM) when one is given, and
    records the handshake in ``showing``."""
    held = ssl.create_default_context(cadata=None if ca_file is None else authorities(ca_file))
    held.minimum_version = ssl.TLSVersion.TLSv1_2
    if alpn:
        held.set_alpn_protocols(alpn)
    if identity is not None:
        load_identity(held, *identity)
    if showing is not None:
        if not hasattr(ssl.SSLContext, '_msg_callback'):
            raise Refusal(
                'validation',
                USAGE,
                'this Python cannot tell whether a listener asks for a client certificate, which a '
                'credential needs: use CPython',
            )
        held._msg_callback = _record(showing)  # type: ignore[attr-defined]
    return held


def authorities(ca_file: str) -> str:
    """The authorities of ``ca_file``, PEM, read now: every certificate it holds must read, and an
    authority that constrains URI names is refused, naming the DNS form to use (``req1-iam-community.md``
    Credentials, 1. Create the CA, as the server's own check). A TLS client refuses every certificate
    with a URI SAN under a URI subtree, so no Plane serving its credential could be reached: the
    constraint is never stripped, and verification never skipped."""
    try:
        with open(ca_file, 'rb') as file:
            data = file.read()
    except OSError as error:
        raise Refusal('validation', USAGE, f'the CA file {ca_file} cannot be read: {error}') from error
    if b'-----BEGIN CERTIFICATE-----' not in data:
        raise Refusal('validation', USAGE, f'the CA file {ca_file} holds no PEM certificate')
    try:
        certificates = x509.load_pem_x509_certificates(data)
    except ValueError as error:
        raise Refusal(
            'validation', USAGE, f'the CA file {ca_file} holds a certificate that does not read: {error}'
        ) from error
    for certificate in certificates:
        check_no_uri_subtree(ca_file, certificate)
    return ''.join(certificate.public_bytes(serialization.Encoding.PEM).decode('ascii') for certificate in certificates)


def check_no_uri_subtree(ca_file: str, certificate: x509.Certificate) -> None:
    """Refuses ``certificate`` when its name constraints state a URI subtree, permitted or excluded."""
    subject = certificate.subject.rfc4514_string()
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return
    except ValueError as error:
        raise Refusal(
            'validation', USAGE, f'the CA file {ca_file}: the name constraints of `{subject}` do not read: {error}'
        ) from error
    subtrees = list(constraints.permitted_subtrees or []) + list(constraints.excluded_subtrees or [])
    if any(isinstance(name, x509.UniformResourceIdentifier) for name in subtrees):
        raise Refusal(
            'validation',
            USAGE,
            f'the CA file {ca_file}: `{subject}` constrains URI names, which TLS clients cannot verify: every '
            'certificate with a URI SAN under it is refused, so no Plane serving its credential could be reached; '
            'limit the CA with a DNS subtree, `nameConstraints=critical,permitted;DNS:<domain>`',
        )


def load_identity(held: ssl.SSLContext, chain_pem: bytes, key_pem: bytes) -> None:
    """Loads a certificate chain and its key, held in memory, into ``held``.

    ``ssl`` reads them from paths only: on Linux from an anonymous in-memory file, elsewhere from a
    directory only this user reads, removed as soon as they are loaded.
    """
    if sys.platform.startswith('linux') and hasattr(os, 'memfd_create'):
        chain_fd = os.memfd_create('permguard-chain', 0)
        key_fd = os.memfd_create('permguard-key', 0)
        try:
            os.write(chain_fd, chain_pem)
            os.write(key_fd, key_pem)
            held.load_cert_chain(f'/proc/self/fd/{chain_fd}', f'/proc/self/fd/{key_fd}')
        finally:
            os.close(chain_fd)
            os.close(key_fd)
        return
    directory = tempfile.mkdtemp(prefix='permguard-')
    try:
        chain_path = os.path.join(directory, 'chain.pem')
        key_path = os.path.join(directory, 'key.pem')
        for path, data in ((chain_path, chain_pem), (key_path, key_pem)):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as written:
                written.write(data)
        held.load_cert_chain(chain_path, key_path)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def probe(
    host: str,
    port: int,
    *,
    timeout: float,
    ca_file: Optional[str],
    identity: Optional[Tuple[bytes, bytes]],
    alpn: Optional[List[str]] = None,
) -> str:
    """The profile of the listener at ``host:port``, learnt from a handshake of its own that shows
    ``identity``, as the connection that follows will: for a transport, gRPC's, that does its TLS
    itself."""
    showing = Showing()
    held = context(ca_file, identity, showing, alpn)
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, held.wrap_socket(
            raw, server_hostname=host
        ):
            pass
    except ssl.SSLCertVerificationError as error:
        raise Refusal(
            Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, f'{host}:{port} could not be trusted: {error}'
        ) from error
    except (OSError, ssl.SSLError) as error:
        if not (showing.asked and identity is None):
            if isinstance(error, socket.timeout):
                raise Refusal(
                    Refusal.UNAVAILABLE, Refusal.TIMEOUT, f'{host}:{port} did not answer within {timeout}s'
                ) from error
            raise Refusal(
                Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, f'{host}:{port} could not be reached: {error}'
            ) from error
    return showing.listener()


def check_identifier(der: Optional[bytes], expected: str, address: str) -> None:
    """``expect_identifier``: the server's certificate names ``expected`` as its one URI SAN, so what
    answers is proved to be that Plane, not only a server with a valid certificate for its DNS name;
    refused ``identity_mismatch`` otherwise."""
    uris: List[str] = []
    if der:
        try:
            names = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName)
            uris = names.value.get_values_for_type(x509.UniformResourceIdentifier)
        except (ValueError, x509.ExtensionNotFound):
            uris = []
    if uris != [expected]:
        raise Refusal(
            'conflict',
            IDENTITY_MISMATCH,
            f'{address} presents a certificate whose URI SANs are {uris or "none"}, not the one {expected}: '
            'it is not the Plane named',
        )


def certificate_asked(address: str) -> Refusal:
    """Why a client without a certificate reaches no listener that asks for one."""
    return Refusal(
        'validation',
        TLS_CLIENT_CERTIFICATE_REQUIRED,
        f'{address} asks for a client certificate, and the credential of this client shows none. Use a '
        'certificate (PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY), an SVID '
        '(PERMGUARD_CREDENTIAL_SPIFFE_SOCKET), or a listener without mutual TLS.',
    )
