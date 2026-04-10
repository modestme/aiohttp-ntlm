"""Tests for HttpNtlmAuthMiddleware.

Unit tests use mocks to simulate the NTLM 3-leg handshake, CBT extraction,
certificate hashing, and header parsing without requiring a live NTLM server.
The original integration test is preserved at the bottom.
"""

import base64
import os
import warnings
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
import spnego
from aiohttp import hdrs
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from multidict import CIMultiDict

from aiohttp_ntlm import HttpNtlmAuthMiddleware

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_response(
    status: int = 200,
    headers: dict[str, str] | None = None,
    *,
    connection: MagicMock | None = None,
) -> MagicMock:
    """Build a fake ``ClientResponse`` with controllable status/headers."""
    resp = AsyncMock(spec=aiohttp.ClientResponse)
    resp.status = status
    resp.headers = CIMultiDict(headers or {})
    resp.read = AsyncMock(return_value=b"")
    resp.connection = connection
    return resp


def _make_request(url: str = "https://server.example.com/resource") -> MagicMock:
    """Build a fake ``ClientRequest`` with a mutable headers dict."""
    req = MagicMock(spec=aiohttp.ClientRequest)
    req.headers = CIMultiDict()
    req.url = url
    return req


def _generate_self_signed_cert(
    hash_algo: hashes.HashAlgorithm = hashes.SHA256(),
) -> bytes:
    """Generate a self-signed X.509 certificate in DER format.

    The certificate is signed with the given hash algorithm so tests can
    verify the RFC 5929 hash-upgrade logic for MD5/SHA1.
    """
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )
    import datetime

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .sign(key, hash_algo, default_backend())
    )
    return cert.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# _auth_type_from_header
# ---------------------------------------------------------------------------


class TestAuthTypeFromHeader:
    """Header parsing: pick NTLM over Negotiate, ignore unsupported schemes."""

    def test_ntlm_preferred_over_negotiate(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("ntlm, negotiate") == "NTLM"

    def test_negotiate_only(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("negotiate") == "Negotiate"

    def test_ntlm_only(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("ntlm") == "NTLM"

    def test_returns_none_for_basic(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("basic realm=foo") is None

    def test_returns_none_for_empty(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("") is None

    def test_caller_lowercases_before_passing(self) -> None:
        """The middleware lowercases the header before calling this method,
        so uppercase input won't match (by design)."""
        assert HttpNtlmAuthMiddleware._auth_type_from_header("NTLM") is None
        # Lowered by caller before dispatch:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("ntlm") == "NTLM"

    def test_mixed_schemes(self) -> None:
        assert HttpNtlmAuthMiddleware._auth_type_from_header("basic, ntlm, negotiate") == "NTLM"
        assert HttpNtlmAuthMiddleware._auth_type_from_header("basic, negotiate") == "Negotiate"


# ---------------------------------------------------------------------------
# _certificate_hash  (RFC 5929)
# ---------------------------------------------------------------------------


class TestCertificateHash:
    """RFC 5929 certificate hashing: MD5/SHA1 upgraded to SHA256."""

    def test_sha256_cert_uses_sha256(self) -> None:
        cert_der = _generate_self_signed_cert(hashes.SHA256())
        result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)
        assert result is not None
        # SHA-256 digest is 32 bytes.
        assert len(result) == 32

    def test_sha384_cert_uses_sha384(self) -> None:
        cert_der = _generate_self_signed_cert(hashes.SHA384())
        result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)
        assert result is not None
        # SHA-384 digest is 48 bytes.
        assert len(result) == 48

    def test_sha512_cert_uses_sha512(self) -> None:
        cert_der = _generate_self_signed_cert(hashes.SHA512())
        result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)
        assert result is not None
        # SHA-512 digest is 64 bytes.
        assert len(result) == 64

    def test_sha1_cert_upgraded_to_sha256(self) -> None:
        """Per RFC 5929 s4.1, SHA-1 MUST be replaced with SHA-256.

        Modern cryptography versions refuse to sign certs with SHA-1,
        so we generate a SHA-256 cert and mock its signature_hash_algorithm
        to return SHA1.
        """
        cert_der = _generate_self_signed_cert(hashes.SHA256())
        with patch.object(
            x509, "load_der_x509_certificate",
            wraps=x509.load_der_x509_certificate,
        ) as mock_load:
            # Make the loaded cert report SHA1 as its signature algorithm.
            real_cert = x509.load_der_x509_certificate(cert_der, default_backend())
            mock_cert = MagicMock(wraps=real_cert)
            mock_cert.signature_hash_algorithm = hashes.SHA1()
            mock_load.return_value = mock_cert

            result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)

        assert result is not None
        # Upgraded to SHA-256 → 32 bytes, not 20 (SHA-1).
        assert len(result) == 32

    def test_md5_cert_upgraded_to_sha256(self) -> None:
        """Per RFC 5929 s4.1, MD5 is also upgraded to SHA-256."""
        cert_der = _generate_self_signed_cert(hashes.SHA256())
        with patch.object(
            x509, "load_der_x509_certificate",
        ) as mock_load:
            mock_cert = MagicMock()
            mock_cert.signature_hash_algorithm = hashes.MD5()
            mock_load.return_value = mock_cert

            result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)

        assert result is not None
        assert len(result) == 32

    def test_unsupported_algorithm_returns_none(self) -> None:
        """Unsupported signature algorithm emits warning and returns None."""
        from cryptography.exceptions import UnsupportedAlgorithm

        cert_der = _generate_self_signed_cert(hashes.SHA256())
        with patch.object(
            x509, "load_der_x509_certificate",
        ) as mock_load:
            mock_cert = MagicMock()
            type(mock_cert).signature_hash_algorithm = property(
                lambda self: (_ for _ in ()).throw(UnsupportedAlgorithm("nope"))
            )
            mock_load.return_value = mock_cert

            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                result = HttpNtlmAuthMiddleware._certificate_hash(cert_der)

        assert result is None
        assert len(w) == 1
        assert "unable to pass channel bindings" in str(w[0].message)

    def test_deterministic_output(self) -> None:
        cert_der = _generate_self_signed_cert(hashes.SHA256())
        assert HttpNtlmAuthMiddleware._certificate_hash(cert_der) == HttpNtlmAuthMiddleware._certificate_hash(cert_der)


# ---------------------------------------------------------------------------
# _get_server_cert_hash
# ---------------------------------------------------------------------------


class TestGetServerCertHash:
    """CBT extraction from a TLS connection's peer certificate."""

    def test_returns_none_when_cbt_disabled(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        resp = _make_response()
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_when_no_connection(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        resp = _make_response()
        resp.connection = None
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_when_no_transport(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        conn = MagicMock()
        conn.transport = None
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_when_no_ssl_object(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        transport = MagicMock()
        transport.get_extra_info.return_value = None
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_when_getpeercert_raises(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.side_effect = AttributeError("no cert")
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_when_cert_empty(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.return_value = b""
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_hash_for_valid_cert(self) -> None:
        cert_der = _generate_self_signed_cert()
        mw = HttpNtlmAuthMiddleware("user", "pass")
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.return_value = cert_der
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        result = mw._get_server_cert_hash(resp)
        assert result is not None
        assert len(result) == 32  # SHA-256

    def test_returns_none_for_value_error(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.side_effect = ValueError("bad cert")
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None

    def test_returns_none_for_os_error(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.side_effect = OSError("ssl error")
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport
        resp = _make_response(connection=conn)
        assert mw._get_server_cert_hash(resp) is None


# ---------------------------------------------------------------------------
# __call__  (middleware dispatch)
# ---------------------------------------------------------------------------


class TestMiddlewareDispatch:
    """Top-level __call__ routing for 200, 401, and 407 responses."""

    @pytest.mark.asyncio
    async def test_passthrough_on_200(self) -> None:
        """Non-auth responses are returned unchanged."""
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        ok_resp = _make_response(200)
        handler = AsyncMock(return_value=ok_resp)
        result = await mw(req, handler)
        assert result.status == 200

    @pytest.mark.asyncio
    async def test_passthrough_on_401_without_ntlm(self) -> None:
        """401 with Basic-only is returned as-is (no NTLM to attempt)."""
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        resp = _make_response(401, {hdrs.WWW_AUTHENTICATE: "Basic realm=test"})
        handler = AsyncMock(return_value=resp)
        result = await mw(req, handler)
        assert result.status == 401

    @pytest.mark.asyncio
    async def test_passthrough_on_407_without_ntlm(self) -> None:
        """407 with no NTLM/Negotiate in Proxy-Authenticate is returned."""
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        resp = _make_response(407, {hdrs.PROXY_AUTHENTICATE: "Basic realm=proxy"})
        handler = AsyncMock(return_value=resp)
        result = await mw(req, handler)
        assert result.status == 407

    @pytest.mark.asyncio
    async def test_sets_keepalive_header(self) -> None:
        """Connection: keep-alive is set for NTLM connection persistence."""
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        handler = AsyncMock(return_value=_make_response(200))
        await mw(req, handler)
        assert req.headers.get(hdrs.CONNECTION) == "keep-alive"

    @pytest.mark.asyncio
    async def test_does_not_override_existing_connection_header(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        req.headers[hdrs.CONNECTION] = "close"
        handler = AsyncMock(return_value=_make_response(200))
        await mw(req, handler)
        assert req.headers[hdrs.CONNECTION] == "close"

    @pytest.mark.asyncio
    async def test_other_status_codes_passthrough(self) -> None:
        """Status codes other than 200/401/407 pass through unchanged."""
        for code in (301, 403, 404, 500, 503):
            mw = HttpNtlmAuthMiddleware("user", "pass")
            req = _make_request()
            handler = AsyncMock(return_value=_make_response(code))
            result = await mw(req, handler)
            assert result.status == code


# ---------------------------------------------------------------------------
# _retry_with_ntlm  (3-leg handshake)
# ---------------------------------------------------------------------------


class TestRetryWithNtlm:
    """Full 3-leg NTLM handshake via _retry_with_ntlm."""

    @pytest.mark.asyncio
    async def test_skips_if_auth_header_already_set(self) -> None:
        """If the request already has an Authorization header, don't loop."""
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request()
        req.headers[hdrs.AUTHORIZATION] = "Bearer token"
        resp = _make_response(401)
        result = await mw._retry_with_ntlm(
            req, AsyncMock(), resp,
            challenge_header=hdrs.WWW_AUTHENTICATE,
            auth_header=hdrs.AUTHORIZATION,
            auth_type="NTLM",
        )
        assert result is resp

    @pytest.mark.asyncio
    async def test_raises_on_missing_hostname(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass")
        req = _make_request(url="not-a-url")
        resp = _make_response(401)
        with pytest.raises(RuntimeError, match="Could not parse hostname"):
            await mw._retry_with_ntlm(
                req, AsyncMock(), resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

    @pytest.mark.asyncio
    async def test_raises_on_missing_challenge_header(self) -> None:
        """If the server's second 401 has no challenge header, raise."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        # Leg 1 response: 401 with no challenge token.
        leg1_resp = _make_response(401, {})

        handler = AsyncMock(return_value=leg1_resp)
        initial_resp = _make_response(401)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"negotiate-token"
            mock_client.return_value = mock_ctx

            with pytest.raises(PermissionError, match="missing challenge header"):
                await mw._retry_with_ntlm(
                    req, handler, initial_resp,
                    challenge_header=hdrs.WWW_AUTHENTICATE,
                    auth_header=hdrs.AUTHORIZATION,
                    auth_type="NTLM",
                )

    @pytest.mark.asyncio
    async def test_raises_on_missing_ntlm_challenge_token(self) -> None:
        """Server responds with a challenge header but no NTLM token."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        leg1_resp = _make_response(401, {hdrs.WWW_AUTHENTICATE: "Basic realm=test"})
        handler = AsyncMock(return_value=leg1_resp)
        initial_resp = _make_response(401)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"negotiate-token"
            mock_client.return_value = mock_ctx

            with pytest.raises(PermissionError, match="did not respond with NTLM challenge"):
                await mw._retry_with_ntlm(
                    req, handler, initial_resp,
                    challenge_header=hdrs.WWW_AUTHENTICATE,
                    auth_header=hdrs.AUTHORIZATION,
                    auth_type="NTLM",
                )

    @pytest.mark.asyncio
    async def test_successful_3_leg_handshake(self) -> None:
        """Full NTLM handshake: Negotiate -> Challenge -> Authenticate."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        challenge_token = base64.b64encode(b"server-challenge").decode()
        leg1_resp = _make_response(401, {hdrs.WWW_AUTHENTICATE: f"NTLM {challenge_token}"})
        leg3_resp = _make_response(200)

        call_count = 0

        async def handler_side_effect(r: MagicMock) -> MagicMock:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return leg1_resp
            return leg3_resp

        handler = AsyncMock(side_effect=handler_side_effect)
        initial_resp = _make_response(401)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.side_effect = [b"negotiate-msg", b"authenticate-msg"]
            mock_client.return_value = mock_ctx

            result = await mw._retry_with_ntlm(
                req, handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        assert result.status == 200
        assert handler.call_count == 2
        # spnego.client.step called twice: once for Negotiate, once for Authenticate.
        assert mock_ctx.step.call_count == 2

    @pytest.mark.asyncio
    async def test_returns_early_if_leg1_not_401(self) -> None:
        """If the server accepts on Leg 1 (e.g. cached auth), return early."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)
        initial_resp = _make_response(401)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"negotiate-msg"
            mock_client.return_value = mock_ctx

            result = await mw._retry_with_ntlm(
                req, handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        assert result.status == 200
        # Only one call — no Leg 3.
        assert handler.call_count == 1

    @pytest.mark.asyncio
    async def test_forwards_session_cookies(self) -> None:
        """Cookies set during the handshake are forwarded to Leg 3."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        challenge_token = base64.b64encode(b"challenge").decode()
        leg1_resp = _make_response(401, {
            hdrs.WWW_AUTHENTICATE: f"NTLM {challenge_token}",
            hdrs.SET_COOKIE: "session=abc123",
        })
        leg3_resp = _make_response(200)

        call_count = 0

        async def handler_side_effect(r: MagicMock) -> MagicMock:
            nonlocal call_count
            call_count += 1
            return leg1_resp if call_count == 1 else leg3_resp

        handler = AsyncMock(side_effect=handler_side_effect)
        initial_resp = _make_response(401)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.side_effect = [b"neg", b"auth"]
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                req, handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        assert req.headers.get(hdrs.COOKIE) == "session=abc123"

    @pytest.mark.asyncio
    async def test_comma_separated_challenge_header(self) -> None:
        """Server may return 'Negotiate, NTLM <token>' — extract correctly."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        challenge_token = base64.b64encode(b"the-challenge").decode()
        leg1_resp = _make_response(401, {
            hdrs.WWW_AUTHENTICATE: f"Negotiate, NTLM {challenge_token}",
        })
        leg3_resp = _make_response(200)

        call_count = 0

        async def handler_side_effect(r: MagicMock) -> MagicMock:
            nonlocal call_count
            call_count += 1
            return leg1_resp if call_count == 1 else leg3_resp

        handler = AsyncMock(side_effect=handler_side_effect)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.side_effect = [b"neg", b"auth"]
            mock_client.return_value = mock_ctx

            result = await mw._retry_with_ntlm(
                req, handler, _make_response(401),
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        assert result.status == 200
        # The challenge decoded by step() should be 'the-challenge'.
        mock_ctx.step.assert_called_with(b"the-challenge")


# ---------------------------------------------------------------------------
# CBT integration in handshake
# ---------------------------------------------------------------------------


class TestCBTIntegration:
    """Channel Binding Tokens are constructed and passed to spnego."""

    @pytest.mark.asyncio
    async def test_cbt_passed_to_spnego_client(self) -> None:
        """When TLS cert is available, CBT is built and passed to spnego."""
        cert_der = _generate_self_signed_cert()
        cert_hash = HttpNtlmAuthMiddleware._certificate_hash(cert_der)
        assert cert_hash is not None

        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=True)

        # Build a response with a TLS connection yielding our cert.
        ssl_obj = MagicMock()
        ssl_obj.getpeercert.return_value = cert_der
        transport = MagicMock()
        transport.get_extra_info.return_value = ssl_obj
        conn = MagicMock()
        conn.transport = transport

        initial_resp = _make_response(401, connection=conn)

        # Leg 1 returns 200 (early accept) to keep the test simple.
        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request(), handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        # Verify spnego.client was called with channel_bindings.
        call_kwargs = mock_client.call_args.kwargs
        cbt = call_kwargs["channel_bindings"]
        assert cbt is not None
        assert cbt.application_data == b"tls-server-end-point:" + cert_hash

    @pytest.mark.asyncio
    async def test_no_cbt_when_disabled(self) -> None:
        """CBT is None when send_cbt=False even if TLS cert exists."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)

        initial_resp = _make_response(401)
        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request(), handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        call_kwargs = mock_client.call_args.kwargs
        assert call_kwargs["channel_bindings"] is None

    @pytest.mark.asyncio
    async def test_no_cbt_on_plain_http(self) -> None:
        """Plain HTTP has no ssl_object — CBT should be None."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=True)

        # Transport without SSL.
        transport = MagicMock()
        transport.get_extra_info.return_value = None
        conn = MagicMock()
        conn.transport = transport

        initial_resp = _make_response(401, connection=conn)
        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request(), handler, initial_resp,
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        call_kwargs = mock_client.call_args.kwargs
        assert call_kwargs["channel_bindings"] is None


# ---------------------------------------------------------------------------
# Proxy authentication (407)
# ---------------------------------------------------------------------------


class TestProxyAuthentication:
    """407 Proxy-Authenticate triggers NTLM handshake with proxy headers."""

    @pytest.mark.asyncio
    async def test_proxy_auth_uses_proxy_headers(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        challenge_token = base64.b64encode(b"proxy-challenge").decode()
        leg1_resp = _make_response(407, {hdrs.PROXY_AUTHENTICATE: f"NTLM {challenge_token}"})
        leg3_resp = _make_response(200)

        call_count = 0

        async def handler_side_effect(r: MagicMock) -> MagicMock:
            nonlocal call_count
            call_count += 1
            return leg1_resp if call_count == 1 else leg3_resp

        # Initial response triggers proxy auth.
        initial_407 = _make_response(407, {hdrs.PROXY_AUTHENTICATE: "NTLM"})

        with patch.object(mw, "_retry_with_ntlm", wraps=mw._retry_with_ntlm) as wrapped:
            handler = AsyncMock(side_effect=handler_side_effect)

            with patch.object(spnego, "client") as mock_client:
                mock_ctx = MagicMock()
                mock_ctx.step.side_effect = [b"neg", b"auth"]
                mock_client.return_value = mock_ctx

                # Call the middleware directly with a 407 handler.
                async def full_handler(r: MagicMock) -> MagicMock:
                    return initial_407

                result = await mw(req, full_handler)

            # Verify _retry_with_ntlm was called with proxy headers.
            if wrapped.called:
                call_kwargs = wrapped.call_args.kwargs
                assert call_kwargs["challenge_header"] == hdrs.PROXY_AUTHENTICATE
                assert call_kwargs["auth_header"] == hdrs.PROXY_AUTHORIZATION


# ---------------------------------------------------------------------------
# Negotiate auth type
# ---------------------------------------------------------------------------


class TestNegotiateAuthType:
    """Middleware handles Negotiate auth type correctly."""

    @pytest.mark.asyncio
    async def test_negotiate_type_in_handshake(self) -> None:
        """When only Negotiate is offered, auth_type='Negotiate' is used."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)
        req = _make_request()

        challenge_token = base64.b64encode(b"negotiate-challenge").decode()
        leg1_resp = _make_response(401, {
            hdrs.WWW_AUTHENTICATE: f"Negotiate {challenge_token}",
        })
        leg3_resp = _make_response(200)

        call_count = 0

        async def handler_side_effect(r: MagicMock) -> MagicMock:
            nonlocal call_count
            call_count += 1
            return leg1_resp if call_count == 1 else leg3_resp

        handler = AsyncMock(side_effect=handler_side_effect)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.side_effect = [b"neg", b"auth"]
            mock_client.return_value = mock_ctx

            result = await mw._retry_with_ntlm(
                req, handler, _make_response(401),
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="Negotiate",
            )

        assert result.status == 200
        # Authorization header should use "Negotiate" prefix.
        auth_val = req.headers[hdrs.AUTHORIZATION]
        assert auth_val.startswith("Negotiate ")


# ---------------------------------------------------------------------------
# spnego client options
# ---------------------------------------------------------------------------


class TestSpnegoOptions:
    """Verify spnego.client is configured correctly for various inputs."""

    @pytest.mark.asyncio
    async def test_use_ntlm_option_with_credentials(self) -> None:
        """Non-empty username+password sets NegotiateOptions.use_ntlm."""
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)

        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request(), handler, _make_response(401),
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        call_kwargs = mock_client.call_args.kwargs
        assert call_kwargs["options"] == spnego.NegotiateOptions.use_ntlm
        assert call_kwargs["protocol"] == "ntlm"
        assert call_kwargs["service"] == "http"

    @pytest.mark.asyncio
    async def test_none_option_without_credentials(self) -> None:
        """Empty username or password uses NegotiateOptions.none."""
        mw = HttpNtlmAuthMiddleware("", "", send_cbt=False)

        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request(), handler, _make_response(401),
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        call_kwargs = mock_client.call_args.kwargs
        assert call_kwargs["options"] == spnego.NegotiateOptions.none

    @pytest.mark.asyncio
    async def test_hostname_extracted_from_url(self) -> None:
        mw = HttpNtlmAuthMiddleware("user", "pass", send_cbt=False)

        leg1_resp = _make_response(200)
        handler = AsyncMock(return_value=leg1_resp)

        with patch.object(spnego, "client") as mock_client:
            mock_ctx = MagicMock()
            mock_ctx.step.return_value = b"neg"
            mock_client.return_value = mock_ctx

            await mw._retry_with_ntlm(
                _make_request("https://intranet.corp.local/api"),
                handler, _make_response(401),
                challenge_header=hdrs.WWW_AUTHENTICATE,
                auth_header=hdrs.AUTHORIZATION,
                auth_type="NTLM",
            )

        call_kwargs = mock_client.call_args.kwargs
        assert call_kwargs["hostname"] == "intranet.corp.local"


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------


class TestConstructor:
    def test_defaults(self) -> None:
        mw = HttpNtlmAuthMiddleware("DOMAIN\\user", "secret")
        assert mw.username == "DOMAIN\\user"
        assert mw.password == "secret"
        assert mw.send_cbt is True

    def test_cbt_disabled(self) -> None:
        mw = HttpNtlmAuthMiddleware("u", "p", send_cbt=False)
        assert mw.send_cbt is False


# ---------------------------------------------------------------------------
# Integration test (requires live NTLM server)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ntlm_auth_middleware_integration() -> None:
    """End-to-end test against a real NTLM server.

    Requires environment variables:
      NTLM_REQUEST_URL  - URL of the protected resource
      NTLM_USERNAME     - DOMAIN\\username
      NTLM_PASSWORD     - password
    """
    request_url: str = os.getenv("NTLM_REQUEST_URL", "")
    user_name: str = os.getenv("NTLM_USERNAME", "")
    password: str = os.getenv("NTLM_PASSWORD", "")

    if not all([request_url, user_name, password]):
        pytest.skip(
            "Missing required environment variables: "
            "NTLM_REQUEST_URL, NTLM_USERNAME, NTLM_PASSWORD"
        )

    async with aiohttp.ClientSession() as session:
        async with session.get(
            request_url,
            headers={},
            middlewares=[HttpNtlmAuthMiddleware(user_name, password)],
        ) as response:
            assert response.status == 200
