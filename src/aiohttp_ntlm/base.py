"""NTLM authentication middleware for aiohttp.

Implements the NTLM 3-leg handshake as an aiohttp client middleware,
supporting both server (HTTP 401) and proxy (HTTP 407) authentication
with optional Channel Binding Tokens (CBT / EPA).

The handshake proceeds as follows::

    Client                              Server
      │  GET /resource                    │
      │ ──────────────────────────────▶   │
      │  401 + WWW-Authenticate: NTLM    │
      │ ◀──────────────────────────────   │
      │                                   │
      │  Leg 1: Authorization: NTLM <negotiate>
      │ ──────────────────────────────▶   │
      │  401 + WWW-Authenticate: NTLM <challenge>
      │ ◀──────────────────────────────   │
      │                                   │
      │  Leg 3: Authorization: NTLM <authenticate>
      │ ──────────────────────────────▶   │
      │  200 OK                           │
      │ ◀──────────────────────────────   │

All three legs MUST share the same TCP connection (``Connection: keep-alive``),
because NTLM authenticates the connection, not individual requests.

References:
    - MS-NLMP: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp
    - RFC 5929 (Channel Bindings): https://tools.ietf.org/html/rfc5929
    - requests-ntlm (sync inspiration): https://github.com/requests/requests-ntlm
"""

import base64
import warnings
from urllib.parse import urlparse

import spnego
import spnego.channel_bindings
from aiohttp import ClientHandlerType, ClientRequest, ClientResponse, hdrs
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes


class HttpNtlmAuthMiddleware:
    """aiohttp client middleware that transparently performs NTLM authentication.

    Usage::

        middleware = HttpNtlmAuthMiddleware("DOMAIN\\\\user", "password")
        async with session.get(url, middlewares=[middleware]) as resp:
            ...

    Args:
        username: NTLM username, typically ``DOMAIN\\user`` or ``user@domain``.
        password: NTLM password in plain text.
        send_cbt: Whether to attach Channel Binding Tokens (aka Extended
            Protection for Authentication) to the NTLM handshake. CBT binds
            the authentication to the TLS channel, mitigating relay attacks.
            Enabled by default; disable if the server does not support EPA
            or you are connecting over plain HTTP.
    """

    def __init__(
        self,
        username: str,
        password: str,
        *,
        send_cbt: bool = True,
    ):
        self.username: str = username
        self.password: str = password
        self.send_cbt: bool = send_cbt

    async def __call__(
        self,
        req: ClientRequest,
        handler: ClientHandlerType,
    ) -> ClientResponse:
        """Middleware entry point invoked by aiohttp for every request.

        Sends the request as-is. If the server responds with 401 (server auth)
        or 407 (proxy auth) *and* advertises NTLM or Negotiate, the middleware
        performs the full NTLM handshake and returns the final response.

        Non-NTLM 401/407 responses and all other status codes are returned
        unchanged so other middleware or application code can handle them.
        """
        # NTLM authenticates the TCP connection, not individual requests,
        # so the connection must stay alive across the three legs.
        req.headers.setdefault(hdrs.CONNECTION, "keep-alive")
        resp = await handler(req)

        if resp.status == 401:
            www = resp.headers.get(hdrs.WWW_AUTHENTICATE, "").lower()
            auth_type = self._auth_type_from_header(www)
            if auth_type is not None:
                return await self._retry_with_ntlm(
                    req,
                    handler,
                    resp,
                    challenge_header=hdrs.WWW_AUTHENTICATE,
                    auth_header=hdrs.AUTHORIZATION,
                    auth_type=auth_type,
                )
            return resp

        if resp.status == 407:
            proxy = resp.headers.get(hdrs.PROXY_AUTHENTICATE, "").lower()
            auth_type = self._auth_type_from_header(proxy)
            if auth_type is not None:
                return await self._retry_with_ntlm(
                    req,
                    handler,
                    resp,
                    challenge_header=hdrs.PROXY_AUTHENTICATE,
                    auth_header=hdrs.PROXY_AUTHORIZATION,
                    auth_type=auth_type,
                )
            return resp

        return resp

    async def _retry_with_ntlm(
        self,
        req: ClientRequest,
        handler: ClientHandlerType,
        resp: ClientResponse,
        *,
        challenge_header: str,
        auth_header: str,
        auth_type: str,
    ) -> ClientResponse:
        """Execute the 3-leg NTLM handshake and return the authenticated response.

        Inspired by ``requests_ntlm.HttpNtlmAuth.retry_using_http_NTLM_auth``.

        Args:
            req: The original client request (headers are mutated in-place).
            handler: aiohttp handler to re-send the request on the same connection.
            resp: The initial 401/407 response that triggered authentication.
            challenge_header: Response header carrying the server challenge
                (``WWW-Authenticate`` for 401, ``Proxy-Authenticate`` for 407).
            auth_header: Request header for the client token
                (``Authorization`` for 401, ``Proxy-Authorization`` for 407).
            auth_type: ``"NTLM"`` or ``"Negotiate"`` — the scheme prefix used
                in both the request and challenge headers.

        Returns:
            The final ``ClientResponse`` after successful authentication,
            or an early response if the server accepted on Leg 1.

        Raises:
            RuntimeError: If the hostname cannot be parsed from the request URL.
            PermissionError: If the server does not send a valid NTLM challenge
                token in Leg 2.
        """
        # If the request already carries an Authorization header, assume
        # something else handled auth and don't loop.
        if auth_header in req.headers:
            return resp

        cbt = None
        cert_hash = self._get_server_cert_hash(resp)
        if cert_hash is not None:
            cbt = spnego.channel_bindings.GssChannelBindings(
                application_data=b"tls-server-end-point:" + cert_hash,
            )

        # Drain the initial 401 body so the connection can be reused.
        await resp.read()

        target_hostname = urlparse(str(req.url)).hostname
        if not target_hostname:
            raise RuntimeError("Could not parse hostname from request URL")

        spnego_options = spnego.NegotiateOptions.none
        if self.username and self.password:
            spnego_options = spnego.NegotiateOptions.use_ntlm

        client = spnego.client(
            self.username,
            self.password,
            protocol="ntlm",
            channel_bindings=cbt,
            hostname=target_hostname,
            service="http",
            options=spnego_options,
        )

        auth_strip = auth_type + " "

        # Leg 1: Type 1 (Negotiate) message.
        negotiate_message = base64.b64encode(client.step() or b"").decode()
        req.headers[auth_header] = f"{auth_type} {negotiate_message}"

        resp2 = await handler(req)
        await resp2.read()

        # Forward any session cookie set mid-handshake into the final leg.
        set_cookie = resp2.headers.get(hdrs.SET_COOKIE)
        if set_cookie:
            req.headers[hdrs.COOKIE] = set_cookie

        if resp2.status != 401:
            return resp2

        # Leg 2: extract the Type 2 (Challenge) token. The header may be
        # a comma-separated list like "Negotiate, NTLM <token>" so we
        # can't just slice the raw string.
        auth_header_value = resp2.headers.get(challenge_header)
        if not auth_header_value:
            raise PermissionError(
                f"Access denied: missing challenge header {challenge_header!r}",
            )

        ntlm_header_value = next(
            (
                s.strip()
                for s in (val.lstrip() for val in auth_header_value.split(","))
                if s.startswith(auth_strip)
            ),
            None,
        )
        if not ntlm_header_value:
            raise PermissionError(
                "Access denied: server did not respond with NTLM challenge token",
            )

        # Leg 3: Type 3 (Authenticate) message.
        challenge = base64.b64decode(ntlm_header_value[len(auth_strip):].encode())
        authenticate_message = base64.b64encode(client.step(challenge) or b"").decode()
        req.headers[auth_header] = f"{auth_type} {authenticate_message}"

        return await handler(req)

    @staticmethod
    def _auth_type_from_header(header: str) -> str | None:
        """Determine the authentication scheme from a WWW-/Proxy-Authenticate header.

        NTLM is preferred over Negotiate when both are present, matching the
        behaviour of ``requests_ntlm``. Returns ``None`` if neither is found
        (e.g. the header only advertises Basic or Kerberos).
        """
        if "ntlm" in header:
            return "NTLM"
        if "negotiate" in header:
            return "Negotiate"
        return None

    def _get_server_cert_hash(self, resp: ClientResponse) -> bytes | None:
        """TLS peer certificate hash for NTLM channel bindings.

        Mirrors ``requests_ntlm._get_server_cert`` / ``_get_certificate_hash``.
        Returns ``None`` for plain HTTP or when CBT is disabled.
        """
        if not self.send_cbt:
            return None
        conn = resp.connection
        if conn is None:
            return None
        transport = conn.transport
        if transport is None:
            return None
        ssl_obj = transport.get_extra_info("ssl_object")
        if ssl_obj is None:
            return None
        try:
            cert_der = ssl_obj.getpeercert(binary_form=True)
        except (AttributeError, ValueError, OSError):
            return None
        if not cert_der:
            return None
        return self._certificate_hash(cert_der)

    @staticmethod
    def _certificate_hash(certificate_der: bytes) -> bytes | None:
        """Compute the hash of a DER-encoded certificate for CBT.

        Follows `RFC 5929 section 4.1`_: if the certificate's signature
        algorithm uses MD5 or SHA-1, the hash is computed with SHA-256
        instead (those algorithms are considered too weak for binding).
        All other algorithms use the certificate's own hash.

        Args:
            certificate_der: The peer certificate in DER (binary) encoding.

        Returns:
            The digest bytes, or ``None`` if the certificate's signature
            algorithm is not supported by the ``cryptography`` library.

        .. _RFC 5929 section 4.1: https://tools.ietf.org/html/rfc5929#section-4.1
        """
        cert = x509.load_der_x509_certificate(certificate_der, default_backend())

        try:
            hash_algorithm = cert.signature_hash_algorithm
        except UnsupportedAlgorithm as ex:
            warnings.warn(
                "Failed to get signature algorithm from certificate, "
                f"unable to pass channel bindings: {ex}",
                stacklevel=2,
            )
            return None

        # RFC 5929: md5 and sha1 are upgraded to sha256.
        if not hash_algorithm or hash_algorithm.name in ("md5", "sha1"):
            digest = hashes.Hash(hashes.SHA256(), default_backend())
        else:
            digest = hashes.Hash(hash_algorithm, default_backend())

        digest.update(certificate_der)
        return digest.finalize()