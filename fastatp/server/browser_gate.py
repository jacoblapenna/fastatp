"""The browser admission gate: signed-challenge reads over TLS.

Browsers cannot join the WireGuard plane, so the doorman's default identity
(source tunnel IP) never resolves for them. This module supplies the second
enforcement plane through the seam the doorman reserves: a ``CallerResolver``
that verifies a **single-use nonce challenge** signed by the presenting pen
and maps pen → DID by walking the live delegation chain (presence
semantics). Nothing is minted, nothing survives the connection, nothing can
be replayed — signature admission, not session issuance.

Flow (query params because browser WebSockets cannot set headers; nothing in
them is secret — the nonce is single-use and the signature is not replayable):

1. ``GET /xrpc/com.fastatp.auth.getChallenge`` → ``{"nonce": ...}``.
2. The pen signs the challenge message naming the repo it wants (the
   bundle's ``sign_challenge(key_pair, nonce, repo_did)``; see
   :func:`challenge_message`). The knock takes only the pen and the DID of
   the repo being asked for, its own or anyone's; no repo is loaded.
3. The gated read connects with ``?pen=did:key:..&iss=<root did>&nonce=..&
   sig=<base64url>`` alongside the usual ``did``/``cursor`` params.
4. The resolver consumes the nonce (single use), verifies the signature over
   the message for *this* request's ``did``, and walks pen → ``iss`` over
   the delegation chain. Any failure resolves to no identity, and the
   doorman refuses — fail closed. With ``iss`` omitted the pen *is* the
   caller (a documentless ``did:key`` holding its own capability needs no
   delegation).

The doorman's membership check is untouched: this plane only answers *who is
asking*. It is TLS + signature admission — strictly weaker than WireGuard
(absence = refused requests, not unreachability); the builder's HTTPS/WSS
termination is required in front, and native peers keep the WG plane.
"""

from __future__ import annotations

import base64
import binascii
import inspect
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable

from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from fastatp import _core, crypto, hooks
from fastatp.authz.delegation import RepoSource, walk_delegation_chain
from fastatp.server.peer_server import CallerResolver, PeerServer, ResolvedCaller

CHALLENGE_PATH = "/xrpc/com.fastatp.auth.getChallenge"

# The one knock. First line of every challenge message; bump the suffix,
# never reuse it. The message itself is built by the core
# (``fastatp_core::challenge``), the one place its bytes are decided.
CHALLENGE_LABEL = "fastatp-challenge-v1"
MAX_NONCE_LEN = 256


def challenge_message(repo_did: str, nonce: str) -> bytes:
    """The bytes a pen signs to knock for ``repo_did``: label, repo DID and
    nonce, newline-separated. Fixed and labelled so a pen can never be
    tricked into signing anything else (a commit, a proof, another repo's
    challenge); neither field may hold a newline, so the framing is
    unambiguous. Raises ``ValueError`` on a malformed DID or nonce."""
    return _core.challenge_message(repo_did, nonce)


_DEFAULT_TTL = 60.0
_MAX_PENDING = 4096  # LRU cap: a nonce flood evicts oldest pending (fail closed)


def compose_caller_resolvers(*resolvers: CallerResolver) -> CallerResolver:
    """First resolver to name a DID wins; all silent → no identity.

    A server hosting both native and browser subscribers composes planes:
    tunnel identity when the connection has one, signed challenge otherwise.
    """

    async def resolve(conn: HTTPConnection) -> str | ResolvedCaller | None:
        for resolver in resolvers:
            result = resolver(conn)
            if inspect.isawaitable(result):
                result = await result
            if result is not None:
                return result
        return None

    return resolve


class BrowserGate:
    """Issues single-use challenges and resolves signed presentations to DIDs.

    ``repo_source`` is where delegation presence is checked (default when
    installed on a :class:`PeerServer`: that server's hosted repos). ``ttl``
    bounds how long an unanswered nonce stays redeemable.
    """

    def __init__(self, repo_source: RepoSource | None = None, *, ttl: float = _DEFAULT_TTL):
        self._repo_source = repo_source
        # whether the repos the chain is read from are the server's own: a
        # change to those moves the server's count, and one elsewhere does not
        self._reads_server = False
        self._ttl = ttl
        self._pending: OrderedDict[str, float] = OrderedDict()  # nonce -> deadline
        self._installed = False
        self._on_deprecated_key: hooks.DeprecatedKeyHandler | None = None

    # --- the builder's say ----------------------------------------------------------

    def on_deprecated_key(
        self, where: str
    ) -> Callable[[hooks.DeprecatedKeyHandler], hooks.DeprecatedKeyHandler]:
        """Register ``handler`` to decide whether a pen whose key type is
        deprecated may knock. ``where`` is ``"knock"``, the one place this
        gate sees a key::

            @gate.on_deprecated_key("knock")
            async def decide(seen):
                return seen.did in KNOWN_PENS  # True admits, False refuses

        The handler is asked once a knock has verified, before anything is
        read, with a :class:`fastatp.hooks.DeprecatedKey`. A deprecated key
        is still a valid key: with no handler the pen is admitted, and the
        handler exists so a builder can be stricter. A refused pen gets the
        same silent no as any failed knock.
        """
        hooks.check_name(where, ("knock",), "a place a BrowserGate sees a key")

        def decorator(handler: hooks.DeprecatedKeyHandler) -> hooks.DeprecatedKeyHandler:
            self._on_deprecated_key = handler
            return handler

        return decorator

    # --- challenge lifecycle ----------------------------------------------------

    def issue(self) -> str:
        """Mint a single-use nonce (also the route handler's core)."""
        self._prune()
        nonce = secrets.token_urlsafe(32)
        self._pending[nonce] = time.monotonic() + self._ttl
        while len(self._pending) > _MAX_PENDING:
            self._pending.popitem(last=False)
        return nonce

    def _consume(self, nonce: str) -> bool:
        """True exactly once per live nonce; expired/unknown/repeated = False."""
        deadline = self._pending.pop(nonce, None)
        return deadline is not None and deadline > time.monotonic()

    def _prune(self) -> None:
        now = time.monotonic()
        while self._pending:
            nonce, deadline = next(iter(self._pending.items()))
            if deadline > now:
                break
            self._pending.pop(nonce, None)

    async def _challenge_endpoint(self, request: Request) -> JSONResponse:
        return JSONResponse({"nonce": self.issue()}, headers={"Cache-Control": "no-store"})

    def route(self) -> Route:
        return Route(CHALLENGE_PATH, self._challenge_endpoint, methods=["GET"])

    # --- the CallerResolver -----------------------------------------------------

    async def resolve(self, conn: HTTPConnection) -> ResolvedCaller | None:
        """Signed presentation → caller, or ``None`` (always fail closed).

        Every failure mode — missing params, unknown/expired/replayed nonce,
        undecodable pen, bad signature, absent delegation chain — is the same
        silent ``None``; the doorman turns it into the refusal. The knock
        names one repo (``did``), so a browser caller is resolved for that
        repo: on ``listRepos`` the server resolves once and the capability
        rule then applies per repo, so name your own root as ``did``.
        """
        params = conn.query_params
        repo_did = params.get("did")
        pen = params.get("pen")
        nonce = params.get("nonce")
        sig = params.get("sig")
        if not repo_did or not pen or not nonce or not sig:
            return None
        if not self._consume(nonce):  # consume FIRST: a bad signature still burns it
            return None
        try:
            signature = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        except (ValueError, binascii.Error):
            return None
        # the signature must be the pen's, over the challenge for THIS
        # request's repo; a malformed DID, nonce or pen is the same no
        algorithm = _core.knock_verify(repo_did, nonce, pen, signature)
        if algorithm is None:
            return None
        # a knock is the first this host sees of the pen's key: the moment
        # to say its type is on the way out, and to let the builder refuse
        # it. Only a knock that verified is worth either
        successor = crypto._successor(algorithm)
        if successor is not None:
            crypto._warn_if_deprecated(algorithm, stacklevel=2)
            seen = hooks.DeprecatedKey("knock", pen, algorithm, successor)
            hooks.report_deprecated_key(seen)
            if not await hooks.ask_deprecated_key(self._on_deprecated_key, seen):
                return None
        issuer = _core.knock_speaker(pen, params.get("iss"))
        if issuer is None:
            # a documentless did:key speaks only for itself, and proved it
            return ResolvedCaller(pen, proof="signature", _browser=True)
        if self._repo_source is None:
            return None
        source = self._repo_source
        watched = self._reads_server
        chain = await walk_delegation_chain(pen, issuer, source)
        if chain is None:
            return None

        async def renew() -> tuple[bool, bool]:
            # the pen speaks for the issuer while the chain is there now. A
            # chain read from repos the server does not host can change with
            # no word to the server, so it is walked again before every frame
            again = await walk_delegation_chain(pen, issuer, source)
            if again is None:
                return False, False
            expires = any(link.delegation.expires_at is not None for link in again)
            return True, expires or not watched

        # the chain is rooted in the issuer's own repo: that repo's word
        return ResolvedCaller(issuer, proof=f"repo:{issuer}", _renew=renew, _browser=True)

    # --- wiring -------------------------------------------------------------------

    def install(self, server: PeerServer) -> None:
        """Opt this server into browser reads: add the challenge route and
        compose this gate behind the server's existing identity resolver
        (tunnel identity still wins when the connection has one). One gate,
        one server — a second install would stack duplicate routes and
        resolver layers, so it refuses."""
        if self._installed:
            raise ValueError("this BrowserGate is already installed; create one per server")
        self._installed = True
        if self._repo_source is None:
            self._repo_source = server.hosted_repo
            self._reads_server = True
        server.app.router.routes.append(self.route())
        server.identity_resolver = compose_caller_resolvers(server.identity_resolver, self.resolve)
