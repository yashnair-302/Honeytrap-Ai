"""Sign-in through an Amazon Cognito user pool (authorization code flow with PKCE).

The browser only ever receives this platform's own session cookie. The identity
token is checked here: signature, issuer, audience, expiry and nonce. Members of
the "admin" group may change things; everyone else can look.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from .settings import Settings


class CognitoError(Exception):
    """The sign-in could not be completed. The message is safe to show."""


@dataclass
class Attempt:
    verifier: str
    nonce: str
    expires: float


class Cognito:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None, keys: Any = None) -> None:
        self._domain = settings.cognito_domain.rstrip("/")
        self._client_id = settings.cognito_client_id
        self._issuer = f"https://cognito-idp.{settings.cognito_pool.split('_')[0]}.amazonaws.com/{settings.cognito_pool}"
        self._callback = f"{settings.dashboard_url}/api/auth/cognito/callback"
        self._transport = transport
        self._keys = keys or jwt.PyJWKClient(f"{self._issuer}/.well-known/jwks.json", cache_keys=True)
        self._attempts: dict[str, Attempt] = {}

    @classmethod
    def from_settings(cls, settings: Settings) -> "Cognito | None":
        return cls(settings) if settings.cognito_domain and settings.cognito_client_id and settings.cognito_pool else None

    def begin(self) -> tuple[str, str]:
        """The address to send the browser to, and the state that has to come back with it."""
        now = time.monotonic()
        self._attempts = {k: a for k, a in self._attempts.items() if a.expires > now}
        if len(self._attempts) > 1000:
            raise CognitoError("Too many sign-ins are in progress. Try again in a few minutes.")
        state, attempt = secrets.token_urlsafe(24), Attempt(secrets.token_urlsafe(48), secrets.token_urlsafe(24), now + 600)
        self._attempts[state] = attempt
        challenge = base64.urlsafe_b64encode(hashlib.sha256(attempt.verifier.encode()).digest()).rstrip(b"=").decode()
        query = {
            "response_type": "code", "client_id": self._client_id, "redirect_uri": self._callback, "scope": "openid email profile",
            "state": state, "nonce": attempt.nonce, "code_challenge": challenge, "code_challenge_method": "S256",
        }  # fmt: skip
        return f"{self._domain}/oauth2/authorize?{urlencode(query)}", state

    async def finish(self, code: str, state: str) -> tuple[str, str]:
        """The person's name and role, once Cognito has confirmed who they are."""
        attempt = self._attempts.pop(state, None)
        if not attempt or attempt.expires < time.monotonic():
            raise CognitoError("This sign-in has expired. Start again.")
        form = {"grant_type": "authorization_code", "client_id": self._client_id, "code": code, "redirect_uri": self._callback, "code_verifier": attempt.verifier}
        try:
            async with httpx.AsyncClient(timeout=15, transport=self._transport) as client:
                answer = await client.post(f"{self._domain}/oauth2/token", data=form)
            token = answer.json()["id_token"]
            key = self._keys.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=self._client_id, issuer=self._issuer, options={"require": ["exp", "iat", "sub"]})
        except (httpx.HTTPError, KeyError, ValueError, jwt.PyJWTError) as error:
            raise CognitoError("Cognito did not confirm this sign-in") from error
        if claims.get("token_use") != "id" or claims.get("nonce") != attempt.nonce:
            raise CognitoError("Cognito did not confirm this sign-in")
        name = str(claims.get("cognito:username") or claims["sub"])
        return f"cognito:{name}"[:60], "admin" if "admin" in claims.get("cognito:groups", []) else "viewer"
