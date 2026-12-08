"""Caller authentication and source checks. Identity comes from a server-verified signed token
(issued by the identity layer after SSO + MFA), never from caller-asserted headers."""
import base64
import hashlib
import hmac
import ipaddress
import json
import time
from dataclasses import dataclass


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    user_id: str
    roles: frozenset[str]
    name: str = ""  # printed name from the verified identity token


def issue_token(secret: bytes, user_id: str, roles: list[str], ttl: int = 900, name: str = "",
                mfa: bool = True) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"sub": user_id, "roles": roles, "name": name,
                                                "mfa": mfa, "exp": int(time.time()) + ttl}).encode()).decode()
    return f"{body}.{hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()}"


def verify_token(secret: bytes, token: str) -> Principal:
    try:
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()):
            raise AuthError("bad signature")
        claims = json.loads(base64.urlsafe_b64decode(body))
        if claims["exp"] < time.time() or not claims["sub"]:
            raise AuthError("expired")
        if claims.get("mfa") is not True:  # fail closed: SSO session without MFA is not a session
            raise AuthError("mfa required")
        return Principal(claims["sub"], frozenset(claims["roles"]), claims.get("name", ""))
    except AuthError:
        raise
    except Exception as e:
        raise AuthError("malformed token") from e


def source_allowed(host: str | None, networks: list[str]) -> bool:
    """Device/source check: request must originate from a configured network."""
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(n) for n in networks)
