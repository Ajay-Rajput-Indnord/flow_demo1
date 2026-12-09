"""Validation of OIDC ID tokens from a tenant's identity provider. Only asymmetric algorithms are
accepted, so a token cannot be forged with the (public) verification key."""
import jwt

ALLOWED_ALGORITHMS = ("RS256", "ES256")
MFA_METHODS = {"pwd", "otp", "hwk", "swk", "sms", "fpt", "face", "pin"}  # RFC 8176 factor methods


class SsoError(Exception):
    pass


def validate_id_token(token: str, *, issuer: str, audience: str, public_key_pem: str, algorithm: str) -> str:
    """Return the IdP subject if the token is genuine, current and shows multi-factor authentication."""
    if algorithm not in ALLOWED_ALGORITHMS:
        raise SsoError("unsupported algorithm")
    try:
        claims = jwt.decode(token, public_key_pem, algorithms=[algorithm], audience=audience, issuer=issuer,
                            options={"require": ["exp", "iat", "sub", "iss", "aud"]})
    except jwt.PyJWTError as e:
        raise SsoError("invalid token") from e
    amr = claims.get("amr")
    methods = set(amr) if isinstance(amr, list) else set()
    if "mfa" not in methods and len(methods & MFA_METHODS) < 2:  # explicit MFA, or two distinct factors
        raise SsoError("multi-factor authentication required")
    if not isinstance(claims["sub"], str) or not claims["sub"]:
        raise SsoError("invalid subject")
    return claims["sub"]
