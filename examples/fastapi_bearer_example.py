"""
FastAPI example: sign in with the stack's OAuth issuer (a wallet, no password).

The server is an OAuth 2.1 resource server: it publishes where to sign in and
verifies the token it receives. It never sees a key and issues no token.

A token says which wallet signed in. It does not pay: a route that charges keeps
its x402 payment (see fastapi_example.py), with or without a session.

Run with:
    pip install "uvd-x402-sdk[fastapi,bearer]" uvicorn
    RESOURCE=https://api.example.com/mcp uvicorn examples.fastapi_bearer_example:app

Test:
    # Without a token: 401, and WWW-Authenticate says where the metadata is
    curl -i http://localhost:8000/me
"""

import os
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from uvd_x402_sdk.bearer import (
    BearerError,
    BearerPrincipal,
    BearerVerifier,
    protected_resource_metadata,
)

ISSUER = "https://emporium.ultravioletadao.xyz"
# This server's public identifier. The issuer has to list it: until it does, it
# answers `invalid_target` to a client that asks for a token for this server.
RESOURCE = os.environ.get("RESOURCE", "https://api.example.com/mcp")
SCOPES = ["example:read", "example:write"]

app = FastAPI(title="x402 SDK bearer example")

# One verifier for the whole process: it holds the issuer's keys.
verifier = BearerVerifier(issuers=ISSUER, resource=RESOURCE, required_scopes="example:read")


@app.exception_handler(BearerError)
async def refuse(request: Request, error: BearerError) -> JSONResponse:
    """401 / 403 with the challenge, 503 with Retry-After."""
    return JSONResponse(error.body(), error.status, headers=verifier.response_headers(error))


def session(*scopes: str):
    """A dependency: the wallet that signed in, with ``scopes`` on top of the base ones."""

    async def principal(request: Request) -> BearerPrincipal:
        # Every value of the header: two credentials in one request are refused.
        values = request.headers.getlist("authorization")
        return await verifier.verify_async(values, scopes=scopes)

    return principal


@app.get(urlsplit(verifier.resource_metadata_url).path)
async def metadata() -> JSONResponse:
    """Where to sign in, at the URL the challenge names (RFC 9728)."""
    document = protected_resource_metadata(
        RESOURCE, authorization_servers=ISSUER, scopes_supported=SCOPES, resource_name="Example"
    )
    return JSONResponse(document, headers={"Access-Control-Allow-Origin": "*"})


@app.get("/me")
async def me(who: BearerPrincipal = Depends(session())):
    return {"wallet": who.wallet}


@app.post("/notes")
async def write_note(who: BearerPrincipal = Depends(session("example:write"))):
    return {"author": who.wallet}
