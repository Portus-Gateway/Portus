"""Writes the conformance suite's test configuration: the issuer, three
static clients (credentials from the Secrets the controller wrote) and the
browser steps. The main client is `suite`, or the OIDCClient named by the
argument (suite-bcl, for the Back-Channel Logout plan); the others are
suite2 and suite-post. Logins go straight through: the mock upstream signs in
without a page, so the browser only waits for the suite's callback."""
import base64
import json
import subprocess
import sys

ISSUER = "https://login.oidc.test:30443"


def client(name):
    out = subprocess.run(
        ["kubectl", "get", "secret", "-n", "oidc-test", f"{name}-oidc", "-o", "json"],
        check=True, capture_output=True, text=True,
    ).stdout
    data = json.loads(out)["data"]
    dec = lambda k: base64.b64decode(data[k]).decode()
    return {"client_id": dec("client_id"), "client_secret": dec("client_secret")}


UPSTREAM = "http://oidc-upstream.portus.svc:8080/default"
# The mock signs in without a page unless asked to re-authenticate
# (prompt=login, max_age): then its form, as alice.
CLAIMS = json.load(open("mock-upstream.json"))["tokenCallbacks"][0]["requestMappings"][0]["claims"]
upstream_login = {"task": "Upstream login", "optional": True, "match": f"{UPSTREAM}/authorize*",
                  "commands": [["text", "name", "username", "alice"],
                               ["text", "name", "claims", json.dumps(CLAIMS)],
                               ["click", "xpath", "//input[@type='submit']"]]}
# prompt=login and max_age=1 must show a login page the second time: its
# screenshot goes to the suite's placeholder for review.
screenshot_login = dict(upstream_login, commands=[["wait", "xpath", "//*", 10, "Sign-in", "update-image-placeholder-optional"]] + upstream_login["commands"])
done = {"task": "Verify Complete", "match": "*/test/*/callback*", "commands": [["wait", "id", "submission_complete", 10]]}
login = [{"match": f"{ISSUER}/authorize*", "tasks": [upstream_login, done]}]
# RP-initiated logout: back to the suite, or a page whose text says why.
logout_back = {"match": f"{ISSUER}/logout*", "tasks": [{"task": "Verify Complete", "match": "*/test/*/post*"}]}


def logout_page(text):
    return login + [{"match": f"{ISSUER}/logout*", "tasks": [{"task": "Logout page", "match": f"{ISSUER}/logout*",
                                                              "commands": [["wait", "xpath", "//*", 10, text, "update-image-placeholder"]]}]}]


LOGOUT_PAGES = {
    "oidcc-rp-initiated-logout-bad-post-logout-redirect-uri": "not registered",
    "oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri": "not registered",
    "oidcc-rp-initiated-logout-modified-id-token-hint": "did not sign",
    "oidcc-rp-initiated-logout-bad-id-token-hint": "did not sign",
    "oidcc-rp-initiated-logout-no-id-token-hint": "needs its id_token_hint",
    "oidcc-rp-initiated-logout-no-params": "logged out",
    "oidcc-rp-initiated-logout-no-post-logout-redirect-uri": "logged out",
    "oidcc-rp-initiated-logout-only-state": "logged out",
}
error_page = [{
    "match": f"{ISSUER}/authorize*",
    "tasks": [{"task": "Expect an error page", "match": f"{ISSUER}/authorize*",
               "commands": [["wait", "xpath", "//*", 10, "not registered", "update-image-placeholder-optional"]]}],
}]
config = {
    "alias": "portus",
    "description": "Portus IdentityProvider",
    "server": {"discoveryUrl": f"{ISSUER}/.well-known/openid-configuration"},
    "client": client(sys.argv[1] if len(sys.argv) > 1 else "suite"),
    "client2": client("suite2"),
    "client_secret_post": client("suite-post"),
    "browser": login + [logout_back],
    "override": {
        **{m: {"browser": error_page} for m in ["oidcc-ensure-registered-redirect-uri", "oidcc-ensure-request-object-with-redirect-uri"]},
        **{m: {"browser": [{"match": f"{ISSUER}/authorize*", "tasks": [screenshot_login, done]}]} for m in ["oidcc-prompt-login", "oidcc-max-age-1"]},
        **{m: {"browser": logout_page(text)} for m, text in LOGOUT_PAGES.items()},
    },
}
json.dump(config, sys.stdout, indent=2)
