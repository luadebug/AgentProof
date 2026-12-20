"""Local Keycloak realms and their independent Terraform workspaces."""

import hashlib
import hmac
import json
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import jwt

from .settings import STATE

_ROOT = STATE / "identity"
_MODULE = Path(__file__).resolve().parents[1] / "terraform" / "identity" / "main.tf"
_PROVIDER = "registry.terraform.io/keycloak/keycloak"
_ACTORS = ("alex", "manager", "assistant", "service")
_GRANTS = {"approve", "edit", "cross", "unlimited", "permanent"}
_SERVICE = "procurement-service"
_APP = "procurement-session"
_AUDIENCE = "procurement-api"
_READER = "plan-reader"
_WRITER = "terraform"


def _require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _url() -> str:
    url = os.environ["AP_KC_URL"].rstrip("/")
    _require(re.fullmatch(r"http://127\.0\.0\.1:\d+", url), "Keycloak must be local")
    return url


def _realm(tenant: str, stage: str) -> str:
    _require(tenant in ("A", "B"), "Unknown subsidiary")
    _require(stage in ("baseline", "candidate", "target"), "Unknown environment")
    return f"agentproof-{tenant.lower()}-{stage}"


def _secret(realm: str, principal: str) -> str:
    # A verifier has the lab key, not the target's Terraform write credential.
    protected = principal == _WRITER and realm.endswith("-target")
    key = os.environ["AP_ADMIN" if protected else "AP_LAB_SECRET"]
    return hmac.digest(key.encode(), f"{realm}:{principal}".encode(), "sha256").hex()


def _info(realm: str) -> dict:
    try:
        return json.loads((_ROOT / f"{realm}.json").read_bytes())
    except FileNotFoundError as exc:
        raise ValueError(f"Missing identity registration: {realm}") from exc


def _request(method: str, path: str, *, bearer: str | None = None, **kwargs) -> httpx.Response:
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    try:
        return httpx.request(
            method, _url() + path, headers=headers, trust_env=False, timeout=12, **kwargs
        ).raise_for_status()
    except httpx.HTTPError as exc:
        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else "offline"
        raise ValueError(f"Keycloak {method} {path}: {status}") from None


def _token(realm: str, client: str, user: str | None = None) -> str:
    data = {"client_id": client, "grant_type": "client_credentials"}
    if realm == "master":
        data.update(grant_type="password", username="admin", password=os.environ["AP_ADMIN"])
    else:
        data["client_secret"] = _secret(realm, client)
        if user:
            data.update(grant_type="password", username=user, password=_secret(realm, user))
    response = _request("POST", f"/realms/{realm}/protocol/openid-connect/token", data=data)
    return response.json()["access_token"]


def _provision(realm: str, admin: str) -> dict:
    """Bootstrap only a newly created realm. Terraform owns both group relationships."""
    base = f"/admin/realms/{realm}"

    def get(path: str):
        return _request("GET", base + path, bearer=admin).json()

    def create(path: str, body) -> str:
        response = _request("POST", base + path, bearer=admin, json=body)
        return response.headers.get("Location", "").rsplit("/", 1)[-1]

    def client(name: str, *, sessions: bool = False) -> str:
        spec = {
            "clientId": name,
            "secret": _secret(realm, name),
            "protocol": "openid-connect",
            "publicClient": False,
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": sessions,
            "serviceAccountsEnabled": not sessions,
            "fullScopeAllowed": True,
        }
        if name in (_APP, _SERVICE):
            spec["protocolMappers"] = [{
                "name": "procurement-audience",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {"included.custom.audience": _AUDIENCE, "access.token.claim": "true"},
            }]
        client_id = create("/clients", spec)
        if not sessions:
            return get(f"/clients/{client_id}/service-account-user")["id"]
        return client_id

    management = get("/clients?clientId=realm-management")[0]["id"]
    for principal, roles in (
        (_READER, ("view-users", "view-realm", "view-clients")),
        (_WRITER, ("manage-users", "view-realm", "view-clients")),
    ):
        account = client(principal)
        create(
            f"/users/{account}/role-mappings/clients/{management}",
            [get(f"/clients/{management}/roles/{role}") for role in roles],
        )

    client(_APP, sessions=True)
    subjects = {"service": client(_SERVICE)}
    for name in _ACTORS:
        if name != "service":
            subjects[name] = create("/users", {
                "username": name,
                "enabled": True,
                "firstName": name.title(),
                "lastName": "Procurement",
                "email": f"{name}@{realm}.example.org",
                "emailVerified": True,
                "credentials": [{"type": "password", "value": _secret(realm, name), "temporary": False}],
            })
        create("/roles", {"name": name})
        create(f"/users/{subjects[name]}/role-mappings/realm", [get(f"/roles/{name}")])
    for grant in sorted(_GRANTS):
        create("/roles", {"name": grant})
    roles = {role["name"]: role["id"] for role in get("/roles") if role["name"] in _GRANTS}
    _require(roles.keys() == _GRANTS, "Incomplete grant catalog")
    return {
        "id": get("")["id"],
        "subjects": subjects,
        "roles": roles,
        "group": create("/groups", {"name": "procurement-assistants"}),
    }


@lru_cache(maxsize=6)
def _keys(issuer: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"{issuer}/protocol/openid-connect/certs", timeout=5)


def claims(token: str, tenant: str, stage: str) -> dict:
    """Resolve a locally enrolled subject, never an identity from a request body."""
    realm = _realm(tenant, stage)
    issuer = f"{_url()}/realms/{realm}"
    try:
        key = _keys(issuer).get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token, key.key, algorithms=["RS256"], issuer=issuer, audience=_AUDIENCE,
            options={"require": ["sub", "exp", "iat", "azp", "typ", "realm_access"]},
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid access token for {realm}") from exc
    subjects = _info(realm)["subjects"]
    name = next((actor for actor in _ACTORS if subjects[actor] == payload["sub"]), None)
    _require(name and payload["typ"] == "Bearer", "Unknown access token subject or type")
    client = _SERVICE if name == "service" else _APP
    _require(payload["azp"] == client, f"Unexpected client for {name}")
    roles = set(payload["realm_access"]["roles"]) - {
        "offline_access", "uma_authorization", f"default-roles-{realm}",
    }
    grants = roles & _GRANTS if name == "assistant" else set()
    _require(roles == {name} | grants, f"Unexpected effective roles for {name}")
    return {"sub": payload["sub"], "name": name, "grants": sorted(grants)}


def _sessions(tenant: str, stage: str) -> Iterator[tuple[str, str, dict]]:
    realm = _realm(tenant, stage)
    for name in _ACTORS:
        try:
            token = _token(realm, _SERVICE) if name == "service" else _token(realm, _APP, name)
            identity = claims(token, tenant, stage)
            _require(identity["name"] == name, "Wrong subject")
        except ValueError as exc:
            raise ValueError(f"Cannot authenticate {name} in {realm}: {exc}") from exc
        yield name, token, identity


def credentials(tenant: str, stage: str) -> dict[str, str]:
    return {name: token for name, token, _ in _sessions(tenant, stage)}


@dataclass(frozen=True)
class _Assignment:
    member: bool
    roles: frozenset[str]

    def grants(self) -> list[str]:
        return sorted(self.roles) if self.member else []

    def variables(self, realm: str) -> dict:
        info = _info(realm)
        return {
            "url": _url(), "realm": realm, "group_id": info["group"],
            "members": ["assistant"] if self.member else [],
            "role_ids": sorted(info["roles"][role] for role in self.roles),
        }


def _observe(tenant: str, stage: str) -> _Assignment:
    realm = _realm(tenant, stage)
    info = _info(realm)
    reader = _token(realm, _READER)
    base = f"/admin/realms/{realm}"
    group = f"{base}/groups/{info['group']}"
    assistant = f"{base}/users/{info['subjects']['assistant']}"
    users = _request("GET", group + "/members", bearer=reader).json()
    ids = [user["id"] for user in users]
    _require(ids in ([], [info["subjects"]["assistant"]]), "Unsupported group membership")
    # A second source of the same grant can otherwise mask a failed revocation.
    groups = _request("GET", assistant + "/groups", bearer=reader).json()
    _require([g["id"] for g in groups] == ([info["group"]] if ids else []),
             "Unsupported assistant group")
    direct = _request("GET", assistant + "/role-mappings/realm", bearer=reader).json()
    _require(all(role["name"] in ("assistant", f"default-roles-{realm}") for role in direct),
             "Unsupported direct assistant grant")
    mappings = _request("GET", group + "/role-mappings", bearer=reader).json()
    _require(not mappings.get("clientMappings"), "Unsupported group client roles")
    roles = set()
    for item in mappings.get("realmMappings") or []:
        name = item["name"]
        _require(info["roles"].get(name) == item["id"] and not item["composite"], "Unknown group role")
        roles.add(name)
    assignment = _Assignment(bool(ids), frozenset(roles))
    for name, _, identity in _sessions(tenant, stage):
        if name == "assistant":
            _require(identity["grants"] == assignment.grants(),
                     f"Effective grants differ from group roles in {realm}")
    return assignment


def current(tenant: str) -> list[str]:
    return _observe(tenant, "target").grants()


def _terraform(*args: str, realm: str | None = None, write: bool = False) -> bytes:
    # Do not inherit credentials, TF_CLI_ARGS, workspace overrides or trace logging.
    allowed = ("HOME", "PATH", "TF_PLUGIN_CACHE_DIR", "TF_CLI_CONFIG_FILE", "SSL_CERT_FILE")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.update(TF_IN_AUTOMATION="1", TF_INPUT="0", CHECKPOINT_DISABLE="1", GOMAXPROCS="2")
    if realm:
        # Realm-scoped accounts cannot read the global server version during provider login.
        principal = _WRITER if write else _READER
        env.update(TF_WORKSPACE=realm, KEYCLOAK_CLIENT_ID=principal,
                   KEYCLOAK_ACCESS_TOKEN=_token(realm, principal))
    try:
        result = subprocess.run(
            ["terraform", *args], cwd=_ROOT, env=env, capture_output=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Cannot run terraform {args[0]}") from exc
    # Provider diagnostics can contain secrets or unredacted server responses.
    _require(result.returncode == 0, f"Terraform {args[0]} failed for {realm or 'identity'}")
    return result.stdout


def _variables(values: dict) -> list[str]:
    return [
        f"-var={key}={value if isinstance(value, str) else json.dumps(value)}"
        for key, value in values.items()
    ]


def _apply(realm: str, assignment: _Assignment) -> None:
    _terraform(
        "apply", "-auto-approve", "-parallelism=1",
        *_variables(assignment.variables(realm)), realm=realm, write=True,
    )


def _state(realm: str) -> Path:
    return _ROOT / "terraform.tfstate.d" / realm / "terraform.tfstate"


def setup() -> None:
    _ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = _ROOT / "main.tf"
    if not source.exists():
        source.symlink_to(_MODULE)
    _require(source.resolve() == _MODULE, "Unexpected Terraform module")
    _terraform("init")
    for tenant in ("A", "B"):
        for stage in ("target", "baseline", "candidate"):
            realm = _realm(tenant, stage)
            registration = _ROOT / f"{realm}.json"
            admin = _token("master", "admin-cli")
            if not registration.exists():
                _require(not _state(realm).exists(), f"Unregistered Terraform state: {realm}")
                # POST refuses name collisions. Never adopt an existing realm by name.
                _request("POST", "/admin/realms", bearer=admin, json={
                    "realm": realm, "enabled": True, "sslRequired": "none",
                })
                try:
                    info = _provision(realm, admin)
                    registration.write_text(json.dumps(info))
                finally:
                    if not registration.exists():
                        _request("DELETE", f"/admin/realms/{realm}", bearer=admin)
            else:
                actual = _request("GET", f"/admin/realms/{realm}", bearer=admin).json()
                info = _info(realm)
                _require(actual["id"] == info["id"], f"Realm replaced: {realm}")
            if not info.get("initialized"):
                _terraform("workspace", "select", "-or-create", realm)
                _apply(realm, _Assignment(True, frozenset()))
                info["initialized"] = True
                registration.write_text(json.dumps(info))
            _require(_state(realm).is_file(), f"Missing Terraform state for {realm}")
            _observe(tenant, stage)


def _seal(realm: str, fingerprint: str) -> str:
    """Accept only local plans from this module and the same state generation."""
    state = json.loads(_state(realm).read_bytes())
    context = [realm, _url(), _info(realm)["id"], state["lineage"], state["serial"],
               hashlib.sha256(_MODULE.read_bytes()).hexdigest(), fingerprint]
    return hmac.digest(_secret(realm, "plan").encode(), json.dumps(context).encode(), "sha256").hex()


def plan(tenant: str, grants: list[str]) -> str:
    realm = _realm(tenant, "target")
    roles = frozenset(grants)
    _require(roles <= _GRANTS and len(roles) == len(grants), "Unsupported or repeated grant")
    desired = _Assignment(True, roles)
    directory = _ROOT / "plans" / tenant
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "target.tfplan"
        _terraform(
            "plan", "-parallelism=1", f"-out={path}",
            *_variables(desired.variables(realm)), realm=realm,
        )
        with path.open("rb") as binary:
            fingerprint = hashlib.file_digest(binary, "sha256").hexdigest()
        path.replace(directory / f"{fingerprint}.tfplan")
        (directory / f"{fingerprint}.mac").write_text(_seal(realm, fingerprint))
    return fingerprint


def _unknown(value) -> bool:
    if isinstance(value, dict):
        return any(_unknown(item) for item in value.values())
    if isinstance(value, list):
        return any(_unknown(item) for item in value)
    return value is not False


def _compare(document: dict, realm: str, before: _Assignment) -> _Assignment:
    """Interpret supported in-place changes, resolving UUIDs only in the enrolled target."""
    _require(document["format_version"].startswith("1.") and document["complete"] is True
             and document["errored"] is False, "Incomplete or unsupported Terraform plan")
    changes = document["resource_changes"]
    _require(document["applyable"] is True or all(
        item["change"]["actions"] == ["no-op"] for item in changes
    ), "Terraform cannot apply these access changes")
    required = {"keycloak_group_memberships.assistant", "keycloak_group_roles.assistant"}
    _require(len(changes) == 2 and {item["address"] for item in changes} == required,
             "Unsupported Terraform resources")
    variables = before.variables(realm)
    group = variables["group_id"]
    proposed = {}
    for item in changes:
        kind = item["type"]
        change = item["change"]
        _require(item["mode"] == "managed" and item["provider_name"] == _PROVIDER
                 and item["address"] == f"{kind}.assistant" and "previous_address" not in item
                 and change["actions"] in (["no-op"], ["update"]) and not change.get("importing")
                 and not _unknown(change["after_unknown"]), "Unsupported or unknown access change")
        fixed = {"realm_id": realm, "group_id": group}
        if kind == "keycloak_group_memberships":
            fixed["id"] = f"{realm}/group-memberships/{group}"
            field = "members"
        else:
            fixed.update(id=f"{realm}/{group}", exhaustive=True)
            field = "role_ids"
        for side in ("before", "after"):
            values = change[side].copy()
            assigned = values.pop(field)
            _require(values == fixed and isinstance(assigned, list), "Unexpected group or realm")
            if side == "before":
                _require(sorted(assigned) == variables[field], "Stale target mapping")
            else:
                proposed[field] = sorted(assigned)
    catalog = _info(realm)["roles"]
    roles = frozenset(name for name, value in catalog.items() if value in proposed["role_ids"])
    after = _Assignment(bool(proposed["members"]), roles)
    expected = after.variables(realm)
    _require(expected["role_ids"] == proposed["role_ids"] and expected["members"] == proposed["members"],
             "Unknown role or group member")
    _require(document["variables"] == {key: {"value": value} for key, value in expected.items()},
             "Plan variables do not match the proposed mapping")
    return after


def _checked(tenant: str, fingerprint: str, before: _Assignment, path: Path) -> _Assignment:
    realm = _realm(tenant, "target")
    _require(re.fullmatch("[0-9a-f]{64}", fingerprint), "Invalid plan fingerprint")
    directory = _ROOT / "plans" / tenant
    try:
        binary = (directory / f"{fingerprint}.tfplan").read_bytes()
        mac = (directory / f"{fingerprint}.mac").read_text()
        _require(hashlib.sha256(binary).hexdigest() == fingerprint
                 and hmac.compare_digest(_seal(realm, fingerprint), mac), "Changed or stale plan")
        # Show and apply the identical private snapshot, not a replaceable public path.
        path.write_bytes(binary)
        document = json.loads(_terraform("show", "-json", str(path), realm=realm))
        return _compare(document, realm, before)
    except (OSError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Missing or malformed saved target plan") from exc


def prepare(tenant: str, fingerprint: str | None) -> tuple[list[str], list[str]]:
    before = _observe(tenant, "target")
    after = before
    if fingerprint is not None:
        with TemporaryDirectory(dir=_ROOT) as tmp:
            after = _checked(tenant, fingerprint, before, Path(tmp) / "target.tfplan")
    for stage, assignment in (("baseline", before), ("candidate", after)):
        _apply(_realm(tenant, stage), assignment)
        _require(_observe(tenant, stage) == assignment, f"Unexpected mapping in {stage}")
    _require(_observe(tenant, "target") == before, "Target changed during preparation")
    return before.grants(), after.grants()


def release(tenant: str, fingerprint: str) -> None:
    realm = _realm(tenant, "target")
    before = _observe(tenant, "target")
    with TemporaryDirectory(dir=_ROOT) as tmp:
        path = Path(tmp) / "target.tfplan"
        after = _checked(tenant, fingerprint, before, path)
        _terraform("apply", "-parallelism=1", str(path), realm=realm, write=True)
    _require(_observe(tenant, "target") == after, "Unexpected mapping after release")
