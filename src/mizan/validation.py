"""Independent validation: test an application that knows nothing about Mīzān.

The self-scan proves that Mīzān can test Mīzān. That is necessary and not
sufficient - an application that was written with the same assumptions can hide
the same mistakes.

This module runs the same engine against an application that has its own
authentication, its own database and its own OpenAPI document. The only things
Mīzān uses are ordinary HTTP, the tokens the application issues, and the
database file for attribution.

The validation is **fail-closed**:

* every expected identity must authenticate, or the scan is a setup error -
  never a clean result;
* the request budget covers the learning traffic *and* the attack traffic, and
  the accounting says which is which;
* a finding is only counted when its evidence is complete and consistent.

The launch is **framework-neutral**. A ``LaunchSpec`` is the single source of
truth for how an application starts: which executable, which entry point,
which arguments, which database, which port, which health endpoint, which
startup timeout and where the OpenAPI document comes from. The same engine
starts Flask, FastAPI and Express with it - no framework branch exists in the
engine itself.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mizan.core import LAWS, Principal, ScanCoverage, Verdict
from mizan.engine import Mizan, Target
from mizan.learning import learn_from_spec
from mizan.proxy import RecordingProxy
from mizan.twin import Twin, TwinSpec, script_command

#: Optional manifest that declares everything about an independently
#: maintained fixture: launch command, OpenAPI source, expected variants and
#: explicit test identities. A fixture with this file needs no change in the
#: validation code.
MANIFEST_FILE = "mizan-validation.json"


class ValidationManifestError(ValueError):
    """An explicitly supplied validation manifest is malformed or unreadable.

    This is a setup error, never a silent fallback to the default variants:
    a broken manifest must not be mistaken for a clean scenario matrix.
    """


class ValidationSetupError(RuntimeError):
    """The validation harness could not provision what the manifest asked for."""


#: The variants of an application, and the laws each of them must produce.
#: The default variants of a fixture. A fixture with additional variants
#: declares them in its own ``variants.json`` or ``mizan-validation.json``;
#: production code never names a particular fixture or guesses which variants
#: it implements.
DEFAULT_EXPECTED: dict[str, tuple[str, ...]] = {
    "clean": (),
    "read": ("L2",),
    "write": ("L3",),
    "both": ("L2", "L3"),
}


def _validate_variants(data: Any, *, origin: str) -> dict[str, tuple[str, ...]]:
    if not isinstance(data, dict) or not data:
        raise ValidationManifestError(f"{origin}: variants must be a non-empty JSON object")
    variants: dict[str, tuple[str, ...]] = {}
    for name, laws in data.items():
        if not isinstance(name, str) or not name.strip():
            raise ValidationManifestError(f"{origin}: every variant must have a non-empty name")
        if not isinstance(laws, list) or any(not isinstance(law, str) for law in laws):
            raise ValidationManifestError(f"{origin}: variant {name!r} must list law identifiers as strings")
        if len(set(laws)) != len(laws):
            raise ValidationManifestError(f"{origin}: variant {name!r} repeats a law identifier")
        unknown = sorted(set(laws) - set(LAWS))
        if unknown:
            raise ValidationManifestError(f"{origin}: variant {name!r} names unknown laws {unknown}")
        variants[name] = tuple(laws)
    return variants


def expected_variants(application: str | Path) -> dict[str, tuple[str, ...]]:
    """The variants a fixture declares, or the standard contract by default.

    A manifest that exists but cannot be read or validated raises
    ``ValidationManifestError``. Only a missing manifest falls back to the
    standard contract.
    """
    manifest = load_validation_manifest(application)
    if manifest is not None:
        return dict(manifest.variants)
    path = Path(application) / "variants.json"
    if not path.exists():
        return dict(DEFAULT_EXPECTED)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValidationManifestError(f"cannot read validation variants manifest {path}: {exc}") from exc
    return _validate_variants(data, origin=str(path))


#: The principals that L2 and L3 validation require. Cross-user testing is
#: meaningless with fewer than two unprivileged identities, so a scan that
#: cannot authenticate both of them is a setup error - never a clean result.
REQUIRED_IDENTITIES: tuple[str, ...] = ("alice", "bob")


# --------------------------------------------------------------------------- #
# The OpenAPI source
# --------------------------------------------------------------------------- #


class SpecResolutionError(RuntimeError):
    """The OpenAPI document could not be resolved - never a clean result."""


@dataclass(frozen=True)
class SpecSource:
    """Where an application's OpenAPI document comes from.

    Applications differ:

    * a Flask fixture commits its document to disk;
    * a FastAPI application generates it at runtime and serves it on
      ``/openapi.json``;
    * an Express fixture commits its document to disk.

    The engine must not assume that every target has a physical
    ``openapi.json`` file. The document is resolved through the configured
    source, validated, and only then handed to the engine.
    """

    kind: str
    """``"file"`` - a document on disk.  ``"url"`` - a document served at runtime."""

    path: str | None = None
    """For ``kind="file"``: the file path. ``{fixture}`` resolves to the fixture directory."""

    url: str | None = None
    """For ``kind="url"``: an absolute URL, or a path relative to the base URL."""

    timeout: float = 15.0
    """How long to wait for the document (also retries while the app starts)."""

    @classmethod
    def from_file(cls, path: str, timeout: float = 15.0) -> SpecSource:
        return cls(kind="file", path=path, timeout=timeout)

    @classmethod
    def from_url(cls, url: str, timeout: float = 15.0) -> SpecSource:
        return cls(kind="url", url=url, timeout=timeout)


def _resolve_fixture(part: str, fixture_dir: Path) -> str:
    """Replace the ``{fixture}`` placeholder and normalize the separators."""
    if "{fixture}" not in part:
        return part
    tail = part.split("{fixture}", 1)[1].lstrip("/\\")
    if not tail:
        return str(fixture_dir)
    return str(fixture_dir / tail)


def _parse_openapi_text(text: str, *, origin: Any, yaml_hint: bool = False) -> dict[str, Any]:
    """Parse a JSON or YAML OpenAPI document and validate its shape."""
    if yaml_hint:
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - declared dependency
            raise SpecResolutionError(f"PyYAML is required to read the OpenAPI document at {origin}") from exc
        try:
            document = yaml.safe_load(text)
        except Exception as exc:
            raise SpecResolutionError(f"the OpenAPI document at {origin} is not valid YAML: {exc}") from exc
        return _validate_document(document, origin)
    try:
        document = json.loads(text)
    except ValueError as json_error:
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - declared dependency
            raise SpecResolutionError(f"the OpenAPI document at {origin} is not valid JSON: {json_error}") from exc
        try:
            document = yaml.safe_load(text)
        except Exception as yaml_error:
            raise SpecResolutionError(
                f"the OpenAPI document at {origin} is not valid JSON or YAML: {json_error}; {yaml_error}"
            ) from yaml_error
    return _validate_document(document, origin)


def resolve_spec(
    source: SpecSource | None,
    *,
    fixture_dir: Path | None = None,
    base_url: str | None = None,
    fallback_path: Path | None = None,
) -> dict[str, Any]:
    """Fetch, parse and validate the OpenAPI document of a configured source.

    Raises ``SpecResolutionError`` for every failure mode: a missing file, an
    unreachable endpoint, invalid JSON/YAML, a document that is not OpenAPI. A
    missing document is a **setup error** - it must never be reported as a
    clean security result.
    """
    if source is None:
        # No configured source: fall back to a static file next to the code,
        # which is the convention the Flask and Express fixtures follow.
        if fallback_path is not None and fallback_path.exists():
            source = SpecSource.from_file(str(fallback_path))
        else:
            raise SpecResolutionError(f"the application has no OpenAPI document at {fallback_path}")

    if source.kind == "file":
        if source.path is None:
            raise SpecResolutionError("the file source does not name a path")
        path = Path(_resolve_fixture(source.path, fixture_dir)) if fixture_dir else Path(source.path)
        if fixture_dir is not None and "{fixture}" in source.path:
            try:
                path.resolve().relative_to(fixture_dir.resolve())
            except ValueError:
                raise SpecResolutionError(f"the OpenAPI path escapes the fixture directory: {source.path!r}") from None
        if not path.exists():
            raise SpecResolutionError(f"the application has no OpenAPI document at {path}")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SpecResolutionError(f"the OpenAPI document at {path} could not be read: {exc}") from exc
        return _parse_openapi_text(
            text,
            origin=path,
            yaml_hint=path.suffix.lower() in {".yaml", ".yml"},
        )

    if source.kind == "url":
        import time as _time
        import urllib.error
        import urllib.request

        if source.url is None:
            raise SpecResolutionError("the url source does not name a URL")
        raw = source.url
        if "://" in raw:
            url = raw
        elif base_url:
            url = f"{base_url.rstrip('/')}/{raw.lstrip('/')}"
        else:
            raise SpecResolutionError(f"no base URL is available to resolve {source.url!r}")
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise SpecResolutionError(f"the OpenAPI URL must be an absolute http(s) URL: {source.url!r}")

        deadline = _time.time() + source.timeout
        last_error: Exception | None = None
        while _time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=5) as response:
                    body = response.read().decode("utf-8", errors="replace")
                return _parse_openapi_text(body, origin=url)
            except SpecResolutionError:
                raise
            except (urllib.error.URLError, OSError) as exc:
                last_error = exc
            _time.sleep(0.2)
        raise SpecResolutionError(
            f"the OpenAPI document at {url} was not reachable within {source.timeout}s: {last_error}"
        )

    raise SpecResolutionError(f"unknown OpenAPI source kind: {source.kind!r}")


def _validate_document(document: Any, origin: Any) -> dict[str, Any]:
    """Whether a parsed document is a usable OpenAPI document."""
    if not isinstance(document, dict):
        raise SpecResolutionError(f"the document at {origin} is not an OpenAPI object")
    if "openapi" not in document and "swagger" not in document:
        raise SpecResolutionError(f"the document at {origin} does not declare an OpenAPI version")
    paths = document.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SpecResolutionError(f"the document at {origin} declares no paths")
    return document


# --------------------------------------------------------------------------- #
# The launch contract
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AuthContract:
    """How an application exchanges credentials for a token and sends it back.

    The defaults describe the historical fixture convention (``POST /login``
    with a JSON ``{"username", "password"}`` body returning ``{"token": ...}``,
    sent as ``Authorization: Bearer <token>``). A manifest can declare a
    different contract without any application-specific branch in the engine.
    """

    login_path: str = "/login"
    method: str = "POST"
    username_field: str = "username"
    password_field: str = "password"
    token_field: str = "token"
    header_name: str = "Authorization"
    scheme: str = "Bearer"

    def login_payload(self, username: str, password: str) -> dict[str, str]:
        return {self.username_field: username, self.password_field: password}

    def token_from(self, payload: Any) -> str | None:
        """Read the token from a response payload.

        ``token_field`` may be a dotted path (``data.token``) so applications
        with an envelope response do not need a special case here.
        """
        current: Any = payload
        for part in self.token_field.split("."):
            if not isinstance(current, dict):
                return None
            current = current.get(part)
        if not isinstance(current, str) or not current.strip():
            return None
        return current

    def authorization_value(self, token: str) -> str:
        return f"{self.scheme} {token}" if self.scheme else token

    def headers(self, token: str) -> dict[str, str]:
        return {self.header_name: self.authorization_value(token)}


@dataclass
class LaunchSpec:
    """How to start, wait for and describe an application under test.

    This is the single source of truth for launching a target. It carries:

    * ``command`` - the executable, entry point and static arguments. The
      ``{fixture}`` placeholder resolves to the fixture directory, so the same
      specification works from any working directory;
    * ``environment`` - variables that override the ambient environment;
    * ``health_path`` - the endpoint that answers when the app is ready;
    * ``health_timeout`` - how long to wait for that endpoint;
    * ``database`` - the database *file name* inside the workspace, so replay
      can reopen the state a scan left behind;
    * ``spec_source`` - where the OpenAPI document comes from.

    Nothing here is framework-specific. Flask, FastAPI and Express are three
    values of this one contract, not three code paths.
    """

    command: list[str]
    environment: dict[str, str] | None = None
    health_path: str = "/health"
    health_timeout: float = 60.0
    database: str = "application.sqlite"
    spec_source: SpecSource | None = None
    #: ``"sqlite"`` (a file inside the workspace) or ``"postgres"`` (a
    #: disposable database provisioned by the harness).
    database_backend: str = "sqlite"
    #: For ``postgres``: the environment variable that receives the DSN.
    database_env: str = ""
    #: For ``postgres``: the schema allowlisted for attribution.
    database_schema: str = "public"
    #: When True the command is a full template using ``{database}`` and
    #: ``{variant}`` placeholders; the legacy standard flags are not appended.
    placeholders: bool = False
    #: For ``sqlite``: an optional path template (``{fixture}/...`` or
    #: ``{workspace}/...``) for applications that hardcode their database path.
    database_path: str | None = None
    #: The working directory of the launched process. ``None`` means the
    #: temporary workspace; a manifest may use ``{fixture}`` or
    #: ``{workspace}`` (with an optional relative subdirectory).
    workdir: str | None = None
    #: The environment variable that receives the chosen port.
    port_env: str = "PORT"
    #: Optional mapping from logical variant name to the value substituted for
    #: ``{variant}`` in the command and environment (for upstream switches
    #: such as ``0``/``1``).
    variant_values: dict[str, str] | None = None

    def with_environment(self, extra: dict[str, str]) -> LaunchSpec:
        """Return a new ``LaunchSpec`` with extra environment variables merged in."""
        return LaunchSpec(
            command=self.command,
            environment={**(self.environment or {}), **extra},
            health_path=self.health_path,
            health_timeout=self.health_timeout,
            database=self.database,
            spec_source=self.spec_source,
            database_backend=self.database_backend,
            database_env=self.database_env,
            database_schema=self.database_schema,
            placeholders=self.placeholders,
            database_path=self.database_path,
            workdir=self.workdir,
            port_env=self.port_env,
            variant_values=dict(self.variant_values) if self.variant_values is not None else None,
        )

    def variant_value(self, variant: str) -> str:
        if self.variant_values is not None and variant in self.variant_values:
            return self.variant_values[variant]
        return variant


#: The launch specification for the FastAPI fixture. FastAPI generates its
#: OpenAPI document at runtime and serves it on ``/openapi.json``.
LAUNCH_FASTAPI = LaunchSpec(
    command=[sys.executable, "{fixture}/app.py"],
    spec_source=SpecSource.from_url("/openapi.json"),
)

#: The launch specification for the Express fixture. The document is committed
#: to disk; the application runs on Node.js.
LAUNCH_EXPRESS = LaunchSpec(
    command=["node", "{fixture}/server.js"],
    spec_source=SpecSource.from_file("{fixture}/openapi.json"),
)

#: The launch specification for the Flask fixture.
LAUNCH_FLASK = LaunchSpec(
    command=[sys.executable, "{fixture}/app.py"],
    spec_source=SpecSource.from_file("{fixture}/openapi.json"),
)

#: The launch specification for the nonstandard-ownership fixture (Phase V).
LAUNCH_LINKED = LaunchSpec(
    command=[sys.executable, "{fixture}/app.py"],
    spec_source=SpecSource.from_file("{fixture}/openapi.json"),
)

#: The Phase V.1 adversarial fixture.
LAUNCH_ADVERSARIAL = LaunchSpec(
    command=[sys.executable, "{fixture}/app.py"],
    spec_source=SpecSource.from_file("{fixture}/openapi.json"),
)

#: The Phase V.2.2 mixed-ownership fixture (confirmed/candidate/unknown).
LAUNCH_MIXED = LaunchSpec(
    command=[sys.executable, "{fixture}/app.py"],
    spec_source=SpecSource.from_file("{fixture}/openapi.json"),
)


def launch_for(fixture_dir: Path) -> LaunchSpec | None:
    """Return the ``LaunchSpec`` for a fixture directory, or ``None`` if unknown."""
    _FIXTURE_LAUNCH: dict[str, LaunchSpec] = {
        "fastapi_store": LAUNCH_FASTAPI,
        "express_store": LAUNCH_EXPRESS,
        "flask_store": LAUNCH_FLASK,
        "linked_store": LAUNCH_LINKED,
        "adversarial_store": LAUNCH_ADVERSARIAL,
        "mixed_ownership": LAUNCH_MIXED,
    }
    return _FIXTURE_LAUNCH.get(fixture_dir.name)


def resolve_launch(fixture_dir: Path, explicit: LaunchSpec | None = None) -> LaunchSpec | None:
    """Resolve the launch specification for a fixture directory.

    If ``explicit`` is given it is always returned (the specification always wins
    over the fixture convention).  Otherwise the fixture convention is used, and
    ``None`` is returned for unknown directories.
    """
    if explicit is not None:
        return explicit
    return launch_for(fixture_dir)


def environment_for(
    launch: LaunchSpec,
    *,
    fixture_dir: Path | None = None,
    database: str | Path | None = None,
    variant: str | None = None,
) -> dict[str, str]:
    """The environment a launch runs in: ambient variables, overridden by the spec.

    The ``LaunchSpec``'s environment takes precedence over ambient variables.
    Manifest placeholders (``{fixture}``, ``{database}``, ``{variant}``,
    ``{python}``) are rendered when their values are supplied.
    """
    result = dict(os.environ)
    replacements = {"{python}": sys.executable}
    if fixture_dir is not None:
        replacements["{fixture}"] = str(fixture_dir)
    if database is not None:
        replacements["{database}"] = str(database)
    if variant is not None:
        replacements["{variant}"] = launch.variant_value(variant)
    for key, value in (launch.environment or {}).items():
        rendered = str(value)
        for placeholder, replacement in replacements.items():
            rendered = rendered.replace(placeholder, replacement)
        result[key] = rendered
    return result


def build_command(
    launch: LaunchSpec,
    fixture_dir: Path,
    db_path: str | Path,
    variant: str,
) -> list[str]:
    """Build the launch command for a fixture with the given vulnerability variant.

    The ``{fixture}`` placeholder in the specification's command resolves to
    the fixture directory - the entry point comes from the specification, never
    from a guess about which framework the directory belongs to.

    A manifest launch uses explicit placeholders (``{port}`` stays for the
    twin, ``{database}``, ``{variant}`` and ``{python}`` are rendered) and
    never receives the legacy ``--db/--port/--vulnerability`` flags.
    """
    if launch.placeholders:
        replacements = {
            "{fixture}": str(fixture_dir),
            "{database}": str(db_path),
            "{variant}": launch.variant_value(variant),
            "{python}": sys.executable,
        }
        command: list[str] = []
        for part in launch.command:
            rendered = part
            for placeholder, value in replacements.items():
                rendered = rendered.replace(placeholder, value)
            command.append(rendered)
        return command
    command = [_resolve_fixture(part, fixture_dir) for part in launch.command]
    # The standard contract every legacy fixture implements.
    command += ["--db", str(db_path), "--port", "{port}", "--vulnerability", variant]
    return command


@dataclass(frozen=True)
class IdentitySpec:
    """One explicit test identity declared by a validation manifest."""

    username: str
    password: str
    roles: tuple[str, ...]


@dataclass(frozen=True)
class ValidationManifest:
    """Everything a manifest-declared external application tells the harness."""

    launch: LaunchSpec
    variants: dict[str, tuple[str, ...]]
    identities: dict[str, IdentitySpec]
    required_identities: tuple[str, ...]
    auth: AuthContract = field(default_factory=AuthContract)
    exclude_paths: tuple[str, ...] = ()


_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
_SCHEME_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_FIELD_NAME = re.compile(r"^[^\s\x00-\x1f]+$")
_FIELD_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


def _validate_contained_template(template: Any, *, origin: str, label: str, allow_root: bool) -> str:
    """Validate a ``{fixture}``/``{workspace}`` path template against traversal."""
    if not isinstance(template, str) or not template.strip():
        raise ValidationManifestError(f"{origin}: {label} must be a non-empty string")
    if "\x00" in template:
        raise ValidationManifestError(f"{origin}: {label} contains a NUL byte")
    normalized = template.replace("\\", "/")
    for root in ("{fixture}", "{workspace}"):
        if normalized == root:
            if allow_root:
                return template
            continue
        if normalized.startswith(root + "/"):
            tail = normalized[len(root) + 1 :].strip("/")
            parts = [part for part in tail.split("/") if part not in ("", ".")]
            if not parts:
                if allow_root:
                    return template
                continue
            if ".." in parts or any(":" in part for part in parts):
                raise ValidationManifestError(f"{origin}: {label} must stay inside {root}")
            return template
    raise ValidationManifestError(
        f"{origin}: {label} must start with '{{fixture}}' or '{{workspace}}' and stay inside that directory"
    )


def _parse_auth_contract(data: Any, origin: str) -> AuthContract:
    if data is None:
        return AuthContract()
    if not isinstance(data, dict):
        raise ValidationManifestError(f"{origin}: auth must be an object")
    allowed = {
        "login_path",
        "method",
        "username_field",
        "password_field",
        "token_field",
        "header_name",
        "scheme",
    }
    unknown = set(data) - allowed
    if unknown:
        raise ValidationManifestError(f"{origin}: auth has unknown fields {sorted(unknown)}")
    defaults = AuthContract()
    login_path = data.get("login_path", defaults.login_path)
    if not isinstance(login_path, str) or not login_path.startswith("/") or any(ch.isspace() for ch in login_path):
        raise ValidationManifestError(f"{origin}: auth.login_path must be an absolute path starting with '/'")
    method = data.get("method", defaults.method)
    if not isinstance(method, str) or method.upper() not in {"POST", "PUT", "PATCH"}:
        raise ValidationManifestError(f"{origin}: auth.method must be one of POST, PUT or PATCH")
    fields: dict[str, str] = {}
    for key in ("username_field", "password_field"):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, str) or not value or not _FIELD_NAME.fullmatch(value):
            raise ValidationManifestError(f"{origin}: auth.{key} must be a non-empty field name")
        fields[key] = value
    token_field = data.get("token_field", defaults.token_field)
    if not isinstance(token_field, str) or not _FIELD_PATH.fullmatch(token_field):
        raise ValidationManifestError(f"{origin}: auth.token_field must be a field name or a dotted field path")
    header_name = data.get("header_name", defaults.header_name)
    if not isinstance(header_name, str) or not _HEADER_NAME.fullmatch(header_name):
        raise ValidationManifestError(f"{origin}: auth.header_name must be a valid HTTP header name")
    scheme = data.get("scheme", defaults.scheme)
    if not isinstance(scheme, str) or (scheme and not _SCHEME_NAME.fullmatch(scheme)):
        raise ValidationManifestError(f"{origin}: auth.scheme must be a scheme name or an empty string")
    return AuthContract(
        login_path=login_path,
        method=method.upper(),
        username_field=fields["username_field"],
        password_field=fields["password_field"],
        token_field=token_field,
        header_name=header_name,
        scheme=scheme,
    )


def _parse_exclude_paths(data: Any, origin: str) -> tuple[str, ...]:
    if data is None:
        return ()
    if not isinstance(data, list) or any(
        not isinstance(path, str) or not path.startswith("/") or any(ch.isspace() for ch in path) for path in data
    ):
        raise ValidationManifestError(f"{origin}: exclude_paths must be a list of absolute paths")
    if len(set(data)) != len(data):
        raise ValidationManifestError(f"{origin}: exclude_paths repeats a path")
    return tuple(data)


def _parse_manifest_spec(data: Any, origin: str) -> SpecSource:
    if not isinstance(data, dict):
        raise ValidationManifestError(f"{origin}: spec must be an object")
    unknown = set(data) - {"kind", "path", "url", "timeout"}
    if unknown:
        raise ValidationManifestError(f"{origin}: spec has unknown fields {sorted(unknown)}")
    kind = data.get("kind")
    if kind not in {"file", "url"}:
        raise ValidationManifestError(f"{origin}: spec.kind must be 'file' or 'url'")
    if kind == "file":
        if "url" in data or not isinstance(data.get("path"), str) or not data["path"].strip():
            raise ValidationManifestError(f"{origin}: a file spec must declare a non-empty path and no url")
        path, url = data["path"], None
    else:
        if "path" in data or not isinstance(data.get("url"), str) or not data["url"].strip():
            raise ValidationManifestError(f"{origin}: a url spec must declare a non-empty url and no path")
        path, url = None, data["url"]
    timeout = data.get("timeout", 15.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValidationManifestError(f"{origin}: spec.timeout must be a positive number")
    return SpecSource(kind=kind, path=path, url=url, timeout=float(timeout))


def _parse_manifest_launch(
    data: Any, spec: SpecSource, variants: dict[str, tuple[str, ...]], origin: str
) -> LaunchSpec:
    if not isinstance(data, dict):
        raise ValidationManifestError(f"{origin}: launch must be an object")
    unknown = set(data) - {
        "command",
        "environment",
        "health_path",
        "health_timeout",
        "database",
        "workdir",
        "port_env",
        "variant_values",
    }
    if unknown:
        raise ValidationManifestError(f"{origin}: launch has unknown fields {sorted(unknown)}")
    command = data.get("command")
    if (
        not isinstance(command, list)
        or not command
        or any(not isinstance(part, str) or not part.strip() for part in command)
    ):
        raise ValidationManifestError(f"{origin}: launch.command must be a non-empty list of strings")
    environment = data.get("environment", {})
    if not isinstance(environment, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) for key, value in environment.items()
    ):
        raise ValidationManifestError(f"{origin}: launch.environment must map strings to strings")
    health_path = data.get("health_path", "/health")
    if not isinstance(health_path, str) or not health_path.startswith("/"):
        raise ValidationManifestError(f"{origin}: launch.health_path must start with '/'")
    health_timeout = data.get("health_timeout", 60.0)
    if isinstance(health_timeout, bool) or not isinstance(health_timeout, (int, float)) or health_timeout <= 0:
        raise ValidationManifestError(f"{origin}: launch.health_timeout must be a positive number")
    workdir = data.get("workdir")
    if workdir is not None:
        _validate_contained_template(workdir, origin=origin, label="launch.workdir", allow_root=True)
    port_env = data.get("port_env", "PORT")
    if not isinstance(port_env, str) or not _ENV_NAME.fullmatch(port_env):
        raise ValidationManifestError(f"{origin}: launch.port_env must be a valid environment variable name")
    variant_values = data.get("variant_values")
    if variant_values is not None:
        if not isinstance(variant_values, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) or not value for key, value in variant_values.items()
        ):
            raise ValidationManifestError(
                f"{origin}: launch.variant_values must map variant names to non-empty strings"
            )
        if set(variant_values) != set(variants):
            raise ValidationManifestError(
                f"{origin}: launch.variant_values must name exactly the declared variants {sorted(variants)}"
            )
    database = data.get("database")
    if not isinstance(database, dict):
        raise ValidationManifestError(f"{origin}: launch.database must be an object")
    backend = database.get("backend")
    if backend not in {"sqlite", "postgres"}:
        raise ValidationManifestError(f"{origin}: launch.database.backend must be 'sqlite' or 'postgres'")
    if backend == "sqlite":
        unknown = set(database) - {"backend", "filename", "path"}
        if unknown:
            raise ValidationManifestError(f"{origin}: sqlite database has unknown fields {sorted(unknown)}")
        if "filename" in database and "path" in database:
            raise ValidationManifestError(f"{origin}: sqlite database cannot declare both filename and path")
        database_path: str | None = None
        if "path" in database:
            database_path = _validate_contained_template(
                database["path"], origin=origin, label="launch.database.path", allow_root=False
            )
            database_name = ""
        else:
            filename = database.get("filename", "application.sqlite")
            if (
                not isinstance(filename, str)
                or not filename
                or Path(filename).name != filename
                or ".." in Path(filename).parts
            ):
                raise ValidationManifestError(f"{origin}: sqlite database filename must be a plain file name")
            database_name = filename
        database_env = ""
        database_schema = "public"
    else:
        unknown = set(database) - {"backend", "env", "schema"}
        if unknown:
            raise ValidationManifestError(f"{origin}: postgres database has unknown fields {sorted(unknown)}")
        database_env = database.get("env", "MIZAN_DATABASE_URL")
        if not isinstance(database_env, str) or not _ENV_NAME.fullmatch(database_env):
            raise ValidationManifestError(f"{origin}: postgres database env must be a valid variable name")
        database_schema = database.get("schema", "public")
        if not isinstance(database_schema, str) or not database_schema.strip():
            raise ValidationManifestError(f"{origin}: postgres database schema must be a non-empty string")
        database_name = ""
        database_path = None
    return LaunchSpec(
        command=list(command),
        environment=dict(environment) or None,
        health_path=health_path,
        health_timeout=float(health_timeout),
        database=database_name,
        spec_source=spec,
        database_backend=backend,
        database_env=database_env,
        database_schema=database_schema,
        placeholders=True,
        database_path=database_path,
        workdir=workdir,
        port_env=port_env,
        variant_values=dict(variant_values) if variant_values is not None else None,
    )


def _parse_manifest_identities(data: Any, origin: str) -> dict[str, IdentitySpec]:
    if not isinstance(data, dict) or not data:
        raise ValidationManifestError(f"{origin}: identities must be a non-empty object")
    identities: dict[str, IdentitySpec] = {}
    for name, item in data.items():
        if not isinstance(name, str) or not name.strip():
            raise ValidationManifestError(f"{origin}: every identity must have a non-empty name")
        if not isinstance(item, dict):
            raise ValidationManifestError(f"{origin}: identity {name!r} must be an object")
        unknown = set(item) - {"username", "password", "roles"}
        if unknown:
            raise ValidationManifestError(f"{origin}: identity {name!r} has unknown fields {sorted(unknown)}")
        username, password = item.get("username"), item.get("password")
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValidationManifestError(f"{origin}: identity {name!r} must declare username and password")
        roles = item.get("roles")
        if (
            not isinstance(roles, list)
            or not roles
            or any(not isinstance(role, str) or not role for role in roles)
            or len(set(roles)) != len(roles)
        ):
            raise ValidationManifestError(f"{origin}: identity {name!r} must declare a non-empty roles list")
        identities[name] = IdentitySpec(username=username, password=password, roles=tuple(roles))
    return identities


def _parse_validation_manifest(data: Any, *, origin: str) -> ValidationManifest:
    if not isinstance(data, dict):
        raise ValidationManifestError(f"{origin}: the validation manifest must be a JSON object")
    unknown = set(data) - {
        "version",
        "launch",
        "spec",
        "variants",
        "identities",
        "required_identities",
        "auth",
        "exclude_paths",
    }
    if unknown:
        raise ValidationManifestError(f"{origin}: unknown top-level fields {sorted(unknown)}")
    if data.get("version") != 1:
        raise ValidationManifestError(f"{origin}: unsupported validation manifest version {data.get('version')!r}")
    for required_field in ("launch", "spec", "variants", "identities"):
        if required_field not in data:
            raise ValidationManifestError(f"{origin}: missing required field {required_field!r}")
    spec = _parse_manifest_spec(data["spec"], origin)
    variants = _validate_variants(data["variants"], origin=origin)
    launch = _parse_manifest_launch(data["launch"], spec, variants, origin)
    identities = _parse_manifest_identities(data["identities"], origin)
    auth = _parse_auth_contract(data.get("auth"), origin)
    exclude_paths = _parse_exclude_paths(data.get("exclude_paths"), origin)
    required = data.get("required_identities", ["alice", "bob"])
    if (
        not isinstance(required, list)
        or not required
        or any(not isinstance(name, str) or not name for name in required)
        or len(set(required)) != len(required)
    ):
        raise ValidationManifestError(f"{origin}: required_identities must be a non-empty list of unique names")
    missing = sorted(set(required) - set(identities))
    if missing:
        raise ValidationManifestError(f"{origin}: required identities are not declared: {missing}")
    return ValidationManifest(
        launch=launch,
        variants=variants,
        identities=identities,
        required_identities=tuple(required),
        auth=auth,
        exclude_paths=exclude_paths,
    )


def load_validation_manifest(application: str | Path) -> ValidationManifest | None:
    """Load ``mizan-validation.json`` from an application directory, if present."""
    path = Path(application) / MANIFEST_FILE
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValidationManifestError(f"cannot read validation manifest {path}: {exc}") from exc
    return _parse_validation_manifest(data, origin=str(path))


# --------------------------------------------------------------------------- #
# Accounting and results
# --------------------------------------------------------------------------- #


@dataclass
class RequestAccounting:
    """Where every request went."""

    bootstrap: int = 0
    """The requests that obtained the tokens."""
    learning: int = 0
    """The requests of the learning phase."""
    attack: int = 0
    """The requests of the probes."""
    budget: int | None = None
    budget_exhausted: bool = False

    @property
    def total(self) -> int:
        return self.bootstrap + self.learning + self.attack

    def to_dict(self) -> dict[str, Any]:
        return {
            "bootstrap": self.bootstrap,
            "learning": self.learning,
            "attack": self.attack,
            "total": self.total,
            "budget": self.budget,
            "budget_exhausted": self.budget_exhausted,
        }


@dataclass
class ValidationResult:
    """What the scan of an independent application found."""

    application: str
    variant: str
    finding_count: int = 0
    law_types: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    setup_error: str | None = None
    traffic_lines: int = 0
    missing_identities: list[str] = field(default_factory=list)
    workspace: str | None = None
    requests: RequestAccounting = field(default_factory=RequestAccounting)
    coverage: ScanCoverage = field(default_factory=ScanCoverage)
    #: Phase V: the ownership graph report for this scan (explainability).
    ownership: dict[str, Any] = field(default_factory=dict)
    #: Replay results when ``replay_findings`` was requested.
    replays: list[dict[str, Any]] = field(default_factory=list)

    @property
    def verdict(self) -> Verdict:
        """What the scan concluded.

        The order matters and each branch is a distinct claim:

        * a failed setup or execution is ``ERROR`` - a scan that could not run
          proved nothing, even if it saw no finding;
        * a proven finding is ``FINDINGS`` - a real violation keeps precedence
          over incomplete coverage, which stays visible;
        * ``CLEAN`` requires meaningful coverage **and** every relevant required
          check (L2/L3) to have reached a decision. An eligible check that was
          never attempted, or an attempted check that remains unresolved, is
          not evidence of safety;
        * a confirmed, action-scoped grant is a *resolved* decision, not an
          unresolved check. It is counted as such in the per-law counters;
        * everything else is ``INCONCLUSIVE``, including a truncated budget and
          a scan with no meaningful eligible security checks.
        """
        if self.error is not None or self.setup_error is not None:
            return Verdict.ERROR
        if self.finding_count > 0:
            return Verdict.FINDINGS
        coverage = self.coverage
        if not coverage.meaningful or not coverage.has_law_coverage:
            return Verdict.INCONCLUSIVE
        if coverage.unresolved_checks > 0 or coverage.pending_checks > 0:
            return Verdict.INCONCLUSIVE
        return Verdict.CLEAN

    @property
    def clean(self) -> bool:
        """Whether the scan is entitled to say it found nothing.

        This is deliberately **not** "the scan found no findings". A scan that
        never learned anything, never discovered a resource, never identified a
        check or never ran one has no standing to make that claim - it must
        report ``INCONCLUSIVE``, and this property says so by staying False.
        """
        return self.verdict is Verdict.CLEAN

    @property
    def inconclusive(self) -> bool:
        """Whether the scan could not establish enough coverage."""
        return self.verdict is Verdict.INCONCLUSIVE

    @property
    def evidence_complete(self) -> bool:
        """Every finding identifies a principal, an endpoint and a resource."""
        for finding in self.findings:
            steps = finding.get("steps") or []
            if not finding.get("principal") or not finding.get("resource") or not steps:
                return False
            if not steps[0].get("method") or not steps[0].get("url"):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "application": self.application,
            "variant": self.variant,
            "finding_count": self.finding_count,
            "law_types": list(self.law_types),
            "requests": self.requests.to_dict(),
            "findings": self.findings,
            "error": self.error,
            "setup_error": self.setup_error,
            "verdict": self.verdict.value,
            "clean": self.clean,
            "inconclusive": self.inconclusive,
            "coverage": self.coverage.to_dict(),
            "ownership": self.ownership,
            "evidence_complete": self.evidence_complete,
            "traffic_lines": self.traffic_lines,
            "missing_identities": list(self.missing_identities),
            "workspace": self.workspace,
            "replays": list(self.replays),
        }


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #


def _login(base_url: str, username: str, password: str, *, auth: AuthContract | None = None) -> str | None:
    """Get a token from the application's own login endpoint."""
    import requests

    contract = auth or AuthContract()
    url = base_url.rstrip("/") + "/" + contract.login_path.lstrip("/")
    try:
        response = requests.request(
            contract.method,
            url,
            json=contract.login_payload(username, password),
            timeout=15,
        )
    except Exception:
        return None
    if not (200 <= response.status_code < 300):
        return None
    try:
        payload = response.json()
    except Exception:
        return None
    return contract.token_from(payload)


def _authenticate(
    base_url: str,
    credentials: dict[str, tuple[str, str]],
    required: list[str],
    *,
    auth: AuthContract | None = None,
) -> tuple[dict[str, str], list[str], int]:
    """Log in as every expected identity.

    Returns the tokens, the identities that could not be authenticated, and
    the number of login requests that were actually sent. A missing identity is
    a setup error, not a result - and the accounting counts the requests that
    were really made, not the ones that were planned.
    """
    tokens: dict[str, str] = {}
    missing: list[str] = []
    attempted = 0
    for principal in required:
        entry = credentials.get(principal)
        if entry is None:
            # No credentials were configured: no request was made.
            missing.append(principal)
            continue
        username, password = entry
        attempted += 1
        token = _login(base_url, username, password, auth=auth)
        if not token:
            missing.append(principal)
            continue
        tokens[principal] = token
    return tokens, missing, attempted


# --------------------------------------------------------------------------- #
# The scan
# --------------------------------------------------------------------------- #


def _payload_contains(payload: Any, needle: Any) -> bool:
    if payload is None or isinstance(payload, bool):
        return False
    if isinstance(payload, dict):
        return any(_payload_contains(value, needle) for value in payload.values())
    if isinstance(payload, list):
        return any(_payload_contains(item, needle) for item in payload)
    return str(payload) == str(needle)


def replay_finding(
    finding: dict[str, Any],
    base_url: str,
    tokens: dict[str, str],
    *,
    auth: AuthContract | None = None,
    attributor: Any | None = None,
    restore: Any | None = None,
) -> dict[str, Any]:
    """Replay one finding's decisive request against the running application.

    Returns a secret-free record: law, principal, resource, whether the
    violation reproduced, and a short detail. For L3 the effect is verified by
    the owner's HTTP readback when that representation exists, or by an
    attributed before/after database diff through the existing attributor when
    the server exposes no readable representation (204/empty response or a
    write-only credential field). A missing confirmation is never a success.
    """
    import requests

    law = str(finding.get("law") or "")
    principal = str(finding.get("principal") or "")
    resource = str(finding.get("resource") or "")
    record: dict[str, Any] = {
        "law": law,
        "principal": principal,
        "resource": resource,
        "reproduced": False,
        "detail": "",
    }
    steps = finding.get("steps") or []
    if law not in {"L2", "L3"}:
        record["detail"] = f"replay is not implemented for law {law!r}"
        return record
    if not steps or principal not in tokens:
        record["detail"] = "the finding has no replayable step or no token for its principal"
        return record
    step = steps[-1]
    method = str(step.get("method") or "").upper()
    url = str(step.get("url") or "")
    if not method or not url:
        record["detail"] = "the decisive step has no method or URL"
        return record
    parts = urlsplit(url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    contract = auth or AuthContract()
    body = step.get("body")
    headers = contract.headers(tokens[principal])
    replay_events: list[Any] = []
    before_snapshot: Any = None
    use_db_diff = law == "L3" and attributor is not None
    if use_db_diff and callable(restore):
        try:
            restore()
        except Exception as exc:
            record["detail"] = f"replay baseline restore failed: {type(exc).__name__}"
            return record
    if use_db_diff:
        try:
            before_snapshot = attributor.snapshot(principal=principal, request_id="replay")
        except Exception as exc:
            record["detail"] = f"replay database snapshot failed: {type(exc).__name__}"
            return record
    try:
        response = requests.request(
            method,
            base_url.rstrip("/") + path,
            headers=headers,
            json=body if isinstance(body, dict) else None,
            timeout=15,
        )
    except Exception as exc:
        record["detail"] = f"replay request failed: {type(exc).__name__}"
        return record
    if use_db_diff:
        try:
            replay_events = attributor.diff(
                before_snapshot,
                principal=principal,
                method=method,
                path=urlsplit(base_url.rstrip("/") + path).path,
                request_id="replay",
                source_fields=set(body) if isinstance(body, dict) else set(),
            )
        except Exception as exc:
            record["detail"] = f"replay database diff failed: {type(exc).__name__}"
            if callable(restore):
                try:
                    restore()
                except Exception:
                    pass
            return record
    if not (200 <= response.status_code < 300):
        record["detail"] = f"replay answered HTTP {response.status_code}"
        if callable(restore) and use_db_diff:
            try:
                restore()
            except Exception:
                pass
        return record
    try:
        payload = response.json()
    except ValueError:
        payload = response.text
    evidence = finding.get("evidence") or {}
    if law == "L2":
        owner = evidence.get("owner") or evidence.get("row_owner")
        object_id = resource.rsplit(":", 1)[-1]
        reproduced = _payload_contains(payload, object_id) and (owner is None or _payload_contains(payload, owner))
        record["reproduced"] = bool(reproduced and owner != principal)
        record["detail"] = "the unauthorized read returned the object" if reproduced else "the object was not returned"
        return record

    # L3: verify the persisted value by reading the resource back as its owner,
    # or by an attributed database diff when no readable representation exists.
    owner = evidence.get("owner") or evidence.get("row_owner")
    readback_payload: Any = None
    readback_status: int | None = None
    if owner and owner in tokens:
        try:
            readback = requests.get(
                base_url.rstrip("/") + path,
                headers=contract.headers(tokens[owner]),
                timeout=15,
            )
            readback_status = readback.status_code
            if 200 <= readback.status_code < 300:
                try:
                    readback_payload = readback.json()
                except ValueError:
                    readback_payload = readback.text
        except Exception:
            readback_payload = None
    event = evidence.get("event") if isinstance(evidence.get("event"), dict) else {}
    expected_changes: dict[str, Any] = {}
    if isinstance(event.get("columns"), dict):
        expected_changes = dict(event["columns"])
    elif isinstance(evidence.get("columns"), list) and isinstance(body, dict):
        expected_changes = {key: body[key] for key in evidence["columns"] if key in body}
    elif isinstance(body, dict):
        expected_changes = dict(body)
    if expected_changes and isinstance(readback_payload, dict):
        persisted = all(
            key in readback_payload and str(readback_payload[key]) == str(value)
            for key, value in expected_changes.items()
        )
    elif expected_changes:
        persisted = all(_payload_contains(payload, value) for value in expected_changes.values())
    else:
        persisted = False
    database_confirmed = False
    if not persisted and use_db_diff:
        expected_table = str(event.get("table") or "")
        expected_row = str(event.get("row_key") or event.get("row_id") or "")
        expected_columns = set(event.get("columns") or {}) or set(evidence.get("columns") or [])
        for changed_event in replay_events:
            if changed_event.principal != principal or changed_event.attribution != "confirmed":
                continue
            if expected_table and changed_event.table != expected_table:
                continue
            changed_row = str(changed_event.row_key or changed_event.row_id)
            if expected_row and changed_row != expected_row:
                continue
            changed_columns = set(changed_event.columns)
            if expected_columns and not expected_columns.issubset(changed_columns):
                continue
            if not expected_columns and not changed_columns:
                continue
            database_confirmed = True
            break
        persisted = database_confirmed
    record["reproduced"] = bool(persisted)
    if database_confirmed:
        record["detail"] = (
            f"the write persisted in database table {event.get('table')!r} "
            f"(row {event.get('row_key') or event.get('row_id')!r}); no HTTP readback was required"
        )
    else:
        record["detail"] = (
            f"the write persisted (readback HTTP {readback_status})"
            if persisted
            else f"the write was not confirmed by readback (HTTP {readback_status}) or database diff"
        )
    if callable(restore) and use_db_diff:
        try:
            restore()
        except Exception:
            pass
    return record


@dataclass
class _DatabaseProvision:
    """A database provisioned for one validation scan."""

    text: str
    data_paths: list[Path]
    backend: str
    schema: str = "public"


@contextmanager
def _disposable_postgres_dsn() -> Any:
    """Create and drop one disposable database on a local PostgreSQL server."""
    import psycopg
    from psycopg import sql

    from mizan.postgres_twin import database_dsn

    dsn = os.environ.get("MIZAN_VALIDATION_POSTGRES_DSN") or os.environ.get("MIZAN_TEST_POSTGRES_DSN")
    server = None
    pgdata = None
    if not dsn:
        try:
            import pgserver
        except ImportError as exc:
            raise ValidationSetupError("the postgres backend needs pgserver or MIZAN_VALIDATION_POSTGRES_DSN") from exc
        pgdata = Path(tempfile.mkdtemp(prefix="mizan-validation-pg-"))
        server = pgserver.get_server(pgdata=pgdata, cleanup_mode="delete")
        dsn = server.get_uri()
    name = "mizan_validation_" + uuid.uuid4().hex[:12]
    admin = None
    try:
        admin = psycopg.connect(dsn, autocommit=True, connect_timeout=15)
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        app_dsn = database_dsn(dsn, name)
        try:
            yield app_dsn
        finally:
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    with admin.cursor() as cursor:
                        cursor.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))
                    break
                except psycopg.errors.ObjectInUse:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
    finally:
        if admin is not None:
            admin.close()
        if server is not None:
            try:
                server.cleanup()
            except Exception:
                pass
        if pgdata is not None:
            shutil.rmtree(pgdata, ignore_errors=True)


def _resolve_contained_path(template: str, fixture_dir: Path, workspace: Path, *, label: str) -> Path:
    """Resolve a validated ``{fixture}``/``{workspace}`` template safely."""
    normalized = template.replace("\\", "/")
    if normalized == "{fixture}":
        base, tail = fixture_dir, ""
    elif normalized == "{workspace}":
        base, tail = workspace, ""
    elif normalized.startswith("{fixture}/"):
        base, tail = fixture_dir, normalized[len("{fixture}/") :]
    elif normalized.startswith("{workspace}/"):
        base, tail = workspace, normalized[len("{workspace}/") :]
    else:
        raise ValidationSetupError(f"{label} must start with '{{fixture}}' or '{{workspace}}'")
    parts = [part for part in tail.split("/") if part not in ("", ".")]
    if ".." in parts or any(":" in part for part in parts):
        raise ValidationSetupError(f"{label} escapes its root")
    candidate = base.joinpath(*parts) if parts else base
    try:
        candidate.resolve().relative_to(base.resolve())
    except ValueError:
        raise ValidationSetupError(f"{label} escapes its root") from None
    return candidate


def _resolve_workdir(launch: LaunchSpec | None, fixture_dir: Path, workspace: Path) -> Path:
    if launch is None or launch.workdir is None:
        return workspace
    workdir = _resolve_contained_path(launch.workdir, fixture_dir, workspace, label="launch.workdir")
    if not workdir.is_dir():
        raise ValidationSetupError(f"launch.workdir is not an existing directory: {workdir}")
    return workdir


@contextmanager
def _provision_database(launch: LaunchSpec | None, root: Path, fixture_dir: Path) -> Any:
    backend = launch.database_backend if launch is not None else "sqlite"
    if backend == "sqlite":
        if launch is not None and launch.database_path:
            path = _resolve_contained_path(launch.database_path, fixture_dir, root, label="launch.database.path")
            if path == fixture_dir or path == root:
                raise ValidationSetupError("launch.database.path must name a file, not a directory")
            path.parent.mkdir(parents=True, exist_ok=True)
        else:
            filename = launch.database if launch is not None and launch.database else "application.sqlite"
            if Path(filename).name != filename or ".." in Path(filename).parts:
                raise ValidationSetupError("sqlite database filename must be a plain file name")
            path = root / filename
        yield _DatabaseProvision(text=str(path), data_paths=[path], backend="sqlite")
        return
    if backend == "postgres":
        schema = launch.database_schema if launch is not None else "public"
        with _disposable_postgres_dsn() as dsn:
            yield _DatabaseProvision(text=str(dsn), data_paths=[], backend="postgres", schema=schema)
        return
    raise ValidationSetupError(f"unknown database backend {backend!r}")


def scan_application(
    application: str | Path,
    *,
    variant: str = "clean",
    vulnerable: bool = False,
    workspace: str | Path | None = None,
    keep_workspace: bool | None = None,
    budget: int = 60,
    credentials: dict[str, tuple[str, str]] | None = None,
    required_identities: list[str] | None = None,
    observer: Any | None = None,
    launch: LaunchSpec | None = None,
    replay_findings: bool = False,
) -> ValidationResult:
    """Start an independent application and attack it.

    ``credentials`` maps a principal to ``(username, password)``. The
    application issues the tokens; Mizan never invents them. Passing ``None``
    uses the manifest identities when a manifest exists, otherwise the
    documented default test identities; passing an explicit mapping (even an
    empty one) always wins - an explicit empty mapping is a setup error, not a
    reason to fall back to the defaults.

    ``required_identities`` names the principals the scan must be able to
    authenticate. It defaults to the manifest declaration when present,
    otherwise to ``REQUIRED_IDENTITIES`` - the two unprivileged identities
    that L2 and L3 need. A scan that cannot authenticate all of them is a
    setup error.

    ``keep_workspace``: if True, the temporary workspace directory is retained
    after the scan for replay purposes.

    ``observer``: an optional callable that is called with the running Twin.

    ``launch``: the launch contract. When given, it overrides the fixture
    convention entirely; a manifest still supplies variants, identities and
    the OpenAPI source unless the explicit launch declares its own source.
    """
    application_path = Path(application).resolve()
    accounting = RequestAccounting(budget=budget)
    result = ValidationResult(application=str(application_path), variant=variant, requests=accounting)
    created_workspace = workspace is None
    root = Path(workspace) if workspace else Path(tempfile.mkdtemp(prefix=f"mizan-validate-{variant}-"))
    root.mkdir(parents=True, exist_ok=True)
    result.workspace = str(root) if keep_workspace else None

    try:
        manifest = load_validation_manifest(application_path)
        variants_map = dict(manifest.variants) if manifest is not None else expected_variants(application_path)
    except ValidationManifestError as exc:
        result.setup_error = f"validation manifest error: {exc}"
        if created_workspace and not keep_workspace:
            shutil.rmtree(root, ignore_errors=True)
        return result
    if variant not in variants_map:
        if created_workspace and not keep_workspace:
            shutil.rmtree(root, ignore_errors=True)
        raise ValueError(f"unknown variant {variant!r} for this fixture; expected one of {sorted(variants_map)}")

    app_dir = application_path
    resolved_launch = resolve_launch(app_dir, launch)
    if resolved_launch is None and manifest is not None:
        resolved_launch = manifest.launch

    traffic_path = root / "traffic.jsonl"
    traffic_path.unlink(missing_ok=True)
    auth_contract = manifest.auth if manifest is not None else AuthContract()
    learning_exclusions = {auth_contract.login_path}
    if manifest is not None:
        learning_exclusions.update(manifest.exclude_paths)

    provision_ctx = _provision_database(resolved_launch, root, app_dir)
    try:
        provision = provision_ctx.__enter__()
    except Exception as exc:
        result.setup_error = f"database setup failed: {type(exc).__name__}: {exc}"
        if created_workspace and not keep_workspace:
            shutil.rmtree(root, ignore_errors=True)
        return result

    twin = None
    proxy = RecordingProxy("http://127.0.0.1:1", traffic_path)
    attributor = None
    try:
        try:
            workdir = _resolve_workdir(resolved_launch, app_dir, root)
        except ValidationSetupError as exc:
            result.setup_error = str(exc)
            return result
        if resolved_launch is not None:
            command = build_command(resolved_launch, app_dir, provision.text, variant)
            env = environment_for(resolved_launch, fixture_dir=app_dir, database=provision.text, variant=variant)
            if resolved_launch.database_backend == "postgres" and resolved_launch.database_env:
                env[resolved_launch.database_env] = provision.text
        else:
            # No specification at all: the fallback is the Python convention,
            # and it is explicit here so a Node.js target without a
            # specification fails loudly instead of being started with the
            # wrong interpreter.
            command = script_command(
                app_dir / "app.py", "--db", provision.text, "--port", "{port}", "--vulnerability", variant
            )
            env = dict(os.environ)
            if vulnerable:
                env["STORE_VULNERABLE"] = "1"
            else:
                env.pop("STORE_VULNERABLE", None)
        health_path = resolved_launch.health_path if resolved_launch else "/health"
        health_timeout = resolved_launch.health_timeout if resolved_launch else 60.0
        port_env = resolved_launch.port_env if resolved_launch else "PORT"
        spec = TwinSpec(
            command=command,
            workdir=workdir,
            env=env,
            data_paths=provision.data_paths,
            health_path=health_path,
            health_timeout=health_timeout,
            port_env=port_env,
        )
        twin = Twin(spec, workspace=root / "twin")
        twin.start()

        if observer is not None:
            try:
                observer(twin)
            except Exception as exc:
                raise RuntimeError(f"the observer failed: {exc}") from exc

        proxy = RecordingProxy(twin.base_url, traffic_path)
        proxy.start()

        manifest_identities = manifest.identities if manifest is not None else {}
        if credentials is None:
            if manifest_identities:
                credentials = {name: (item.username, item.password) for name, item in manifest_identities.items()}
            else:
                credentials = {
                    "alice": ("alice", "alice-secret"),
                    "bob": ("bob", "bob-secret"),
                    "root": ("root", "root-secret"),
                }
        if required_identities is not None:
            required = list(required_identities)
        elif manifest is not None:
            required = list(manifest.required_identities)
        else:
            required = list(REQUIRED_IDENTITIES)

        tokens, missing, bootstrap_requests = _authenticate(twin.base_url, credentials, required, auth=auth_contract)
        accounting.bootstrap = bootstrap_requests
        result.missing_identities = missing
        if missing:
            result.setup_error = f"could not authenticate: {', '.join(missing)}"
            return result

        # The application issued opaque tokens: the proxy is told who owns what
        # *before* the traffic is recorded, otherwise the learning phase would
        # produce anonymous requests.
        proxy.identity_map = {token: name for name, token in tokens.items()}

        # Resolve the OpenAPI document through the configured source. A missing
        # or malformed document is a setup error - never a clean result.
        try:
            document = resolve_spec(
                resolved_launch.spec_source if resolved_launch else None,
                fixture_dir=app_dir,
                base_url=twin.base_url,
                fallback_path=app_dir / "openapi.json",
            )
        except SpecResolutionError as exc:
            result.setup_error = str(exc)
            return result

        learning_budget = max(0, budget - accounting.bootstrap)
        if learning_budget == 0 and budget > 0:
            # The bootstrap used the whole budget: the learning phase cannot run.
            accounting.budget_exhausted = True
        # /login is how the identities were obtained; exercising it again
        # would mint fresh tokens and write them into the traffic log.
        learned = learn_from_spec(
            document,
            proxy.base_url,
            identities=tokens,
            max_requests=learning_budget,
            exclude_paths=tuple(sorted(learning_exclusions)),
            auth_header_name=auth_contract.header_name,
            auth_scheme=auth_contract.scheme,
        )
        accounting.learning = len(learned)
        if learning_budget > 0 and accounting.learning >= learning_budget:
            accounting.budget_exhausted = True

        roles_by_name = {name: item.roles for name, item in manifest_identities.items()}
        principals = []
        for name, token in tokens.items():
            roles = roles_by_name.get(name)
            if roles is None:
                roles = ("admin" if name == "root" else "user",)
            principals.append(Principal(id=name, roles=roles, token=token))

        from mizan.attribution import SqliteAttributor
        from mizan.ownership import RelationshipContract, RelationshipContractError

        # A contract file present in the application directory is trusted
        # metadata: if it is malformed the scan stops, rather than continuing
        # with semantics the operator did not ask for.
        try:
            contract = RelationshipContract.load(app_dir / "mizan-relationships.json", variant, strict=True)
        except RelationshipContractError as exc:
            result.setup_error = f"relationship contract error: {exc}"
            return result
        if provision.backend == "postgres":
            from mizan.postgres_attribution import PostgresSnapshotAttributor

            attributor = PostgresSnapshotAttributor(provision.text, schemas=(provision.schema,))
        else:
            attributor = SqliteAttributor(provision.text)
        engine = Mizan(
            Target(
                base_url=proxy.base_url,
                principals=principals,
                auth_header_name=auth_contract.header_name,
                auth_scheme=auth_contract.scheme,
            ),
            traffic_path=traffic_path,
            spec_document=document,
            twin=twin,
            attributor=attributor,
            relationship_contract=contract,
            request_budget=max(0, budget - accounting.bootstrap - accounting.learning),
        )

        engine.learn()
        # Capture the learned state before any probe mutates it. Every probe
        # restores this baseline, and replay can reproduce a write from it.
        twin.snapshot()
        violations = engine.attack()
        accounting.attack = engine.requests
        accounting.budget_exhausted = accounting.budget_exhausted or engine.budget_exhausted

        # The coverage counters are what a clean claim is made of. They come
        # from the engine's own view of the attack - not from the request
        # total, which a login and a health check can satisfy on their own.
        coverage = engine.coverage()
        coverage.learning_operations = len(learned)
        coverage.budget_exhausted = accounting.budget_exhausted
        result.coverage = coverage
        result.ownership = engine.graph.report() if engine.graph is not None else {}
        result.ownership["inconclusive_checks"] = list(engine.inconclusive_checks)
        result.ownership["authorization_outcomes"] = list(engine.outcomes)
        result.ownership["unconfirmed_owner_hints"] = sorted(engine.neutralized_owner_keys)

        result.finding_count = len(violations)
        result.law_types = sorted({violation.law for violation in violations})
        result.findings = [violation.to_dict() for violation in violations]
        if replay_findings:
            result.replays = [
                replay_finding(
                    finding,
                    twin.base_url,
                    tokens,
                    auth=auth_contract,
                    attributor=attributor,
                    restore=twin.restore,
                )
                for finding in result.findings
            ]

        result.traffic_lines = (
            len(traffic_path.read_text(encoding="utf-8").splitlines()) if traffic_path.exists() else 0
        )
    except Exception as exc:  # pragma: no cover - reported, never hidden
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if attributor is not None and hasattr(attributor, "close"):
            try:
                attributor.close()
            except Exception:
                pass
        proxy.stop()
        if twin is not None:
            twin.stop()
        try:
            provision_ctx.__exit__(None, None, None)
        except Exception as exc:
            result.error = result.error or f"cleanup failed: {type(exc).__name__}: {exc}"
        # A caller-supplied workspace is never deleted: it may hold evidence
        # the caller wants to keep. Only a directory created here is removed.
        if created_workspace and not keep_workspace:
            shutil.rmtree(root, ignore_errors=True)

    return result


def validate_application(
    application: str | Path,
    *,
    budget: int = 60,
    expected: dict[str, tuple[str, ...]] | None = None,
    credentials: dict[str, tuple[str, str]] | None = None,
    launch: LaunchSpec | None = None,
    replay_findings: bool = False,
) -> dict[str, Any]:
    """Scan every variant of an application and judge the results.

    ``expected`` maps a variant to the laws it must produce. A variant that
    produces a law it should not produce fails the gate as well - that is how a
    "vulnerable" application that is vulnerable in more ways than intended is
    caught.
    """
    if expected is None:
        expected = expected_variants(application)
    elif not expected:
        raise ValidationManifestError("an explicit expected-variants mapping must not be empty")
    root = Path(tempfile.mkdtemp(prefix="mizan-validate-"))
    checks: list[dict[str, Any]] = []
    variants: dict[str, Any] = {}
    try:
        for variant, expected_laws in expected.items():
            result = scan_application(
                application,
                variant=variant,
                budget=budget,
                credentials=credentials,
                launch=launch,
                replay_findings=replay_findings,
            )
            variants[variant] = result.to_dict()

            def record(name: str, ok: bool, detail: str) -> None:
                checks.append({"check": f"{variant}: {name}", "passed": bool(ok), "detail": detail})

            record("no setup error", result.setup_error is None, result.setup_error or "the setup worked")
            record("no execution error", result.error is None, result.error or "the scan ran")
            record("the scan sent requests", result.requests.total > 0, f"{result.requests.total} requests")
            record(
                "traffic was recorded",
                result.traffic_lines > 0,
                f"{result.traffic_lines} traffic lines",
            )
            record(
                "the budget was not exhausted",
                not result.requests.budget_exhausted and not result.coverage.budget_exhausted,
                f"requests {result.requests.to_dict()}, coverage budget_exhausted={result.coverage.budget_exhausted}",
            )
            if expected_laws:
                verdict_ok = result.verdict is Verdict.FINDINGS
                verdict_detail = f"verdict {result.verdict.value}, expected FINDINGS"
            else:
                verdict_ok = result.verdict in {Verdict.CLEAN, Verdict.INCONCLUSIVE} and result.finding_count == 0
                verdict_detail = (
                    f"verdict {result.verdict.value}, expected CLEAN or an explicitly inconclusive zero-finding scan"
                )
            record("the verdict matches the expected law set", verdict_ok, verdict_detail)
            record(
                "the expected laws are detected",
                all(law in result.law_types for law in expected_laws),
                f"law types {result.law_types}, expected {list(expected_laws)}",
            )
            record(
                "no unexpected laws are reported",
                all(law in expected_laws for law in result.law_types),
                f"law types {result.law_types}",
            )
            record(
                "every finding carries its evidence",
                all(not validate_finding(finding) for finding in result.findings) and result.evidence_complete,
                "; ".join(problem for finding in result.findings for problem in validate_finding(finding))
                or f"{result.finding_count} findings",
            )
        return {
            "passed": all(item["passed"] for item in checks),
            "checks": checks,
            "variants": variants,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def validate_finding(finding: dict[str, Any]) -> list[str]:
    """Check that one finding is complete and internally consistent.

    Returns the problems; an empty list means the finding is sound.
    """
    problems: list[str] = []
    law = finding.get("law")
    if not isinstance(law, str) or not law.startswith("L"):
        problems.append(f"the law identifier is missing or malformed: {law!r}")
    if not finding.get("principal"):
        problems.append("the finding does not name a principal")
    if not finding.get("resource"):
        problems.append("the finding does not name the affected resource")
    if not finding.get("action"):
        problems.append("the finding does not name the action")
    steps = finding.get("steps") or []
    if not steps:
        problems.append("the finding has no reproduction steps")
        return problems
    first = steps[0]
    if not first.get("method"):
        problems.append("the reproduction step has no method")
    if not first.get("url"):
        problems.append("the reproduction step has no endpoint")
    evidence = finding.get("evidence") or {}
    if not evidence:
        problems.append("the finding has no evidence")
    # The laws that are about ownership must say whose object it was, and the
    # owner must not be the attacker: an ownership finding against the owner's
    # own object is not a breach, it is a detector defect.
    if law in {"L2", "L3"}:
        owner = evidence.get("owner") or evidence.get("row_owner")
        if not owner:
            owner = (evidence.get("event") or {}).get("row_owner")
        if not owner:
            problems.append(f"{law} does not say who owns the affected object")
        elif owner == finding.get("principal"):
            problems.append(f"{law} blames the owner of the object")
    return problems
