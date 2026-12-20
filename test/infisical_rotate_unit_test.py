"""Unit tests for `km infisical rotate-encryption-key|rotate-auth-secret`.

Over an in-memory instance (``_fake_infisical.FakeAdmin``). ``km
publish`` is replaced by a recorder that, on an executed publish of a
master key, restarts the fake instance on the keys the credentials
manifest now holds, as the target's render and ``apply`` would.
"""

from __future__ import annotations

import argparse
import base64
from pathlib import Path

import httpx
import pytest
import yaml
from _fake_infisical import CREDENTIALS, FakeAdmin, bind, credentials_manifest, recorded

from km import refs
from km.commands import _infisical, _publish
from km.infisical import TokenRecord
from km.publishers.infisical import _TOKENS, InfisicalPublisher

KEY_SLOT = "infisical/t:encryption_key"
SECRET_SLOT = "infisical/t:auth_secret"
SERVICES_SLOT = "infisical/t:services_token"

CONFIG = """schema: 2
project: demo
environments: [dev, test]
targets:
  t:
    manifests: {manifests}
    destinations:
      - publisher: infisical
        mapping: mappings/infisical.yaml
        host: http://x
        envs: [dev, test]
{admin_email}        credentials: {credentials}
"""


def _config(
    *,
    admin_email: str = "        admin_email: admin@example.com\n",
    manifests: str = "[m, infisical/t]",
    credentials: str = CREDENTIALS,
) -> str:
    return CONFIG.format(admin_email=admin_email, manifests=manifests, credentials=credentials)


def _manifest(proj: Path) -> Path:
    return proj / "manifests" / "infisical" / "t.yaml"


class _Publish:
    """Records each `km publish --only` the commands run; an executed
    publish of a master key restarts the fake instance."""

    def __init__(self, admin: FakeAdmin, proj: Path) -> None:
        self.admin = admin
        self.proj = proj
        self.calls: list[tuple[str, bool]] = []
        # (slot, execute) of each publish that fails (once each)
        self.fail: set[tuple[str, bool]] = set()
        self.fail_after_restart: set[str] = set()  # ... once each, after it restarted
        self.restart = True

    def __call__(self, args: argparse.Namespace) -> int:
        assert (args.envs, args.all, args.target) == ([], False, "t")
        (only,) = args.only
        self.calls.append((only, args.execute))
        if (only, args.execute) in self.fail:
            self.fail.discard((only, args.execute))
            return 1
        if args.execute and only in (KEY_SLOT, SECRET_SLOT) and self.restart:
            server = recorded(_manifest(self.proj))
            self.admin.restart(encryption_key=server["encryption_key"], auth_secret=server["auth_secret"])
        if args.execute and only in self.fail_after_restart:  # `apply` failed after the restart
            self.fail_after_restart.discard(only)
            return 1
        return 0


@pytest.fixture
def rig(tmp_path: Path, monkeypatch):
    """A project whose target `t` is one infisical destination over a fake
    instance that ensure set up, with its master keys recorded."""
    proj, admin = instance_project(tmp_path, monkeypatch, _config())
    recorder = _Publish(admin, proj)
    monkeypatch.setattr(_publish, "run", recorder)
    return proj, admin, recorder


def instance_project(tmp_path: Path, monkeypatch, config: str) -> tuple[Path, FakeAdmin]:
    """``tmp_path/proj`` with the config file ``config``, whose target `t`
    has an infisical destination over a fake instance that ensure set up,
    with its master keys recorded; and that instance."""
    proj = tmp_path / "proj"
    for d in ("manifests", "mappings", "runbooks"):
        (proj / d).mkdir(parents=True)
    (proj / "mappings" / "infisical.yaml").write_text("{}\n")
    (proj / refs.MARKER).touch()
    (proj / "config.yaml").write_text(config)
    (proj / "runbooks" / "r.md").write_text("# r\n")
    (proj / "manifests" / "m.yaml").write_text(
        "service: m\nsecrets: {a: A}\nrotation:\n  runbook: r.md\n  groups:\n"
        "    g: {max_age_days: 0, producer: static, secrets: [{name: a}]}\n"
    )
    manifest = credentials_manifest(proj)
    admin = FakeAdmin()
    monkeypatch.setattr(InfisicalPublisher, "_admin", lambda self, token: admin.session(token))
    monkeypatch.setattr(InfisicalPublisher, "_project_client", lambda self, token, pid, env: admin.reader(token))
    # Ensure sets the instance up as `km publish` does: admin, project, identities.
    pub = InfisicalPublisher(
        {
            "host": "http://x",
            "admin_email": "admin@example.com",
            "org_name": "Roost",
            "project_name": "roost",
            "credentials": CREDENTIALS,
        }
    )
    pub.target_name = "t"
    bind(pub, proj)
    pub._admin = lambda token: admin  # type: ignore[method-assign]
    pub.ensure(env="dev", manifests=[], dry_run=False)
    admin.projects["proj-1"].add("test")
    refs.Loader(proj).file(manifest).write({"/secrets/encryption_key": "key-0", "/secrets/auth_secret": "secret-0"})
    admin.calls.clear()
    return proj, admin


def _run(proj: Path, command: str, *, execute: bool) -> int:
    return _infisical.run(
        argparse.Namespace(
            config=str(proj / "config.yaml"),
            target="t",
            infisical_command=command,
            execute=execute,
            yes=False,
        )
    )


def _recorded_tokens(proj: Path) -> dict[str, str]:
    """Each token the manifest records (it may lack admin_token)."""
    secrets = recorded(_manifest(proj))
    return {k: secrets[k] for k in ("admin_token", "token", "services_token") if k in secrets}


# --- rotate-encryption-key ---


def test_encryption_key_dry_run_changes_nothing(rig, capsys) -> None:
    proj, admin, recorder = rig
    admin.expiring, admin.keys["label-old"] = "label-old", "key-old"
    before = _manifest(proj).read_bytes()

    assert _run(proj, "rotate-encryption-key", execute=False) == 0

    err = capsys.readouterr().err
    assert "root key: active=label-0 staged=None expiring=label-old" in err
    assert "would remove expiring key label-old" in err
    assert recorder.calls == [(KEY_SLOT, False)]
    assert admin.calls == [] and admin.staged is None
    assert _manifest(proj).read_bytes() == before


def test_encryption_key_dry_run_says_it_replaces_a_staged_key(rig, capsys) -> None:
    proj, admin, _ = rig
    admin.rotate_root_key()
    admin.calls.clear()
    assert _run(proj, "rotate-encryption-key", execute=False) == 0
    assert "replacing staged key label-1" in capsys.readouterr().err
    assert admin.calls == [] and admin.staged == "label-1"


def test_encryption_key_execute_rotates_records_and_restarts(rig, capsys) -> None:
    proj, admin, recorder = rig

    assert _run(proj, "rotate-encryption-key", execute=True) == 0

    err = capsys.readouterr().err
    assert "created and recorded root key label-1" in err
    assert "root key label-1 is active; label-0 stays usable until" in err
    assert admin.root_key().active_label == "label-1"
    assert admin.root_key().expiring_label == "label-0"
    assert recorded(_manifest(proj))["encryption_key"] == "key-1"
    assert recorder.calls == [(KEY_SLOT, False), (KEY_SLOT, True)]
    assert "km validate t" in err


def test_encryption_key_execute_names_the_expiring_key_it_removes(rig, capsys) -> None:
    proj, admin, _ = rig
    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert "its promotion removes expiring key label-0" in capsys.readouterr().err
    assert (admin.active, admin.expiring) == ("label-2", "label-1")
    assert "label-0" not in admin.keys


def test_encryption_key_on_an_hsm_instance_changes_nothing(rig, capsys) -> None:
    proj, admin, recorder = rig
    admin.hsm = True
    before = _manifest(proj).read_bytes()
    assert _run(proj, "rotate-encryption-key", execute=True) == 1
    assert "HSM" in capsys.readouterr().err
    assert recorder.calls == [(KEY_SLOT, False)] and admin.active == "label-0"
    assert _manifest(proj).read_bytes() == before


# --- rotate-auth-secret ---


def test_auth_secret_dry_run_changes_nothing(rig, capsys) -> None:
    proj, admin, recorder = rig
    before = _manifest(proj).read_bytes()

    assert _run(proj, "rotate-auth-secret", execute=False) == 0

    err = capsys.readouterr().err
    for name, key in (("Instance Admin Identity", "admin_token"), ("km", "token")):
        assert f"would mint token 'km-t' for identity {name!r} ({key})" in err
    assert "identity 'services' (services_token) and revoke its 1 old token record(s)" in err
    assert recorder.calls == [(SECRET_SLOT, False), (SERVICES_SLOT, False)]
    assert admin.calls == [] and admin.auth_secret == "secret-0"
    assert _manifest(proj).read_bytes() == before


def test_auth_secret_execute_reissues_every_token(rig, capsys) -> None:
    proj, admin, recorder = rig
    old = _recorded_tokens(proj)

    assert _run(proj, "rotate-auth-secret", execute=True) == 0

    secret = recorded(_manifest(proj))["auth_secret"]
    assert len(base64.b64decode(secret, validate=True)) == 32
    assert admin.auth_secret == secret
    new = _recorded_tokens(proj)
    for key, token in new.items():
        assert token != old[key]
        with pytest.raises(RuntimeError, match="401"):
            admin.authorize(old[key])
    _assert_reissued(proj, admin)  # each accepted, and its identity's only live record
    assert recorder.calls == [
        (SECRET_SLOT, False),
        (SERVICES_SLOT, False),
        (SECRET_SLOT, True),
        (SERVICES_SLOT, True),
    ]
    assert "km validate t" in capsys.readouterr().err


def test_auth_secret_skips_a_token_the_target_does_not_record(rig, capsys) -> None:
    """`local` was set up in the UI: its manifest holds no admin_token."""
    proj, admin, _ = rig
    _drop_state(proj, "admin_token")
    admin_records = admin.live_records("admin-id")
    assert admin_records

    assert _run(proj, "rotate-auth-secret", execute=False) == 0
    assert "Instance Admin Identity" not in capsys.readouterr().err

    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    assert "admin_token" not in recorded(_manifest(proj))
    assert admin.live_records("admin-id") == admin_records
    _assert_reissued(proj, admin)


@pytest.mark.parametrize("existing", [1, 99, 100, 198, 199, 200, 250])
def test_auth_secret_finishes_or_stops_before_any_change_by_record_count(rig, capsys, existing) -> None:
    """km lists token records only before it mints: up to 199 records it
    finishes (the mint makes 200), from 200 on it stops before any change."""
    proj, admin, recorder = rig
    admin.records["admin-id"][:0] = [TokenRecord(id=f"old-{n}", name="old", revoked=True) for n in range(existing - 1)]
    before = _manifest(proj).read_bytes()

    rc = _run(proj, "rotate-auth-secret", execute=True)

    if existing < 200:
        assert rc == 0, capsys.readouterr().err
        _assert_reissued(proj, admin)
    else:
        assert rc == 1
        assert "200 or more Token Auth token records" in capsys.readouterr().err
        assert recorder.calls == [] and admin.calls == []
        assert _manifest(proj).read_bytes() == before


def _fail_call(monkeypatch, obj, name: str, *, at: int) -> None:
    """Call number ``at`` of ``obj.name`` raises; every other call runs."""
    real = getattr(obj, name)
    calls = []

    def call(*args, **kw):
        calls.append(1)
        if len(calls) == at:
            raise RuntimeError(f"{name} failed: 500")
        return real(*args, **kw)

    monkeypatch.setattr(obj, name, call)


@pytest.mark.parametrize(
    "break_it",
    [
        None,  # the run finishes
        # The first mint (admin_token) takes admin-id to 200 records.
        lambda mp, admin, rec: _fail_call(mp, admin, "create_token", at=2),
        lambda mp, admin, rec: _fail_recording(mp, "services_token"),
        lambda mp, admin, rec: rec.fail.add((SERVICES_SLOT, True)),
        lambda mp, admin, rec: _fail_call(mp, InfisicalPublisher, "check_tokens", at=1),
        lambda mp, admin, rec: _fail_call(mp, admin, "revoke_token", at=1),
    ],
    ids=["success", "second-mint", "recording", "services-publish", "token-check", "revoke"],
)
def test_auth_secret_rerun_at_the_record_limit_finishes_after_the_hourly_cleanup(
    rig, monkeypatch, capsys, break_it
) -> None:
    """A run at 199 records mints one more (decision 1A, B-6). Whatever
    happens after that mint, the next run stops before any change and
    says to wait for Infisical's hourly cleanup; after it, a rerun finishes."""
    proj, admin, recorder = rig
    admin.records["admin-id"][:0] = [TokenRecord(id=f"old-{n}", name="old", revoked=True) for n in range(198)]
    if break_it is not None:
        break_it(monkeypatch, admin, recorder)
    first = _run(proj, "rotate-auth-secret", execute=True)
    assert first == (0 if break_it is None else 1)
    assert len(admin.records["admin-id"]) == 200
    capsys.readouterr()
    calls, published = list(admin.calls), list(recorder.calls)
    before = _manifest(proj).read_bytes()

    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "rerun this command after the next full hour" in capsys.readouterr().err
    assert (admin.calls, recorder.calls) == (calls, published)
    assert _manifest(proj).read_bytes() == before

    admin.cleanup()
    assert _run(proj, "rotate-auth-secret", execute=True) == 0, capsys.readouterr().err
    _assert_reissued(proj, admin)


@pytest.mark.parametrize(
    ("command", "slot"),
    [("rotate-encryption-key", KEY_SLOT), ("rotate-auth-secret", SECRET_SLOT)],
)
def test_a_dry_run_exits_as_its_publish_dry_run_does(rig, command, slot) -> None:
    proj, admin, recorder = rig
    recorder.fail.add((slot, False))
    assert _run(proj, command, execute=False) == 1
    assert admin.calls == []


# --- stops before any change ---

_REAL_PUBLISH = _publish.run


@pytest.mark.parametrize(
    ("command", "slot"),
    [
        ("rotate-encryption-key", KEY_SLOT),
        ("rotate-auth-secret", SECRET_SLOT),
        ("rotate-auth-secret", SERVICES_SLOT),
    ],
)
def test_rotation_rejects_unlisted_manifest_before_write(rig, monkeypatch, capsys, command, slot) -> None:
    """The real `km publish` dry run of each value runs before any change,
    and refuses a value whose manifest the target does not list."""
    proj, admin, recorder = rig
    (proj / "config.yaml").write_text(_config(manifests="[m]"))
    monkeypatch.setattr(_publish, "run", lambda args: (_REAL_PUBLISH if args.only == [slot] else recorder)(args))
    before = _manifest(proj).read_bytes()

    assert _run(proj, command, execute=True) != 0

    err = capsys.readouterr().err
    assert "infisical/t" in err and "nothing changed" in err
    assert admin.calls == [] and (admin.staged, admin.auth_secret) == (None, "secret-0")
    assert all(not execute for _slot, execute in recorder.calls)
    assert _manifest(proj).read_bytes() == before


def _drop_state(proj: Path, key: str) -> None:
    path = _manifest(proj)
    data = yaml.safe_load(path.read_text())
    del data["secrets"][key]
    path.write_text(yaml.safe_dump(data))


def _no_admin_email(proj: Path) -> None:
    (proj / "config.yaml").write_text(_config(admin_email=""))


def _ref_under_credentials(proj: Path) -> None:
    """A `$ref` where the command writes; it resolves, so only the write
    check finds it."""
    refs.Loader(proj).file(_manifest(proj)).write({"/secrets/auth_secret": {"$ref": "#/secrets/org_id"}})


def _credentials_not_secrets(proj: Path) -> None:
    """The node is no manifest's `secrets:`: `km publish` cannot render it."""
    (proj / "config.yaml").write_text(_config(credentials="manifests/infisical/t.yaml#/state"))


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
@pytest.mark.parametrize(
    ("break_it", "named"),
    [
        (_credentials_not_secrets, "`manifests/infisical/t.yaml#/state/"),
        (
            _ref_under_credentials,
            "`manifests/infisical/t.yaml#/secrets/auth_secret` is a reference",
        ),
        (
            lambda proj: _drop_state(proj, "admin_password"),
            "`manifests/infisical/t.yaml#/secrets/admin_password`",
        ),
        (
            lambda proj: _drop_state(proj, "org_id"),
            "`manifests/infisical/t.yaml#/secrets/org_id`",
        ),
        (_no_admin_email, "config.admin_email"),
        ("mfa", "admin@example.com has MFA"),
        ("super_admin", "admin@example.com is not an instance admin"),
    ],
)
def test_each_missing_piece_stops_before_any_change(rig, capsys, command, break_it, named) -> None:
    proj, admin, recorder = rig
    if isinstance(break_it, str):
        user = admin.users["admin@example.com"]
        user[break_it] = break_it == "mfa"
    else:
        break_it(proj)
    before = _manifest(proj).read_bytes()

    for execute in (False, True):
        assert _run(proj, command, execute=execute) == 1
        assert named in capsys.readouterr().err

    assert recorder.calls == [] and admin.calls == []
    assert _manifest(proj).read_bytes() == before
    assert (admin.active, admin.auth_secret) == ("label-0", "secret-0")


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_a_target_with_two_infisical_destinations_is_refused(rig, capsys, command) -> None:
    """Each infisical destination names its own credentials node, so a
    target may publish to two instances; the rotate commands rotate one."""
    proj, admin, recorder = rig
    second = (
        "      - publisher: infisical\n        host: http://y\n        envs: [dev]\n"
        "        mapping: mappings/infisical.yaml\n"
        "        credentials: manifests/infisical/t.yaml#/other\n"
    )
    (proj / "config.yaml").write_text(_config() + second)
    before = _manifest(proj).read_bytes()

    assert _run(proj, command, execute=True) == 2

    err = capsys.readouterr().err
    assert "more than one infisical destination (0:infisical, 1:infisical)" in err
    assert recorder.calls == [] and admin.calls == []
    assert _manifest(proj).read_bytes() == before


# --- recovery: a rerun after a failure finishes the rotation ---


def _fail_recording(monkeypatch, key: str) -> None:
    """The first write of ``key`` under the credentials node fails."""
    real = refs.File.write
    failures = [key]

    def write(self, changes, **kw):
        if failures and any(p.endswith(f"/{failures[0]}") for p in changes):
            failures.pop()
            raise OSError("disk full")
        return real(self, changes, **kw)

    monkeypatch.setattr(refs.File, "write", write)


def test_encryption_key_rerun_after_the_record_fails(rig, monkeypatch, capsys) -> None:
    proj, admin, _ = rig
    _fail_recording(monkeypatch, "encryption_key")
    assert _run(proj, "rotate-encryption-key", execute=True) == 1
    assert "staged root key label-1" in capsys.readouterr().err
    assert (admin.active, admin.staged) == ("label-0", "label-1")

    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert (admin.active, admin.staged, admin.expiring) == ("label-2", None, "label-0")
    assert recorded(_manifest(proj))["encryption_key"] == "key-2"


def test_encryption_key_rerun_after_the_publish_fails(rig, capsys) -> None:
    proj, admin, recorder = rig
    recorder.fail.add((KEY_SLOT, True))
    assert _run(proj, "rotate-encryption-key", execute=True) == 1
    assert f"--only {KEY_SLOT} --execute" in capsys.readouterr().err
    assert admin.active == "label-0"

    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert (admin.active, admin.expiring) == ("label-2", "label-0")


def test_encryption_key_rerun_after_the_restart_did_not_take_the_key(rig, capsys) -> None:
    proj, admin, recorder = rig
    recorder.restart = False
    assert _run(proj, "rotate-encryption-key", execute=True) == 1
    assert "runs on root key label-0, not on the new key label-1" in capsys.readouterr().err

    recorder.restart = True
    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert admin.active == "label-2"


def _fail_publish_after_restart(monkeypatch, admin, recorder) -> None:
    recorder.fail_after_restart.add(KEY_SLOT)


def _fail_readiness(monkeypatch, admin, recorder) -> None:
    real = InfisicalPublisher.wait_ready
    failures = [RuntimeError("Infisical at http://x was not ready after 300s")]

    def wait_ready(self):
        if failures:
            raise failures.pop()
        return real(self)

    monkeypatch.setattr(InfisicalPublisher, "wait_ready", wait_ready)


def _fail_root_key_read_after_restart(monkeypatch, admin, recorder) -> None:
    real = admin.root_key
    reads = []

    def root_key():
        reads.append(1)
        if len(reads) == 2:  # the read after the restart
            raise RuntimeError("Failed to read the root key: 502")
        return real()

    monkeypatch.setattr(admin, "root_key", root_key)


@pytest.mark.parametrize(
    "break_it",
    [_fail_publish_after_restart, _fail_readiness, _fail_root_key_read_after_restart],
)
def test_encryption_key_retry_after_restart_preserves_expiring_key(rig, monkeypatch, capsys, break_it) -> None:
    """A run fails after Infisical started on its new key: the rerun
    finishes that run, and keeps the expiring key (the way back)."""
    proj, admin, recorder = rig
    assert _run(proj, "rotate-encryption-key", execute=True) == 0  # label-1 active
    break_it(monkeypatch, admin, recorder)
    assert _run(proj, "rotate-encryption-key", execute=True) == 1
    assert (admin.active, admin.expiring) == ("label-2", "label-1")
    capsys.readouterr()

    assert _run(proj, "rotate-encryption-key", execute=False) == 0
    assert "would finish the run that recorded root key label-2" in capsys.readouterr().err

    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    err = capsys.readouterr().err
    assert "finishing the run that recorded root key label-2" in err
    assert "root key label-2 is active; label-1 stays usable" in err
    assert (admin.active, admin.expiring, admin.rotations) == ("label-2", "label-1", 2)
    assert "label-1" in admin.keys
    assert recorder.calls[-1] == (KEY_SLOT, True)

    # Once a run saw the key active, the next run rotates again.
    assert _run(proj, "rotate-encryption-key", execute=True) == 0
    assert (admin.active, admin.expiring) == ("label-3", "label-2")


def _assert_reissued(proj: Path, admin: FakeAdmin) -> None:
    tokens = _recorded_tokens(proj)
    for key, identity in (
        ("admin_token", "admin-id"),
        ("token", "id-km"),
        ("services_token", "id-services"),
    ):
        if key not in tokens:
            continue
        admin.authorize(tokens[key])
        assert admin.live_records(identity) == [admin.record_of[tokens[key]]]


def test_auth_secret_rerun_after_the_record_fails(rig, monkeypatch, capsys) -> None:
    proj, admin, recorder = rig
    _fail_recording(monkeypatch, "auth_secret")
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "disk full" in capsys.readouterr().err
    assert admin.auth_secret == "secret-0"
    assert recorder.calls == [(SECRET_SLOT, False), (SERVICES_SLOT, False)]

    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


def test_auth_secret_stops_when_the_restart_keeps_the_old_secret(rig, capsys) -> None:
    """A publish that exits 0 without a restart leaves the old secret
    active: km must not report success, mint or revoke."""
    proj, admin, recorder = rig
    old = _recorded_tokens(proj)
    recorder.restart = False
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "does not run on the recorded AUTH_SECRET" in capsys.readouterr().err
    assert admin.auth_secret == "secret-0"
    assert not any(c.startswith(("token", "revoke")) for c in admin.calls)
    assert _recorded_tokens(proj) == old

    recorder.restart = True
    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    assert admin.auth_secret == recorded(_manifest(proj))["auth_secret"]
    _assert_reissued(proj, admin)


def _old_login_expires(monkeypatch, admin: FakeAdmin) -> None:
    """Infisical refuses the login token from before the publish for
    another cause (it expired), but runs on the old secret."""
    real = InfisicalPublisher.wait_ready

    def wait_ready(self):
        admin.user_tokens.clear()
        return real(self)

    monkeypatch.setattr(InfisicalPublisher, "wait_ready", wait_ready)


def _old_tokens_revoked(monkeypatch, admin: FakeAdmin) -> None:
    """Every token from before the publish is refused (revoked by hand),
    but Infisical runs on the old secret."""
    real = InfisicalPublisher.wait_ready

    def wait_ready(self):
        admin.user_tokens.clear()
        admin.tokens.clear()
        return real(self)

    monkeypatch.setattr(InfisicalPublisher, "wait_ready", wait_ready)


@pytest.mark.parametrize("refuse_old", [None, _old_login_expires, _old_tokens_revoked])
def test_auth_secret_needs_proof_that_infisical_runs_the_recorded_secret(rig, monkeypatch, capsys, refuse_old) -> None:
    """Without a restart, no refusal of an old token counts as proof: km
    stops before it mints or revokes, whatever else refuses old tokens."""
    proj, admin, recorder = rig
    recorder.restart = False
    if refuse_old:
        refuse_old(monkeypatch, admin)

    assert _run(proj, "rotate-auth-secret", execute=True) == 1

    assert "does not run on the recorded AUTH_SECRET" in capsys.readouterr().err
    assert admin.auth_secret == "secret-0"
    assert recorded(_manifest(proj))["auth_secret"] != "secret-0"
    assert not any(c.startswith(("token", "revoke")) for c in admin.calls)


def test_auth_secret_rerun_after_the_publish_fails(rig, capsys) -> None:
    proj, admin, recorder = rig
    recorder.fail.add((SECRET_SLOT, True))
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "rerun this command" in capsys.readouterr().err

    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


def test_auth_secret_finishes_when_services_fail_to_start_on_the_old_token(rig, capsys) -> None:
    """The new secret invalidates the services' token, so a service that
    reads Infisical at start fails in the first `apply` after Infisical
    restarted. The run goes on: the services' token publish restarts them."""
    proj, admin, recorder = rig
    recorder.fail_after_restart.add(SECRET_SLOT)

    assert _run(proj, "rotate-auth-secret", execute=True) == 0, capsys.readouterr().err

    assert "the services restart with the new token below" in capsys.readouterr().err
    _assert_reissued(proj, admin)
    assert recorder.calls[-1] == (SERVICES_SLOT, True)


def test_auth_secret_rerun_after_a_mint_fails(rig, monkeypatch, capsys) -> None:
    proj, admin, _ = rig
    real = admin.create_token
    calls = []

    def create_token(identity_id, name):
        calls.append(identity_id)
        if len(calls) == 2:
            raise RuntimeError("Failed to create a Token Auth token: 500")
        return real(identity_id, name)

    monkeypatch.setattr(admin, "create_token", create_token)
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "500" in capsys.readouterr().err
    admin.authorize(_recorded_tokens(proj)["admin_token"])  # minted before the failure: recorded

    monkeypatch.setattr(admin, "create_token", real)
    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


def _unrecorded_new_tokens(proj: Path, admin: FakeAdmin, before: set[str]) -> list[str]:
    """The usable tokens minted since ``before`` that the manifest does not record."""
    kept = set(_recorded_tokens(proj).values())
    return [t for t in admin.tokens if t not in before and t not in kept]


@pytest.mark.parametrize("key", ["admin_token", "token", "services_token"])
def test_reissue_token_record_write_failure_has_no_unrecorded_live_token(rig, monkeypatch, capsys, key) -> None:
    """A failed record of a minted token revokes that token; a rerun finishes."""
    proj, admin, _ = rig
    before = set(admin.tokens)
    _fail_recording(monkeypatch, key)

    assert _run(proj, "rotate-auth-secret", execute=True) == 1

    assert "km revoked that token" in capsys.readouterr().err
    assert _unrecorded_new_tokens(proj, admin, before) == []
    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


def _publisher(proj: Path) -> InfisicalPublisher:
    pub = InfisicalPublisher(
        {
            "host": "http://x",
            "admin_email": "admin@example.com",
            "org_name": "Roost",
            "project_name": "roost",
            "credentials": CREDENTIALS,
        }
    )
    pub.target_name = "t"
    bind(pub, proj)
    return pub


def _ensure_mints(proj: Path, key: str) -> InfisicalPublisher:
    """A publisher whose ensure mints ``key`` again: the manifest lacks it."""
    refs.Loader(proj).file(_manifest(proj)).write({f"/secrets/{key}": refs.DELETE})
    return _publisher(proj)


@pytest.mark.parametrize("key", ["token", "services_token"])
def test_ensure_token_record_write_failure_has_no_unrecorded_live_token(rig, monkeypatch, key) -> None:
    """Ensure's token creation follows the same rule as the reissue."""
    proj, admin, _ = rig
    pub = _ensure_mints(proj, key)
    before = set(admin.tokens)
    _fail_recording(monkeypatch, key)

    with pytest.raises(RuntimeError, match="km revoked that token"):
        pub.ensure(env="dev", manifests=[], dry_run=False)

    assert _unrecorded_new_tokens(proj, admin, before) == []


# Each place km mints a token: the reissue of each recorded token, and
# ensure's mint of each token the manifest lacks.
MINTS = [("reissue", "admin_token"), ("reissue", "token"), ("reissue", "services_token")] + [
    ("ensure", "token"),
    ("ensure", "services_token"),
]


def _mint_and_fail(proj: Path, path: str, key: str, capsys) -> str:
    """Run the mint of ``key`` on ``path``; it must fail. Return the error."""
    if path == "reissue":
        assert _run(proj, "rotate-auth-secret", execute=True) == 1
        return capsys.readouterr().err
    with pytest.raises(RuntimeError) as failed:
        _ensure_mints(proj, key).ensure(env="dev", manifests=[], dry_run=False)
    return str(failed.value)


@pytest.mark.parametrize(("path", "key"), MINTS)
def test_write_error_after_the_record_keeps_the_recorded_token(rig, monkeypatch, capsys, path, key) -> None:
    """A write that records the token and then reports an error leaves the
    recorded token usable: km reads the file again before it revokes."""
    proj, admin, _ = rig
    real = refs.File.write
    raised = []

    def write(self, changes, **kw):
        real(self, changes, **kw)
        if not raised and any(p.endswith(f"/{key}") and v is not refs.DELETE for p, v in changes.items()):
            raised.append(key)
            raise OSError("fsync failed after the replace")

    monkeypatch.setattr(refs.File, "write", write)

    error = _mint_and_fail(proj, path, key, capsys)

    assert raised == [key]
    assert "the file records the token; km kept it" in error
    assert recorded(_manifest(proj))[key] in admin.tokens


@pytest.mark.parametrize(
    "error",
    [httpx.ReadTimeout("response lost"), KeyError("accessToken")],
    ids=["timeout", "no-access-token"],
)
@pytest.mark.parametrize(("path", "key"), MINTS)
def test_mint_answer_failure_leaves_no_unrecorded_token(rig, monkeypatch, capsys, path, key, error) -> None:
    """Infisical makes the token, but its answer fails: km revokes each
    token record the identity got during the mint."""
    proj, admin, _ = rig
    name = dict(_TOKENS)[key]
    before = set(admin.tokens)
    real = admin.create_token

    def mint_then_fail(identity_id, token_name):
        token = real(identity_id, token_name)
        if admin.identities[identity_id].name == name:
            raise error
        return token

    monkeypatch.setattr(admin, "create_token", mint_then_fail)

    assert "km revoked that token" in _mint_and_fail(proj, path, key, capsys)
    assert _unrecorded_new_tokens(proj, admin, before) == []


def test_interleaved_reissues_leave_no_unrecorded_token(rig, monkeypatch, capsys) -> None:
    """A second reissue that records its tokens while the first one mints
    wins: the first keeps the second's tokens and revokes its own."""
    proj, admin, _ = rig
    first, second = _publisher(proj), _publisher(proj)
    plan = first.token_plan(admin)
    before = set(admin.tokens)
    real = admin.create_token
    nested = []

    def interleaved_mint(identity_id, name):
        token = real(identity_id, name)
        if not nested:
            nested.append(identity_id)
            second.reissue_tokens(admin, plan)
        return token

    monkeypatch.setattr(admin, "create_token", interleaved_mint)

    first.reissue_tokens(admin, plan)

    assert _unrecorded_new_tokens(proj, admin, before) == []
    assert all(v not in before for v in _recorded_tokens(proj).values())
    assert capsys.readouterr().err.count("another run recorded a new") == 3


def test_auth_secret_rerun_after_the_services_publish_fails(rig, capsys) -> None:
    proj, admin, recorder = rig
    recorder.fail.add((SERVICES_SLOT, True))
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert f"--only {SERVICES_SLOT} --execute" in capsys.readouterr().err
    assert not any(c.startswith("revoke") for c in admin.calls)

    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


def test_auth_secret_revokes_nothing_when_a_new_token_fails_its_check(rig, monkeypatch, capsys) -> None:
    proj, admin, _ = rig
    monkeypatch.setattr(
        InfisicalPublisher,
        "_project_client",
        lambda self, token, pid, env: (_ for _ in ()).throw(RuntimeError("403 forbidden")),
    )
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "nothing revoked" in capsys.readouterr().err
    assert not any(c.startswith("revoke") for c in admin.calls)
    assert len(admin.live_records("id-services")) == 2

    monkeypatch.setattr(InfisicalPublisher, "_project_client", lambda self, token, pid, env: admin.reader(token))
    assert _run(proj, "rotate-auth-secret", execute=True) == 0
    _assert_reissued(proj, admin)


@pytest.mark.parametrize("env", ["dev", "test", "staging", "prod"])
@pytest.mark.parametrize("key", ["admin_token", "token", "services_token"])
def test_auth_secret_checks_every_project_environment(rig, monkeypatch, capsys, key, env) -> None:
    """The destination lists dev and test; the project also has staging
    and prod. A new token that cannot read any of them stops the revoke."""
    proj, admin, _ = rig
    assert admin.projects["proj-1"] == {"dev", "test", "staging", "prod"}
    identity = {"admin_token": "admin-id", "token": "id-km", "services_token": "id-services"}[key]

    def reader(self, token, pid, at):
        if at == env and token.startswith(f"tok-{identity}-"):
            raise RuntimeError("Failed to list secrets: 403 forbidden")
        return admin.reader(token)

    monkeypatch.setattr(InfisicalPublisher, "_project_client", reader)
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert f"does not read the project: RuntimeError: {key} in env {env}" in capsys.readouterr().err
    assert not any(c.startswith("revoke") for c in admin.calls)


def test_auth_secret_revokes_nothing_when_the_project_lists_no_environments(rig, monkeypatch, capsys) -> None:
    """A malformed environment list reads as empty: the check must not
    pass by reading nothing."""
    proj, admin, _ = rig
    monkeypatch.setattr(admin, "list_environments", lambda project_id: [])
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert "lists no environments" in capsys.readouterr().err
    assert not any(c.startswith("revoke") for c in admin.calls)


@pytest.mark.parametrize(
    ("key", "identity"),
    [("admin_token", "admin-id"), ("token", "id-km"), ("services_token", "id-services")],
)
def test_auth_secret_checks_each_recorded_token(rig, monkeypatch, capsys, key, identity) -> None:
    """Each new token km records must read the project before km revokes."""
    proj, admin, _ = rig

    def reader(self, token, pid, env):
        if token.startswith(f"tok-{identity}-"):
            raise RuntimeError("Failed to list secrets: 403 forbidden")
        return admin.reader(token)

    monkeypatch.setattr(InfisicalPublisher, "_project_client", reader)
    assert _run(proj, "rotate-auth-secret", execute=True) == 1
    assert f"does not read the project: RuntimeError: {key} in env dev" in capsys.readouterr().err
    assert not any(c.startswith("revoke") for c in admin.calls)
