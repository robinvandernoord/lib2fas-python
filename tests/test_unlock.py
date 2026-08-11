import os
import typing

import pyjson5
import pytest

from src.lib2fas import (
    KEY_LENGTH,
    UnlockerProtocol,
    decrypt_with_key,
    derive_key,
    extract_salt,
    load_services,
    split_encrypted,
)
from src.lib2fas._security import _is_own_regular_file, _read_session, _write_session, session_file_path

from ._shared import CWD

FILENAME = str(CWD / "2fas-demo-pass.2fas")
PASSWORD = "test"


def encrypted_block() -> str:
    with open(FILENAME) as f:
        data = pyjson5.loads(f.read())
    return typing.cast(str, data["servicesEncrypted"])


class FakeUnlocker(UnlockerProtocol):
    """Unlocker that hands out canned keys, so tests need no keyring and no prompting."""

    def __init__(self, *keys: bytes) -> None:
        self.keys = list(keys)
        self.invalidated: list[str] = []
        self.unlocked: list[tuple[str, bytes]] = []

    def unlock(self, filename: str, salt: bytes) -> bytes | None:
        self.unlocked.append((filename, salt))
        return self.keys.pop(0) if self.keys else None

    def invalidate(self, filename: str, salt: bytes) -> None:  # noqa: ARG002 - part of the protocol
        self.invalidated.append(filename)

    def cleanup(self) -> int:
        return 0


def test_split_and_salt():
    encrypted = encrypted_block()
    ciphertext, salt, nonce = split_encrypted(encrypted)

    assert ciphertext and salt and nonce
    assert extract_salt(encrypted) == salt

    with pytest.raises(ValueError):
        split_encrypted("only:two")


def test_derive_key_is_deterministic():
    salt = extract_salt(encrypted_block())

    key = derive_key(PASSWORD, salt)
    assert len(key) == KEY_LENGTH
    assert key == derive_key(PASSWORD, salt)
    assert key != derive_key(PASSWORD + "!", salt)
    assert key != derive_key(PASSWORD, salt + b"x")


def test_decrypt_with_key():
    encrypted = encrypted_block()
    key = derive_key(PASSWORD, extract_salt(encrypted))

    assert decrypt_with_key(encrypted, key)

    with pytest.raises(PermissionError):
        decrypt_with_key(encrypted, bytes(KEY_LENGTH))


def test_load_services_with_key():
    key = derive_key(PASSWORD, extract_salt(encrypted_block()))

    assert load_services(FILENAME, key=key)

    with pytest.raises(PermissionError):
        load_services(FILENAME, key=bytes(KEY_LENGTH))


def test_load_services_with_unlocker():
    salt = extract_salt(encrypted_block())
    good = derive_key(PASSWORD, salt)

    # first attempt wrong, second right: the bad key must be invalidated and retried.
    unlocker = FakeUnlocker(bytes(KEY_LENGTH), good)
    assert load_services(FILENAME, unlocker=unlocker)
    assert unlocker.invalidated == [FILENAME]
    assert [salt for _, salt in unlocker.unlocked] == [salt, salt]


def test_load_services_unlocker_gives_up():
    # no keys at all -> unlock() returns None -> load_services returns None instead of looping.
    assert load_services(FILENAME, unlocker=FakeUnlocker()) is None


def test_load_services_unlocker_respects_max_retries():
    with pytest.raises(PermissionError):
        load_services(FILENAME, _max_retries=1, unlocker=FakeUnlocker(bytes(KEY_LENGTH), bytes(KEY_LENGTH)))


def test_session_file_prefers_xdg_runtime_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert session_file_path() == tmp_path / "2fas-session"

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "does-not-exist"))
    fallback = session_file_path()
    assert fallback.name.startswith(".2fas-")

    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert session_file_path().name.startswith(".2fas-")


def test_session_file_roundtrip(tmp_path):
    target = tmp_path / "session"

    assert _read_session(target) == ""  # missing file

    _write_session(target, "2fas:abc")
    assert _read_session(target) == "2fas:abc"
    assert _is_own_regular_file(target)
    assert oct(target.stat().st_mode)[-3:] == "600"

    # our own file may be replaced:
    _write_session(target, "2fas:def")
    assert _read_session(target) == "2fas:def"


def test_session_file_refuses_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("do not touch")

    attack = tmp_path / "session"
    attack.symlink_to(victim)

    # neither reading nor writing may follow the symlink:
    assert _read_session(attack) == ""
    _write_session(attack, "2fas:abc")
    assert victim.read_text() == "do not touch"


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="posix only")
def test_session_file_refuses_other_users_file(tmp_path, monkeypatch):
    target = tmp_path / "session"
    target.write_text("someone else's file")

    monkeypatch.setattr(os, "getuid", lambda: -1)  # pretend the file belongs to another user
    assert not _is_own_regular_file(target)

    _write_session(target, "2fas:abc")
    assert target.read_text() == "someone else's file"
