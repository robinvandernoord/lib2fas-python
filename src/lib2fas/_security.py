"""
This file deals with the 2fas encryption and keyring integration.
"""

import base64
import getpass
import hashlib
import logging
import os
import stat
import sys
import tempfile
import time
import typing
import warnings
from pathlib import Path
from typing import Any, Optional

import cryptography.exceptions
import keyring
import keyring.backends.SecretService
import pyjson5
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from keyring.backend import KeyringBackend
from keyring.errors import KeyringError

from ._types import AnyDict, TwoFactorAuthDetails, into_class

if typing.TYPE_CHECKING:  # pragma: no cover
    from secretstorage import Item as SecretStorageItem

# Suppress keyring warnings
keyring_logger = logging.getLogger("keyring")
keyring_logger.setLevel(logging.ERROR)  # Set the logging level to ERROR for keyring logger


# Both of these are dictated by the 2fas file format and can not be changed here.
KEY_LENGTH = 32
KDF_ITERATIONS = 10_000


def split_encrypted(encrypted: str) -> tuple[bytes, bytes, bytes]:
    """
    Split a 'servicesEncrypted' string into its (ciphertext, pbkdf2_salt, nonce) parts.

    Raises:
        ValueError: if the string does not have the expected three colon-separated parts.
    """
    parts = encrypted.split(":")
    if len(parts) != 3:
        raise ValueError("Unexpected 'servicesEncrypted' structure; expected three colon-separated parts.")

    credentials_enc, pbkdf2_salt, nonce = (base64.b64decode(_) for _ in parts)
    return credentials_enc, pbkdf2_salt, nonce


def extract_salt(encrypted: str) -> bytes:
    """
    Get just the PBKDF2 salt out of a 'servicesEncrypted' string.

    The salt is stable for the lifetime of this encrypted export. It is therefore a
    useful cache identifier for that export: it survives renames and moves, and it
    changes on a fresh re-export. It does not identify the underlying vault contents.
    """
    return split_encrypted(encrypted)[1]


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """
    Turn a passphrase plus the file's own salt into the 32-byte AES key for that file.
    """
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=KEY_LENGTH, salt=salt, iterations=KDF_ITERATIONS)
    return kdf.derive(passphrase.encode())


def _decrypt_with_key(encrypted: str, key: bytes) -> list[AnyDict]:
    # thanks https://github.com/wodny/decrypt-2fas-backup/blob/master/decrypt-2fas-backup.py
    credentials_enc, _, nonce = split_encrypted(encrypted)
    aesgcm = AESGCM(key)
    credentials_dec = aesgcm.decrypt(nonce, credentials_enc, None)
    dec = pyjson5.loads(credentials_dec.decode())  # type: list[AnyDict]
    if not isinstance(dec, list):  # pragma: no cover
        raise TypeError("Unexpected data structure in input file.")
    return dec


def _decrypt(encrypted: str, passphrase: str) -> list[AnyDict]:
    return _decrypt_with_key(encrypted, derive_key(passphrase, extract_salt(encrypted)))


def decrypt_with_key(encrypted: str, key: bytes) -> list[TwoFactorAuthDetails]:
    """
    Decrypt the 'servicesEncrypted' block with an already derived key.

    Use this when the key comes from somewhere other than a freshly typed passphrase,
    e.g. from a cache or from a hardware token (see UnlockerProtocol).

    Raises:
        PermissionError: if the key cannot decrypt the file.
    """
    try:
        dicts = _decrypt_with_key(encrypted, key)
        return into_class(dicts, TwoFactorAuthDetails)
    except cryptography.exceptions.InvalidTag as e:
        # wrong key (usually: wrong passphrase)!
        raise PermissionError("Invalid passphrase or key for file.") from e


def decrypt(encrypted: str, passphrase: str) -> list[TwoFactorAuthDetails]:
    """
    Decrypt the 'servicesEncrypted' block with a passphrase into a list of TwoFactorAuthDetails instances.

    Raises:
        PermissionError
    """
    return decrypt_with_key(encrypted, derive_key(passphrase, extract_salt(encrypted)))


def hash_string(data: Any) -> str:
    """
    Hashes a string using SHA-256.
    """
    sha256 = hashlib.sha256()
    sha256.update(str(data).encode())
    return sha256.hexdigest()


PREFIX = "2fas:"


class UnlockerProtocol(typing.Protocol):
    """
    Supplies the 32-byte AES key needed to decrypt a specific .2fas file.

    This is the interface `load_services` uses to stay agnostic about *how* a vault gets
    unlocked. The bundled implementation asks for a passphrase (PassphraseUnlocker),
    but a caller can inject anything: a hardware token, an agent, a test double.

    Implementations decide for themselves whether and where they cache a key; the
    `salt` argument is stable for an encrypted export (see `extract_salt`) and is
    therefore a convenient cache identifier for that export.
    """

    def unlock(self, filename: str, salt: bytes) -> Optional[bytes]:
        """
        Return the derived key for a file, or None if the user gave up.

        Args:
            filename: the .2fas file being opened, for display and cache purposes.
            salt: the PBKDF2 salt embedded in that file.
        """

    def invalidate(self, filename: str, salt: bytes) -> None:
        """
        Forget whatever `unlock` returned, because it did not decrypt the file.
        """

    def cleanup(self) -> int:
        """
        Drop state left behind by earlier sessions.

        `load_services` does not call this method automatically; the caller is
        responsible for choosing when cleanup runs.

        Returns:
            the number of removed items, or -1 if this unlocker can not tell.
        """


class KeyringManagerProtocol(typing.Protocol):
    """
    Abstract protocol which defines the methods the real and dummy KeyringManager classes must have.
    """

    def retrieve_credentials(self, filename: str) -> Optional[str]:
        """
        Get the saved passphrase for a specific file.
        """

    def save_credentials(self, filename: str) -> str:
        """
        Query the user for a passphrase and store it in the keyring.
        """

    def delete_credentials(self, filename: str) -> None:
        """
        Remove a stored passphrase for a file.
        """

    def cleanup_keyring(self) -> int:
        """
        Remove all old items from the keyring.
        """


class DummyKeyringManager(KeyringManagerProtocol):
    """
    Fallback Keyring Manager which stores the passphrase in memory instead of in a keyring.
    """

    __cache: dict[str, str]

    def __init__(self) -> None:
        """
        Setup the memory cache.
        """
        self.__cache = {}

    def retrieve_credentials(self, filename: str) -> Optional[str]:
        """
        Get the saved passphrase for a specific file.
        """
        return self.__cache.get(filename, None)

    def save_credentials(self, filename: str) -> str:
        """
        Query the user for a passphrase and store it in the keyring.
        """
        value = getpass.getpass(f"Passphrase for '{filename}'? ")
        self.__cache[filename] = value
        return value

    def delete_credentials(self, filename: str) -> None:
        """
        Remove a stored passphrase for a file.
        """
        self.__cache.pop(filename, None)
        return None

    def cleanup_keyring(self) -> int:
        """
        Remove all old items from the keyring.
        """
        # self.__cache.clear() # disable to prevent double prompting
        return -1


def _getuid() -> int:
    # os.getuid does not exist on all platforms:
    getuid = getattr(os, "getuid", None)
    return int(getuid()) if getuid else 0


def session_file_path() -> Path:
    """
    Pick a location for the session marker file that other users can not tamper with.

    $XDG_RUNTIME_DIR is per-user and 0700, so it is the right home for this. The
    fallback is the shared temp directory, where the filename includes the uid so that
    another user on a multi-user host can not squat the path we are about to write to.
    See `_write_session` for the rest of that defence.
    """
    if runtime_dir := os.environ.get("XDG_RUNTIME_DIR"):
        candidate = Path(runtime_dir)
        if candidate.is_dir():
            return candidate / "2fas-session"

    return Path(tempfile.gettempdir()) / f".2fas-{_getuid()}"


def _is_own_regular_file(path: Path) -> bool:
    """
    True if the path is a regular file (not a symlink) belonging to the current user.
    """
    try:
        info = os.lstat(path)
    except OSError:  # pragma: no cover
        return False

    return stat.S_ISREG(info.st_mode) and info.st_uid == _getuid()


def _read_session(path: Path) -> str:
    """
    Read the session marker, refusing to follow a symlink somebody else planted.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return ""

    try:
        with os.fdopen(descriptor, encoding="utf-8") as f:
            return f.read()
    except OSError:  # pragma: no cover
        return ""


def _write_session(path: Path, contents: str) -> None:
    """
    Create the session marker with mode 0600, without ever writing through a symlink.

    O_CREAT|O_EXCL|O_NOFOLLOW means we either create the file ourselves or fail; we
    only retry after removing a file that is demonstrably our own (see
    `_is_own_regular_file`), so a path squatted by another user is left alone instead
    of being written through.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    for attempt in (1, 2):
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            if attempt == 2 or not _is_own_regular_file(path):
                # not ours to replace: carry on with an in-memory-only session name.
                return
            path.unlink(missing_ok=True)  # our own stale/corrupt marker
            continue
        except OSError as e:  # pragma: no cover
            warnings.warn(f"Could not store the 2fas session marker: {e}", category=RuntimeWarning)
            return

        with os.fdopen(descriptor, "w", encoding="utf-8") as f:
            f.write(contents)
        return


class KeyringManager(KeyringManagerProtocol):
    """
    Makes working with the keyring a bit easier.

    Stores passphrases for encrypted .2fas files in the login keyring, under a service
    name that is regenerated once per OS session (that name lives in `tmp_file`). After
    a reboot, a new service name means old passphrases are no longer retrieved, but
    their stale keyring items remain until `cleanup_keyring()` is explicitly called.
    While the user stays logged in, the passphrase is 'remembered'.

    Note that this is a garbage-collection mechanism and not an access-control one.
    Do not rely on it to protect a passphrase from other processes in an unlocked login
    session; the degree of protection depends on the keyring backend.
    """

    appname: str = ""
    tmp_file = session_file_path()

    def __init__(self) -> None:
        """
        See _init.
        """
        self._init()

    @classmethod
    def or_dummy(cls) -> KeyringManagerProtocol:
        """
        Get a KeyringManager if keyring is available, or a DummyKeyringManger otherwise.
        """
        import keyring.backends.fail

        kr = keyring.get_keyring()

        if isinstance(kr, keyring.backends.fail.Keyring):  # pragma: no cover
            return DummyKeyringManager()

        return cls()

    def _init(self) -> None:
        """
        Setup for a new instance.

        This is used instead of __init__ so you can call init again to set active appname (for pytest)
        """
        tmp_file = self.tmp_file
        # APPNAME is session specific but with global prefix for easy clean up

        if (session := _read_session(tmp_file)) and session.startswith(PREFIX):
            # existing session
            self.appname = session
        else:
            # new session!
            session = hash_string((time.time()))  # random enough for this purpose
            self.appname = f"{PREFIX}{session}"
            _write_session(tmp_file, self.appname)

    @classmethod
    def _retrieve_credentials(cls, filename: str, appname: str) -> Optional[str]:
        return keyring.get_password(appname, hash_string(filename))

    def retrieve_credentials(self, filename: str) -> Optional[str]:
        """
        Get the saved passphrase for a specific file.
        """
        try:
            return self._retrieve_credentials(filename, self.appname)
        except KeyringError as e:
            print(f"Keyring failing: {e}", file=sys.stderr)
            return None

    @classmethod
    def _save_credentials(cls, filename: str, passphrase: str, appname: str) -> None:
        keyring.set_password(appname, hash_string(filename), passphrase)

    def save_credentials(self, filename: str) -> str:
        """
        Query the user for a passphrase and store it in the keyring.
        """
        passphrase = getpass.getpass(f"Passphrase for '{filename}'? ")
        try:
            self._save_credentials(filename, passphrase, self.appname)
        except KeyringError as e:  # pragma: no cover
            print(f"Keyring failing: {e}", file=sys.stderr)

        return passphrase

    @classmethod
    def _delete_credentials(cls, filename: str, appname: str) -> None:
        keyring.delete_password(appname, hash_string(filename))

    def delete_credentials(self, filename: str) -> None:
        """
        Remove a stored passphrase for a file.
        """
        try:
            self._delete_credentials(filename, self.appname)
        except KeyringError as e:  # pragma: no cover
            print(f"Keyring failing: {e}", file=sys.stderr)

    @classmethod
    def _delete_item(cls, item: "SecretStorageItem") -> None:
        attrs = item.get_attributes()
        old_appname = attrs["service"]
        username = attrs["username"]
        keyring.delete_password(old_appname, username)

    @classmethod
    def _cleanup_keyring(cls, appname: str) -> int:
        kr: keyring.backends.SecretService.Keyring | KeyringBackend = keyring.get_keyring()

        if not hasattr(kr, "get_preferred_collection"):  # pragma: no cover
            warnings.warn(f"Can't clean up this keyring backend! {type(kr)}", category=RuntimeWarning)
            return -1

        secret_service_keyring = typing.cast(keyring.backends.SecretService.Keyring, kr)
        collection = secret_service_keyring.get_preferred_collection()

        old = [
            item
            for item in collection.get_all_items()
            if (
                service := item.get_attributes().get("service", "")
            )  # must have a 'service' attribute, otherwise it's unrelated
            and service.startswith(PREFIX)  # must be a 2fas: service, otherwise it's unrelated
            and service != appname  # must not be the currently active session
        ]

        for item in old:
            cls._delete_item(item)

        # get old 2fas: keyring items:
        return len(old)

    def cleanup_keyring(self) -> int:
        """
        Remove all old items from the keyring.
        """
        try:
            return self._cleanup_keyring(self.appname)
        except KeyringError as e:  # pragma: no cover
            print(f"Keyring failing: {e}", file=sys.stderr)
            return -1


keyring_manager = KeyringManager.or_dummy()


class PassphraseUnlocker(UnlockerProtocol):
    """
    Unlocker that asks the user for a passphrase and derives the key from it.

    This is the historical behaviour of `load_services`: the passphrase itself is
    handed to a KeyringManagerProtocol for lookup and attempted storage.
    """

    manager: KeyringManagerProtocol

    def __init__(self, manager: KeyringManagerProtocol | None = None) -> None:
        """
        Args:
            manager: where to store/look up passphrases; defaults to the global keyring manager.
        """
        self.manager = manager or keyring_manager

    def unlock(self, filename: str, salt: bytes) -> Optional[bytes]:
        """
        Get the passphrase (from the keyring or from the user) and derive the file's key.
        """
        passphrase = self.manager.retrieve_credentials(filename)
        if not passphrase:
            passphrase = self.manager.save_credentials(filename)

        if passphrase is None:  # pragma: no cover
            return None

        return derive_key(passphrase, salt)

    def invalidate(self, filename: str, salt: bytes) -> None:  # noqa: ARG002 - salt unused, part of the protocol
        """
        Drop the stored passphrase, since it turned out not to decrypt the file.
        """
        self.manager.delete_credentials(filename)

    def cleanup(self) -> int:
        """
        Remove keyring items from previous OS sessions.
        """
        return self.manager.cleanup_keyring()


def default_unlocker() -> UnlockerProtocol:
    """
    The unlocker `load_services` uses when the caller does not provide one.
    """
    return PassphraseUnlocker()
