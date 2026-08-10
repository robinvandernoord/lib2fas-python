"""
This file exposes the most important element to the global lib2fas namespace.
"""

from ._security import (
    KDF_ITERATIONS,
    KEY_LENGTH,
    DummyKeyringManager,
    KeyringManager,
    KeyringManagerProtocol,
    PassphraseUnlocker,
    UnlockerProtocol,
    decrypt,
    decrypt_with_key,
    default_unlocker,
    derive_key,
    extract_salt,
    keyring_manager,
    split_encrypted,
)
from ._types import TwoFactorAuthDetails
from .core import TwoFactorStorage, load_services, new_auth_storage

__all__ = [
    "KDF_ITERATIONS",
    "KEY_LENGTH",
    "DummyKeyringManager",
    "KeyringManager",
    "KeyringManagerProtocol",
    "PassphraseUnlocker",
    "TwoFactorAuthDetails",
    "TwoFactorStorage",
    "UnlockerProtocol",
    "decrypt",
    "decrypt_with_key",
    "default_unlocker",
    "derive_key",
    "extract_salt",
    "keyring_manager",
    "load_services",
    "new_auth_storage",
    "split_encrypted",
]
