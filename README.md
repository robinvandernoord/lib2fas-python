# lib2fas Python

Unofficial implementation of 2fas for Python (as a library).
This library serves as the backend for
the [robinvandernoord/2fas-python](https://github.com/robinvandernoord/2fas-python) CLI, a command-line tool that
provides an easy interface to interact with the 2fas TOTP.

## Installation

To install this project, use pip:

```bash
pip install lib2fas
# or to also install the cli tool:
pip install 2fas
```

## Usage

After installing the package, you can import it in your Python scripts as follows:

```python
import lib2fas

services = lib2fas.load_services("/path/to/file.2fas", passphrase="optional")  # -> TwoFactorStorage

services.generate()  # generate all TOTP keys

gmail = services["gmail"]  # exact match (case-insensitive), returns a list of 'TwoFactorAuthDetails' instances.

github = services.find("githbu")  # fuzzy match should find GitHub, returns a new TwoFactorStorage.

for label, services in github.items():
    # one label can have multiple services!
    for service in services:  # 'service' is a TwoFactorAuthDetails instance
        # Print label, service name, and TOTP code
        print("Label:", label)
        print("Service Name:", service.name)
        print("TOTP Code:", service.generate())  # or .generate_int() to get the code as a number.
```

The `passphrase` option of `load_services` is optional.
If you don't provide a password, but your file is encrypted, you will be prompted for the passphrase.
If possible, this will be stored in the keychain manager of your OS* until the next reboot.

* Note: only the "Secret Storage" keychain backend on Ubuntu Linux has been tested.

Storing the passphrase in the login keyring is a way to forget it on reboot, not a way to protect it:
while your login keyring is unlocked, any process running as you can read those items.

### Unlocking with a key instead of a passphrase

A `.2fas` file is encrypted with AES-GCM under a key that PBKDF2 derives from your passphrase and a
salt stored inside the file itself. You can work with that key directly, which is useful if you want
to cache the key rather than the passphrase, or unlock the vault from something other than a prompt:

```python
import json

import lib2fas

with open("/path/to/file.2fas") as f:
    encrypted_block = json.load(f)["servicesEncrypted"]

salt = lib2fas.extract_salt(encrypted_block)  # the PBKDF2 salt embedded in the file
key = lib2fas.derive_key("my passphrase", salt)  # 32 bytes

services = lib2fas.load_services("/path/to/file.2fas", key=key)
```

The salt is stable until the vault is re-exported, so `sha256(salt)` makes a good identifier for a
specific vault: it survives renames and moves, and it changes when the vault is replaced.

For interactive unlocking you can inject your own `UnlockerProtocol` instead, which lets the caller
decide where a key comes from and how long it is cached:

```python
import lib2fas


class MyUnlocker(lib2fas.UnlockerProtocol):
    def unlock(self, filename: str, salt: bytes) -> bytes | None:
        return lib2fas.derive_key(ask_the_user_somehow(), salt)

    def invalidate(self, filename: str, salt: bytes) -> None:
        ...  # called when the key did not decrypt the file

    def cleanup(self) -> int:
        return -1  # number of stale items removed, or -1 if unknown


services = lib2fas.load_services("/path/to/file.2fas", unlocker=MyUnlocker())
```

`load_services` retries via `unlock()` until it succeeds, until `_max_retries` is exhausted, or until
`unlock()` returns `None` (in which case `load_services` returns `None` too).
The default unlocker is `lib2fas.PassphraseUnlocker`, which reproduces the keyring behaviour described
above.

## License

This project is licensed under the MIT License.
