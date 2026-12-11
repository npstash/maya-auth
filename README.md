# maya-auth — credential store and vault CLI

This repository holds two Python packages and one protocol:

| Part | Folder | Content | Delivery |
| --- | --- | --- | --- |
| `maya_auth` | [src/maya_auth/](src/maya_auth/) | The library: the credential store, its factory and sources, the vault store, the socket client | The wheel `maya-auth` |
| `maya_auth_cli` | [src/maya_auth_cli/](src/maya_auth_cli/) | The command `auth` (the vault CLI) and the files that `create-vault` copies into a new vault | The apt package `maya-auth` installs it next to the wheel |
| Protocol | [secrets.openrpc.json](secrets.openrpc.json) | The protocol between the credential store and a credential daemon | — |

- A service or a tool reads its secrets through the library.
- The command `auth` changes the vault files, the keys and the recipients.
- The wheel holds only `maya_auth`. It has no command and no templates. The library does not import `maya_auth_cli`.

Decisions: [ADL.md](ADL.md) and [adr/](adr/). Design of clone keys: [docs/clone-keys.md](docs/clone-keys.md).

## Credential store

The credential store gives a secret by its vault name, its system name and its secret key. The caller does
not select a source. Code, skills and rules hold no vault name and no system name: the caller gets them as
arguments or from its configuration.

```python
from maya_auth import CredentialStoreFactory

store = CredentialStoreFactory.default(socket=socket_path)
with store.preload() as preload:
    preload.read(vault="vault-example", system="Example API 01", key="token", env="EXAMPLE_API_TOKEN")
token = store.get_secret(vault="vault-example", system="Example API 01", key="token")   # the kept value
```

- A process has one store and one preload block. See "Factory" and "Preload".
- `get_secret(vault, system, key)` gives the value that the preload keeps, without a new read. Else it reads
  the secret from the socket source and the vault source, and does not keep the value.
- `get_secret` never asks the environment source. Only `preload.read` reads secrets from the environment.

`get_credential` gives one system as a `Credential`: its url, its authority information and each secret.

```python
cred = store.get_credential(vault="vault-example", system="Example API 01")
cred.url              # "https://api.example.com", or None if the system has no url
cred.authority_info   # a tuple of texts, empty if the system has none
cred.secrets          # an immutable map: {"token": ..., "user": ...}
```

- Each call of `get_credential` is a fresh read. The store does not keep the result. The preload does not take part.
- The environment source does not take part in `get_credential`. Its reason is "the environment gives
  no whole credential".
- The repr of a `Credential` does not show the secrets.

### Sources

The preset `CredentialStoreFactory.default(socket=None)` asks these sources in this order:

1. **Socket:** a credential daemon on a Unix socket, through [secrets.openrpc.json](secrets.openrpc.json).
   The socket path is the argument `socket` if it is not empty, else the variable `AUTH_TRANSPORT_SOCKET`.
   Without both, the store has no socket source. The tool has no default socket path.
2. **Vault:** the vault home of the vault name, opened with a clone key of this clone. See "Finding the vault".
3. **Environment:** the variable `env`, else the file that the variable `<env>_FILE` gives.

`preload.read`, `get_secret` and `get_credential` use the same order and the same rules. The store asks the next source in these cases. It stops in the other cases:

| Case | Result |
| --- | --- |
| The socket gives "not granted" (`-32001`) | Next source |
| The socket gives "failed" (`-32002`), another error or a damaged response | Stop with an error |
| The socket cannot be used, e.g. no daemon or a timeout | Stop with an error |
| No vault home is found, or the vault name is not in the vault homes of the preset | Next source |
| The vault home exists and does not open | Next source |
| The vault opens, and the system or the secret key is missing | Next source |
| The environment variable is not set | End of the search |

- If no source gives the secret or the system, the store raises `SecretNotFoundError`. Its message gives
  the reason of each source. Its `reasons` holds one `SourceMiss` for each source: `source`
  (`socket`, `vault`, `environment` or `fake`), `kind` and `text`.
- `kind` is a `MissKind`. Use it, not the text, to find the cause:

| `MissKind` | Meaning |
| --- | --- |
| `ABSENT` | The source is not configured, or its vault home or its variable name is not there |
| `NOT_GRANTED` | The daemon refuses the vault or the system |
| `LOCKED` | The vault home exists and does not open |
| `MISSING` | The source works and has no such system, secret key or variable value |

- The message gives the `enrol` command only if a vault home exists and does not open.
- An error message never holds a secret value.
- The socket client waits 10 seconds for each socket operation. It refuses a response of more than 1 MiB.

### Entry ID

`entry_id(vault, system)` gives the entry ID of the system in the vault: 32 hex digits, an HMAC of
the name, keyed from the master key. A daemon can write the ID into its audit log. The ID does not
show the name and does not tell if the system exists. An admin finds the system with
`auth --vault <vault> get-system <ID>`. This needs the passphrase.

- Only the vault source gives the ID.
- The result is `None` if the store has no vault source, the vault is not found or does not open,
  or a name is not valid. `entry_id` never raises an error for these cases.

### Preload

`store.preload()` gives the preload block of the process, a context manager of the type `Preload`.
In the block, `preload.read(vault, system, key, env=None)` reads a secret at once and keeps its value in the store.

```python
with store.preload() as preload:
    for system, key, env in needed:
        preload.read(vault="vault-example", system=system, key=key, env=env)
```

- A process has one preload. A second `preload()` raises `CredentialStoreError`, also after a failed block.
- The block keeps one read open: the socket connection stays open. Each vault opens one time, at the first
  read that needs it.
- `read` asks the sources in their order. The environment source reads `env`, else the file of `<env>_FILE`.
- If no source gives the secret, `read` raises `SecretNotFoundError` at once with the reasons.
- At the end of the block, the store removes `env` and `<env>_FILE` of each `read` from the process
  environment. Thus the child processes do not get the secrets. Then the read closes.
- If the block ends with an exception, the store also discards each value that it keeps. The exception continues.
- A `read` outside the block raises `CredentialStoreError`.

### Factory

Each preset of `CredentialStoreFactory` gives a finished store. A process has one store of any preset:
each preset call uses up this store, also a call that raises. A later preset call raises `CredentialStoreError`.
A direct call of `CredentialStore(...)` raises `CredentialStoreError`.

```python
CredentialStoreFactory.default(socket=None)                      # socket, vault, environment
CredentialStoreFactory.vaults(homes=None, recipient=None, access_log=True)   # only the vault source
CredentialStoreFactory.fake(secrets=[FakeSecret(vault="vault-example", system="Example API 01",
                                                key="token", value="t1")],
                            systems=[FakeSystem(vault="vault-example", system="Example API 01",
                                                url="https://api.example.com", authority_info=("Example",))])
```

- `vaults(homes=[VaultHome(name=..., path=...)])`: only these vault names exist. Each other vault name is a
  miss of the kind `ABSENT`. Without `homes`, see "Finding the vault".
- `vaults(recipient=NAME)`: only the clone key `clone.NAME.key` opens the vault. The other key files are ignored.
- `vaults(access_log=False)`: the store writes no line into `access.log`, e.g. for a vault home that is read-only.
- `fake(systems=[FakeSystem(...)])`: the url and the authority information of a system for `get_credential`.
  A system without a `FakeSystem` has the url `None` and no authority information. A `FakeSystem` without
  a `FakeSecret` gives a `Credential` with no secrets. Two `FakeSystem` records of the same system are an error.
- `default` uses the defaults: the search, each clone key, and the access log.
- Use `fake` in the unit tests of a service. A test that makes a store runs in its own process.
  [tests/test_store_contract.py](tests/test_store_contract.py) runs the same cases against the fake preset
  and against a temporary vault.

### Test vaults

`maya_auth.testing.make_vault` makes a real vault for a test, e.g. for a daemon or for an
integration test of the vault source. It changes no module of `maya_auth` and uses no OS keyring.

```python
from maya_auth import CredentialStoreFactory, VaultHome
from maya_auth.testing import make_vault

home = make_vault(home=tmp_path / "vaults" / "vault-example", systems={"Example API 01": {"token": "t1"}},
                  recipient="test-clone")
store = CredentialStoreFactory.vaults(homes=[VaultHome(name="vault-example", path=home)], recipient="test-clone")
```

- `home` is the vault home. It must not hold a vault.
- `recipient` is the name of the plain clone key that opens the vault. With `None`, the vault is
  locked. The default is `test-clone`.
- `passphrase` is the master passphrase. The default is a random passphrase.
- The function writes no access log. Use the vault only in tests: the clone key is not encrypted.

### Public API

The package exports only these names:

| Name | Kind |
| --- | --- |
| `CredentialStore` | The store: `preload()`, `get_secret(vault, system, key)`, `get_credential(vault, system)`, `entry_id(vault, system)`. Only the factory makes it |
| `Preload` | The preload block: `read(vault, system, key, env=None)` |
| `CredentialStoreFactory` | The presets `default(socket=None)`, `vaults(homes=None, recipient=None, access_log=True)`, `fake(secrets, systems=())` |
| `Credential` | A frozen record: `url` (`str` or `None`), `authority_info` (a tuple of texts), `secrets` (an immutable map). The result of `get_credential` |
| `VaultHome` | A frozen record: `name`, `path`. The vault home of one vault name for `vaults(homes=...)` |
| `FakeSecret` | A frozen record: `vault`, `system`, `key`, `value`. One secret for `fake(secrets)` |
| `FakeSystem` | A frozen record: `vault`, `system`, `url=None`, `authority_info=()`. One system for `fake(systems=...)` |
| `CredentialStoreError` | The error of the store |
| `SecretNotFoundError` | A `CredentialStoreError`: no source gives the secret. `reasons`: a tuple of `SourceMiss` |
| `SourceMiss` | The reason of one source: `source`, `kind`, `text` |
| `MissKind` | `ABSENT`, `NOT_GRANTED`, `LOCKED`, `MISSING` |

The module `maya_auth.testing` is public too: see "Test vaults". The other modules are internal.

## Finding the vault

Each vault is a repository `vault-<name>` in the folder `vaults/`.

- The store and `auth --vault NAME` search `vaults/NAME` in the working folder, then in each parent folder.
- An argument replaces the search: `CredentialStoreFactory.vaults(homes=...)` in Python, `--vault-home DIR` in the CLI.
- No environment variable selects the vault home.
- The CLI has no default vault. Without `--vault` and `--vault-home`, it stops and gives the folders of
  `vaults/` that it finds.
- `create-vault` needs `--vault-home`.

## Vault files

The vault files are in the **vault home**, a separate git repository, e.g. `vaults/vault-example`.

| File in the vault home | Committed | Contents |
| --- | --- | --- |
| `vault.json` | yes | The vault: entry ID → encrypted name and encrypted entry. See "Entries". |
| `master.enc.key` | yes | The master key (256 random bits, base64), encrypted with the passphrase. |
| `admin.enc.key` | yes | The admin private key, encrypted with the passphrase. Only `rotate-master-key` uses it. |
| `admin.pub` | yes | The admin public key. It encrypts the name of each entry. |
| `recipients/<name>.pub` | yes | Public key (RSA-3072) of the clone `<name>`. |
| `recipients/<name>.master.enc` | yes | The master key, encrypted for `<name>` (RSA-OAEP, SHA-256). |
| `recipients/<name>.inf` | yes | Information about the clone of `<name>`: OS, WSL, machine ID, IP addresses, path, repository URL. See [docs/clone-keys.md](docs/clone-keys.md#clone-information). |
| `clone.<name>.key` | no | Private key of a clone. Plain, or encrypted with a key passphrase in the OS keyring. |
| `entry-<ID>.json` | no | Edit file of one entry. See "Edit". |
| `access.log` | no | One line for each read, key operation and failed open. See "Access log". |
| `.githooks/pre-commit` | yes | Stops a commit of an edit file, a key file and the log. Needs only `sh`. |
| `setup.sh` | yes | Turns the hook on in a clone: `git config core.hooksPath .githooks`. |

## Entries

To use an entry, a caller must know its exact name. Only `list-systems` lists the names: it runs
only in a terminal and needs the passphrase. `get-system` also finds a system by its entry ID or
its encrypted name. This needs the passphrase too, and writes a line to `access.log`.

- The entry ID is HMAC-SHA256 of the name. Its key comes from the master key.
- Each entry is encrypted with AES-256-GCM. Its key comes from the master key and the name.
- The name is also encrypted with the admin public key. Only the passphrase opens these names.
  `rotate-master-key`, `list-systems` and `get-system` with an entry ID or an encrypted name need them.
- `vault.json` shows no names, URLs or secrets. `openssl` cannot open an entry.

## Edit

1. `auth edit NAME ...` writes an edit file `entry-<ID>.json` for each system into the
   vault home, and prints its path. The file has each field. A field without a value is empty.
2. Change the file. Do not change `name` and `revision`.
3. `auth sync` applies each edit file, then deletes it. Commit the vault home.

```json
{
  "name": "Example API 01",
  "revision": "3f1c0d9a7b2e4c55",
  "url": "https://api.example.com",
  "authority_info": ["What this credential is allowed to do"],
  "credentials": { "username": "", "token": "" }
}
```

- The secret values are empty. An empty value keeps the stored value. A new value replaces it.
- Remove a field to remove it from the system. Add a field to add it.
- A new secret with an empty value is an error.
- If the entry changed after `edit`, `sync` refuses the file. Run `edit` again.
- `sync` applies all files, or none.
- To rename, use `rename-system` or `rename-secret`. To delete a system, use `delete-system`.

`get-system` shows each field on a labelled line. `-` is an empty field:

```text
HOST1 SSH
  url:            -
  secrets:        password, username
  authority info: -
```

## Opening the vault

1. A clone key: each `clone.<name>.key` in the vault home that has a
   `recipients/<name>.master.enc` there. The first key that opens its wrapped master key is used.
2. Else the passphrase: a prompt of the CLI. The CLI asks only if stdin is an interactive
   terminal. It never reads the passphrase from a pipe, an option or a variable.

The vault store reads no environment variables. Exception: the provider `systemd-creds` reads the
folder `$CREDENTIALS_DIRECTORY` of a systemd unit. An agent shell has no terminal, so only a clone
key opens the vault there.

## Commands

The command `auth` is the package `maya_auth_cli`. The apt package `maya-auth` installs it with the wheel.
Its entry point is `maya_auth_cli.cli:main`. In this repository, `run.sh ARGS` runs it from the source
and is the same as `auth ARGS`.

```bash
auth create-vault                      # new vault; asks for a new passphrase
auth enrol [NAME] [--provider P]       # key pair for this clone; P: auto, keyring, systemd-creds, none
auth approve-enrol NAME                # in a trusted clone: approve a request
auth refresh-inf [NAME]                # write the .inf of this clone again; see docs/clone-keys.md
auth recipients                        # each recipient: state, this clone, facts of its .inf
auth unenrol [NAME]                    # delete the recipient files; see "Unenrolment"
auth delete-private-clone-key [NAME]   # after the push of unenrol; the provider entry stays
auth unenrol-and-rotate-master-key NAME  # unenrol, new master key; needs the passphrase
auth rotate-master-key                 # new master key, same passphrase; needs the passphrase
auth change-passphrase                 # new passphrase, same keys; needs the old passphrase
auth list-keyring-secrets              # key passphrases of this tool in the OS keyring
auth delete-keyring-secret NAME ...    # delete them, and the key files they open here
auth delete-all-keyring-secrets        # delete all of them, and the key files they open here
auth push-enrol                        # commit and push new recipient files; see "Push"
auth list-systems                      # the names of all systems; only in a terminal, needs the passphrase
auth list-systems --details            # each system as get-system shows it; no values
auth edit SYSTEM ...                   # write edit files; see "Edit"
auth sync                              # apply the edit files
auth get-system SYSTEM                 # url, secret names, authority info; no values
                                       # SYSTEM: name, entry ID or encrypted name; the last two need the passphrase
auth get-secret SYSTEM KEY             # print one secret value
auth set-system SYSTEM [--url U] [--info LINE ...] [--secret KEY=VALUE ...] [--secret-file KEY=PATH ...]
auth delete-system SYSTEM
auth rename-system SYSTEM NEW
auth rename-secret SYSTEM OLD NEW
auth copy-system SYSTEM --to-vault NAME    # copy into another vault; see "Copy and move"
auth move-system SYSTEM --to-vault NAME    # copy, then delete in this vault
auth --vault-home DIR ...
auth --vault NAME ...
```

`set-system --secret-file KEY=PATH` reads the file `PATH` as UTF-8. The content, unchanged, is the value of
`KEY`, e.g. a private key with its line ends. A key that is given two times is an error, also with `--secret`.

`delete-keyring-secret` and `delete-all-keyring-secrets` also stop the key files of the same
recipients in other vault clones: one provider entry serves each vault.

`push-enrol` needs no vault option. `NAME` of `unenrol` and `delete-private-clone-key` is optional. Without it, the command uses
the recipient of this clone: the one `clone.<name>.key` in the vault home.

After `enrol`, `approve-enrol`, `unenrol`, `unenrol-and-rotate-master-key`,
`rotate-master-key`, `sync`, `set-system`, `delete-system` and `rename-*`, commit and push the
vault home. After `copy-system`, commit and push the target vault home. After `move-system`,
commit and push the two vault homes. `push-enrol` does this for `enrol` and `approve-enrol`.

## Install the auth command

The apt package `maya-auth` installs the command `auth` and its bash completion. Add the package source one time:

```bash
echo 'deb [trusted=yes] https://npstash.github.io/apt stable main' | sudo tee /etc/apt/sources.list.d/npstash.list
sudo apt update
sudo apt install maya-auth
```

Or install the `.deb` of a release directly:

```bash
version=X.Y.Z
curl -fLO "https://github.com/npstash/maya-auth/releases/download/maya-auth-v$version/maya-auth_${version}_all.deb"
sudo apt install "./maya-auth_${version}_all.deb"
```

- The package needs Python 3.12 to 3.14 and `python3-venv`.
- It installs the CLI into `/opt/maya-auth/src/` and the command `/usr/bin/auth`.
- Its postinst makes `/opt/maya-auth/.venv` and installs the wheel `maya-auth` of the same release
  from GitHub, and the dependencies from PyPI. The installation needs access to the two sites.
- The bash completion is `/usr/share/bash-completion/completions/auth`. It needs the package `bash-completion`.
- `apt remove maya-auth` also deletes `/opt/maya-auth/.venv`.

## Copy and move

`copy-system` and `move-system` take the source vault from `--vault` or `--vault-home`. They take
the target vault from `--to-vault NAME` or `--to-vault-home DIR`.

- The entry keeps its name, url, authority info and secrets. It gets the entry ID of the target vault.
- The command opens the two vaults before it writes a file. Each vault opens as in "Opening the vault".
- Without a terminal, the command works only if a clone key opens each vault.
- In a terminal, the command asks for the master passphrase of each vault that no clone key opens.
- The command refuses a system that exists in the target vault.
- The command refuses a system with an edit file in the target vault. `move-system` also refuses one in the source vault.
- `move-system` writes the target vault first, then deletes the entry in the source vault.
- Each vault gets a line in `access.log` with its entry ID.

## Enrolment

Each clone gets its own key pair. Do not copy keys between clones.

- **In a terminal:** `auth enrol`. It shows the key passphrases of this tool in the OS
  keyring, and asks for each one if it is to be deleted. It asks if the new key passphrase
  goes into the keyring. Then it asks for the passphrase. With the passphrase, the clone is
  enrolled at once. With an empty answer, the result is a request.
- **Without a terminal** (agent, cloud): `auth enrol` uses the keyring if there is one, and
  writes a request. With no name, it generates one: `auto-<computer>-<user>-<yyyymmdd>[-<N>]`.
  See [docs/clone-keys.md](docs/clone-keys.md#generated-names).
- **Provider:** `--provider` selects the store of the key passphrase: `auto` (default, as above),
  `keyring`, `systemd-creds` (needs root) or `none` (a plain key file). With a value other than
  `auto`, `enrol` does not ask for the provider.
- **One entry for each recipient name:** the provider entry has the recipient name, and no part
  of the vault. If the entry exists, `enrol` uses its key passphrase. It never replaces an entry.
  See [docs/clone-keys.md](docs/clone-keys.md#provider-entries).
- **Output:** `enrol` prints the name, the fingerprint and a `key` line. The `key` line tells
  if the keyring was used: `encrypted, key passphrase in <provider>`, or
  `plain, not encrypted: no keyring was used`.
- **Clone information:** each `enrol` writes `recipients/<name>.inf` beside the `.pub`.
- **Approval of a request:** push `recipients/<name>.pub` and `recipients/<name>.inf`, e.g. with
  `auth push-enrol`. In a trusted clone, pull and run `auth approve-enrol <name>`. It shows the
  `.inf`. Compare the fingerprint with the one from `enrol`. Push. Pull in the new clone.

The tool sets mode 600 on each key file. If WSL ignores file modes on `/mnt/<drive>`, the tool
shows the fix: `options = "metadata"` under `[automount]` in `/etc/wsl.conf`, then
`wsl --shutdown`.

## Push

`auth push-enrol` commits and pushes the enrolments. It runs only in a terminal.

1. It walks up from the working folder through each git repository. It stops at a repository
   that does not hold the previous one as a submodule.
2. In each `vault-*` submodule of these repositories, it finds the untracked and changed files
   in `recipients/`. It ignores deleted files.
3. It plans one commit for each vault with such files. It plans one commit for each repository
   on the walk with a submodule that gets a commit: the submodule pointers.
4. It stops on a detached HEAD or a branch without upstream. It stops if a repository is behind
   its upstream and has other changes.
5. It shows the plan and asks for confirmation.
6. It commits only the planned paths, innermost repository first. Other changes stay as they are.
   If the upstream is ahead, it rebases the commit on it. Then it pushes.

If a rebase fails, the tool aborts it and stops. The commit stays local.

## Unenrolment

`unenrol` deletes `recipients/<name>.pub`, `.master.enc` and `.inf`. It needs no passphrase and
does not change the master key. It works for an approved recipient and for a request.

1. `auth unenrol`: the recipient of this clone. `auth unenrol NAME`: any recipient.
2. Commit and push the vault home.
3. `auth delete-private-clone-key`: it deletes `clone.<name>.key`. The provider entry stays,
   because it can open key files in other vaults. It refuses while the recipient files are in
   the vault home or in its upstream branch.

If the push fails, restore the files with `git restore recipients/`. The private key still opens
the vault.

An unenrolled clone knows the current master key, and git history keeps its
`<name>.master.enc`. To lock a clone out, use `unenrol-and-rotate-master-key`.

## Rotation

`rotate-master-key` makes a new master key. It wraps the key for each approved recipient and
with the passphrase. `unenrol-and-rotate-master-key NAME` unenrols the recipient, then rotates.
Both need the passphrase, so run them in a terminal. Each entry gets a new ID.
`change-passphrase` encrypts `master.enc.key` and `admin.enc.key` with a new passphrase. It
needs the old passphrase.

Each of these commands copies the vault files first. The copy goes into
`.local_assets/maya-auth-backups/` of the top repository that holds the vault home. If the vault
home is not a submodule, the copy goes into `.local_assets/maya-auth-backups/` beside the vault home.

After `delete-system` and `move-system`, the CLI recommends a rotation of the master key.
`sync` does this too when it removes a secret. The CLI prints the `rotate-master-key` command
for a terminal. It does not rotate: a clone key cannot rotate.

A clone that is unenrolled keeps the secret values from before the rotation, and git history
keeps old vault files. Change those secrets at the source if necessary.

## Access log

Each read of the vault, key operation and failed open writes one line into `access.log` of the
vault home. The columns are tab-separated:

```
time	vault	function	entry_id	caller
```

- `vault` is the folder name of the vault home.
- `function` is the library method (`get_secret`, `get_credential`), the CLI command or the key event (`open-failed`).
- `entry_id` is the entry ID of the system, or empty. `auth --vault <vault> get-system <ID>` resolves it.
- `caller` is the file name of the caller, in quotes.
- The log holds no system name and no secret name. See [docs/clone-keys.md](docs/clone-keys.md#access-log).

## Development

- `run.sh test` makes the runtime in `.venv/`, installs the test dependencies and runs the tests of
  both packages, also mypy in strict mode. The tests write only into `.local_assets/`.
- The hook tests need `sh` and `awk`.
- The drift test compares `src/maya_auth_cli/templates/setup.sh` with `setup.sh` of maya-agent-kit. It
  needs the network. Run it alone with `run.sh test -m drift`. The workflow
  [weekly-tests.yml](.github/workflows/weekly-tests.yml) runs all tests one time each week.
- Library source: [src/maya_auth/](src/maya_auth/). `vault/` holds the vault store, `sources/` holds the
  sources of the credential store and the socket client.
- CLI source: [src/maya_auth_cli/](src/maya_auth_cli/). `templates/` holds the files of a new vault.
- Package files: [packaging/](packaging/). `packaging/build-deb.sh [OUT_DIR]` builds
  `maya-auth_<VERSION>_all.deb` into `OUT_DIR`, default `dist/`. It needs no root. It takes the bash
  completion from the argcomplete of `.venv/`, or of `$PYTHON`.
- Release: push the tag `maya-auth-vX.Y.Z`. `packaging/VERSION` and the version in `pyproject.toml` must be
  `X.Y.Z`. The workflow [release.yml](.github/workflows/release.yml) runs the tests and makes the release
  with the wheel, the `.deb` and `SHA256SUMS`. Then it installs the `.deb` in Ubuntu 24.04 and 26.04.
- A release is immutable. If the install test fails, the workflow writes a warning into the release notes.
  Release a new version with the correction.
