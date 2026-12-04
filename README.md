# tools/auth — credential vault

Requirements: [request.md](request.md). Design of clone keys:
[docs/clone-keys.md](docs/clone-keys.md). Code: [src/credstore.py](src/credstore.py).

The vault files are not in this folder. They are in the **vault home**, a separate git
repository (usually the `vaults/vault-main` submodule of the repository that uses the vault).
Each vault is a repository `vault-<name>` in the folder `vaults/`.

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
| `access.log` | no | One line for each secret given out, key operation and failed open. |
| `.githooks/pre-commit` | yes | Stops a commit of an edit file, a key file and the log. Needs only `sh`. |
| `setup.sh` | yes | Turn the hook on in a clone: `git config core.hooksPath .githooks`. |

## Entries

To use an entry, a caller must know its exact name. Only `list-systems` lists the names: it runs
only in a terminal and needs the passphrase. `get-system` also finds a system by its entry ID or
its encrypted name. This needs the passphrase too, and writes a line to `access.log`.

- The entry ID is HMAC-SHA256 of the name. Its key comes from the master key.
- Each entry is encrypted with AES-256-GCM. Its key comes from the master key and the name.
- The name is also encrypted with the admin public key. Only the passphrase opens these names.
  `rotate-master-key`, `list-systems` and `get-system` with an entry ID or an encrypted name need them.
- `vault.json` shows no names, URLs or secrets. `openssl` cannot open an entry.

## Finding the vault

- Python: give `vault_home`. It has no default.
- CLI: give `--vault-home DIR`, or `--vault NAME` with the folder name of a vault, e.g.
  `vault-main`. The CLI finds `NAME` with the reference code
  [submodule-dependencies.py](../../rules/submodule-dependencies.py). It starts in this
  folder and continues in the repositories above it.
- The CLI has no default vault. Without the two options, it stops and gives the vaults that it
  finds: the submodules `vault-*` and the sections `[vault-*]` of `dependencies.txt` in the
  repositories above this folder.
- `create-vault` needs `--vault-home`.

## Secrets of a service

[src/secrets_proxy.py](src/secrets_proxy.py) gives the secrets of a service from the vault or from
environment variables. Copy the file into the source of the project. Do not change a copy.

- The configuration names each secret: its vault entry and key, and its environment variable.
- If the configuration names a vault, each secret comes from the vault. Else each secret comes from the
  environment: the variable, or the file that `<variable>_FILE` gives.
- The environment provider removes the variables after it reads them.
- If the configuration also gives `vaultkeeper: <socket path>`, each secret of the vault comes from
  the daemon vaultkeeper of the project `gustaw_vaultkeeper`. The service needs no vault files and
  no vault tool then.

## Edit

1. `run.sh edit NAME ...` writes an edit file `entry-<ID>.json` for each system into the
   vault home, and prints its path. The file has each field. A field without a value is empty.
2. Change the file. Do not change `name` and `revision`.
3. `run.sh sync` applies each edit file, then deletes it. Commit the vault home.

```json
{
  "name": "Github npstash/all 01",
  "revision": "3f1c0d9a7b2e4c55",
  "url": "https://github.com/npstash",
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
NUC15 SUDO
  url:            -
  secrets:        password, username
  authority info: -
```

## Opening the vault

1. A clone key: each `clone.<name>.key` in the vault home that has a
   `recipients/<name>.master.enc` there. The first key that opens its wrapped master key is used.
2. Else the passphrase: `passphrase=` in Python, or a prompt of the CLI. The CLI asks only if
   stdin is an interactive terminal. It never reads the passphrase from a pipe or an option.

The tool reads no environment variables. Exception: the provider `systemd-creds` reads the folder
`$CREDENTIALS_DIRECTORY` of a systemd unit. An agent shell has no terminal, so only a clone key
opens the vault there.

## Commands

```bash
run.sh create-vault                      # new vault; asks for a new passphrase
run.sh enrol [NAME] [--provider P]       # key pair for this clone; P: auto, keyring, systemd-creds, none
run.sh approve-enrol NAME                # in a trusted clone: approve a request
run.sh refresh-inf [NAME]                # write the .inf of this clone again; see docs/clone-keys.md
run.sh recipients                        # each recipient: state, this clone, facts of its .inf
run.sh unenrol [NAME]                    # delete the recipient files; see "Unenrolment"
run.sh delete-private-clone-key [NAME]   # after the push of unenrol; the provider entry stays
run.sh unenrol-and-rotate-master-key NAME  # unenrol, new master key; needs the passphrase
run.sh rotate-master-key                 # new master key, same passphrase; needs the passphrase
run.sh change-passphrase                 # new passphrase, same keys; needs the old passphrase
run.sh list-keyring-secrets              # key passphrases of this tool in the OS keyring
run.sh delete-keyring-secret NAME ...    # delete them, and the key files they open here
run.sh delete-all-keyring-secrets        # delete all of them, and the key files they open here
run.sh push-enrol                        # commit and push new recipient files; see "Push"
run.sh list-systems                      # the names of all systems; only in a terminal, needs the passphrase
run.sh list-systems --details            # each system as get-system shows it; no values
run.sh edit SYSTEM ...                   # write edit files; see "Edit"
run.sh sync                              # apply the edit files
run.sh get-system SYSTEM                 # url, secret names, authority info; no values
                                         # SYSTEM: name, entry ID or encrypted name; the last two need the passphrase
run.sh get-secret SYSTEM KEY             # print one secret value
run.sh set-system SYSTEM [--url U] [--info LINE ...] [--secret KEY=VALUE ...]
run.sh delete-system SYSTEM
run.sh rename-system SYSTEM NEW
run.sh rename-secret SYSTEM OLD NEW
run.sh copy-system SYSTEM --to-vault NAME    # copy into another vault; see "Copy and move"
run.sh move-system SYSTEM --to-vault NAME    # copy, then delete in this vault
run.sh --vault-home DIR ...
run.sh --vault NAME ...
```

`delete-keyring-secret` and `delete-all-keyring-secrets` also stop the key files of the same
recipients in other vault clones: one provider entry serves each vault.

`push-enrol` needs no vault option. `NAME` of `unenrol` and `delete-private-clone-key` is optional. Without it, the command uses
the recipient of this clone: the one `clone.<name>.key` in the vault home.

After `enrol`, `approve-enrol`, `unenrol`, `unenrol-and-rotate-master-key`,
`rotate-master-key`, `sync`, `set-system`, `delete-system` and `rename-*`, commit and push the
vault home. After `copy-system`, commit and push the target vault home. After `move-system`,
commit and push the two vault homes. `push-enrol` does this for `enrol` and `approve-enrol`.

The Python API has the same names, e.g. `Store.approve_enrol()` and `Store.unenrol()`.

## Command auth

`install-completion.sh` installs the command `auth` and its bash completion for the user:

```bash
./install-completion.sh                  # run it again if the folder of maya moves
auth --vault vault-main get-system NAME
```

- It writes `~/.local/bin/auth` and `~/.local/share/bash-completion/completions/auth`. It does not change `~/.bashrc`.
- `auth` runs the `run.sh` next to the script that installed it.
- The script replaces only its own files and the files of the earlier manual installation.
- If `argcomplete` or the PATH entry is missing, it prints a warning and the fix.
- The completion needs the package `bash-completion`.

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
- Each vault gets a line in `access.log` with its entry ID and the secret names.

## Enrolment

Each clone gets its own key pair. Do not copy keys between clones.

- **In a terminal:** `run.sh enrol`. It shows the key passphrases of this tool in the OS
  keyring, and asks for each one if it is to be deleted. It asks if the new key passphrase
  goes into the keyring. Then it asks for the passphrase. With the passphrase, the clone is
  enrolled at once. With an empty answer, the result is a request.
- **Without a terminal** (agent, cloud): `run.sh enrol` uses the keyring if there is one, and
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
  `run.sh push-enrol`. In a trusted clone, pull and run `run.sh approve-enrol <name>`. It shows the
  `.inf`. Compare the fingerprint with the one from `enrol`. Push. Pull in the new clone.

The tool sets mode 600 on each key file. If WSL ignores file modes on `/mnt/<drive>`, the tool
shows the fix: `options = "metadata"` under `[automount]` in `/etc/wsl.conf`, then
`wsl --shutdown`.

## Push

`run.sh push-enrol` commits and pushes the enrolments. It runs only in a terminal.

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

1. `run.sh unenrol`: the recipient of this clone. `run.sh unenrol NAME`: any recipient.
2. Commit and push the vault home.
3. `run.sh delete-private-clone-key`: it deletes `clone.<name>.key`. The provider entry stays,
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
needs the old passphrase. Each command copies the files into `.local_assets/` of this folder first.

After `delete-system` and `move-system`, the CLI recommends a rotation of the master key.
`sync` does this too when it removes a secret. The CLI prints the `rotate-master-key` command
for a terminal. It does not rotate: a clone key cannot rotate.

A clone that is unenrolled keeps the secret values from before the rotation, and git history
keeps old vault files. Change those secrets at the source if necessary.

## Python

Add the `src` folder of this tool to `PYTHONPATH` (`maya/tools/auth/src` from the workspace
root):

```python
from credstore import get_credential
c = get_credential("Github npstash/all 01", vault_home="vaults/vault-main")     # clone key
c = get_credential("jira", home, passphrase=value_the_script_asked_for)  # no clone key
c.url, c.authority_info, c.secrets()["token"]   # secrets() is an immutable map
```

Each call writes a line into `access.log`: the entry ID, the secrets, the key
(`clone-key:<name>:<plain|provider>`) and the file name of the calling script.

A service uses a `Store` with these optional parameters:

```python
store = Store(home, recipient="vaultkeeper-host", access_log=False)
store.open()                      # load the master key and vault.json now
store.entry_id("jira")            # the entry ID: for an audit line without the system name
```

- `recipient` selects the one clone key that the store uses. It ignores the other key files.
- `access_log=False` writes no line into `access.log`.

Tests: `run.sh test`. The hook tests need `sh` and `awk`.

### Verified fake

Use `credstore_fake` in the unit tests of the code that reads the vault (rule tests-and-ci). It has
the read side of `credstore`: `get_credential`, `Store.get_credential`, `Store.open`,
`Store.entry_id` and `Credential`. It keeps
the systems in memory and writes no files. Use `Store.set_system` to add the test data.

```python
import credstore_fake
credstore_fake.Store(home).set_system("API 01", secrets={"token": "t"})
```

`tests/test_credstore_contract.py` runs each case against `credstore` and against the fake. When
the read side of `credstore` changes, change the fake too.
