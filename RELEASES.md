# Releases

## 0.0.6 — 2026-12-22 — 5ca30bbe6054

### Functional changes
- The project is maya-creds: the repository `npstash/maya-creds`, the wheel `maya-creds` with the import `maya_creds`, and the apt package `maya-creds`. The release tag is `maya-creds-vX.Y.Z`.
- The command is `creds`, in `/usr/bin/creds`, with its bash completion.
- The environment variable of the socket is `CREDS_TRANSPORT_SOCKET`.
- The backups of the vault store go into `.local_assets/maya-creds-backups`.

## 0.0.5 — 2026-12-11 — 85c90f7af5b1

### Functional changes
- `get_credential` gives a frozen `Credential` with `url`, `authority_info` and `secrets`.
- Each call of `get_credential` reads the sources again. The store does not keep the result.
- The vault source gives the URL and the authority information of the system.
- The result of `secrets.get` in the protocol is an object with `url`, `authority_info` and `secrets`.
- The `fake` preset takes `FakeSystem` records with a URL and authority information.
- The socket client refuses a `secrets.get` result without `url` or `authority_info`.
- The repr of a `Credential` does not show the secrets.

## 0.0.4 — 2026-12-11 — a8d90168d70b

### Functional changes
- Each preset call uses up the one store of the process, also a call that raises.

## 0.0.3 — 2026-12-11 — b068619dee19

### Functional changes
- A process has one credential store. A second preset call raises.
- `store.preload()` gives one preload block as a context manager. A second preload raises.
- The preload block keeps one socket connection open and opens each vault one time.
- `preload.read` asks the socket, the vault and the environment, and keeps the first value.
- At the end of the block, the store removes the variables of each read from the environment.
- An exception in the preload block discards each kept value.
- `get_secret` takes vault, system and key. It does not read the environment.

## 0.0.2 — 2026-12-10 — a0151adf6f7b

### Functional changes
- `CredentialStoreFactory` replaces the builder. It has the presets `default`, `vaults` and `fake`.
- The release removes the locators and the method `load`.
- `preload` reads a secret at once and removes its variable from the process environment.
- The `vaults` preset takes vault homes by name. Another vault name gives a miss of the kind absent.
- `entry_id` gives `None` when the vault does not open or no vault source is configured.
- `auth set-system --secret-file KEY=PATH` stores the content of a UTF-8 file as a secret.

## 0.0.1 — 2026-12-10 — a039c81a2e85

### Functional changes
- The wheel `maya-auth` gives the library `maya_auth` with a credential store.
- The store reads secrets from a credential daemon socket, from a vault and from the environment.
- The store has the methods `get_secret`, `get_credential` and `load`.
- A failed read gives typed reasons: the source, the kind and a text.
- The store gives the entry ID of a system for audit logs.
- The module `maya_auth.testing` makes test vaults.
- The access log has five columns and holds no system, secret or recipient names.
- The apt package `maya-auth` installs the command `auth` to change vaults, keys and recipients.
- The file `secrets.openrpc.json` describes the protocol between the store and a credential daemon.
