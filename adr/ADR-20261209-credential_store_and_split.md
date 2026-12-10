# ADR-20261209-credential_store_and_split: Credential store, JSON-RPC daemons, separate repositories and packages

- ADL entry: `20261209-01` in [ADL.md](../ADL.md)
- Name: Nestor
- Commit: eb5cd98b4702
- Status: Accepted

## Context

An agent in a service container ran a tool that needs a GitHub token. The tool failed with "no way to open
the vault", although the credential daemon of the host was available through a mounted socket.

- The tool read secrets only through the vault API. Only the service reference code of this tool knew the
  daemon, and only when a configuration gave the socket path.
- Each service had a copy of the reference code. Each copy had its own client of the daemon protocol. The
  daemon project defined the protocol a second time.
- Tools and skills had vault names and system names in the code. The tool asked a vault that the container
  had no access to.
- Each user of this tool found it as a source folder, through a submodule lookup with a copy of a lookup
  script in each project.
- The daemon of the vaults and the daemon of the host operations were in one private repository with
  host-specific names.

## Decision

### Credential store

- The tool gives one exposed interface: a credential store. The caller does not see sources or a chain.
- A builder makes the store. Presets return a finished store:
  - the default preset: the socket source, then the vault source, then the environment source;
  - the fake preset: fixed values for tests.
- The builder also makes a store from single steps in a given order: socket, vault, environment, fake.
  Each step can occur one time. A fake step can be combined with other steps.
- The store has three methods: one secret of a system (`get_secret`), all secrets of a system (`get_credential`,
  without the environment source), and the secrets of a configuration section (`load`).
- The caller gives the vault name, the system name, the secret key and optionally an environment variable for
  each secret. A service can also give its `credentials` configuration section. The store then reads each
  secret of the section at once and removes each environment variable that it read.
- The configuration section has `vault` and `secrets` (`entry`, `key`, `env` for each secret). The key
  `vaultkeeper` is an error.
- Internally, a chain of responsibility tries the sources. The chain goes to the next source in these cases:

| Case | Result |
| --- | --- |
| No socket is configured | Next source |
| The socket gives "not granted" | Next source |
| The socket gives "failed" or a damaged response | Stop with an error |
| No vault home is found | Next source |
| The vault home exists and does not open | Next source |
| The environment variable is not set | End of the chain |

- If no source gives the secret, the error gives the reason of each source. The error tells the user to enrol
  only if a vault home exists and does not open.
- The socket path comes from an argument of the builder, else from `AUTH_TRANSPORT_SOCKET`. Without both, the
  store has no socket source. The tool has no default socket path.
- The vault source finds `vaults/<name>` in the start folder or a parent folder. A locator or a vault home from the
  caller replaces this search. The vault source can open a vault with a given clone key and without an access log.

### Protocols

- The credential daemon and the host operation daemon use JSON-RPC 2.0 over a Unix socket. Each line holds one
  JSON object. There is no TCP transport, because the daemons identify the caller with the peer credentials of
  the socket.
- Each protocol has an OpenRPC document. Each side implements its side from the document only.
  - `secrets.openrpc.json` in `maya-auth`: the method `secrets.get` with the parameters `vault` and `entry`, and
    the result `secrets`.
  - `hostops.openrpc.json` in `gustaw_hostops`: one method for each host operation. A stream operation sends the
    notification `stream.data` with `stream` and `data`, then the response. `containers.watch` ends when the
    client closes the connection.
- The error codes are `-32001` (not granted), `-32002` (failed) and `-32602` (invalid parameters).
- `maya-auth` does not name the credential daemon.
- A grant gives a container one vault, not single systems. The service configuration gives the vault and the
  system of each secret.

### Repositories

| Repository | Place in the workspace | Content |
| --- | --- | --- |
| `maya-auth` | `projects/maya-auth` | The credential store, the vault CLI, `secrets.openrpc.json` |
| `peercred-rpc` | `projects/peercred-rpc` | The common server part of both daemons: socket server, peer identification, grants loader, JSON-RPC server, audit log, process protection |
| `vaultkeeper_daemon` | `projects/vaultkeeper_daemon` | The credential daemon. The repository `gustaw_vaultkeeper` gets this name |
| `gustaw_hostops` | `projects/gustaw/gustaw_hostops` | The host operation daemon and its client. `git filter-repo` makes it from the hostops paths with their history |
| `apt` | not in the workspace | The apt repository of all packages |

- The credential daemon reads its socket folder, its group and the place of the grants from its configuration.
  It has no defaults of a host.
- The repositories are public after a scan and a rewrite of their history.

### Packages

Wheels (pip):

| Package | Repository | Content | Users |
| --- | --- | --- | --- |
| `maya-auth` | `maya-auth` | Only the library `maya_auth`: the credential store, its builder and sources, the vault store, the client of `secrets.openrpc.json`. No command and no templates | Each service and tool that reads a secret; the apt packages `maya-auth` and `maya-auth-vaultkeeper-daemon` |
| `peercred-rpc` | `peercred-rpc` | The library `peercred_rpc`: socket server, peer identification, grants loader, JSON-RPC server, audit log, process protection | The apt packages `maya-auth-vaultkeeper-daemon` and `gustaw-hostops` |
| `gustaw-hostops-client` | `gustaw_hostops` | The client of `hostops.openrpc.json` | `gustaw_agent_broker`, `gustaw_security_scanner` |
| `gustaw-agent-broker-client` | `gustaw_agent_broker` | The client of the Agent Broker, its message schema and its certificate tool | `gustaw_voice_code`, `gustaw_security_scanner`, `gustaw_claude_server` |

- A GitHub Actions workflow builds each wheel for a tag `<package>-vX.Y.Z` and attaches it to a GitHub release.
  The version is in `pyproject.toml`. The workflow stops if the tag and the version are different.
- A user of a wheel pins the release URL in `requirements.txt`. Tools on a host, services and CI do the same.
  The wheel repositories have immutable releases: a published tag and its assets cannot change. A wheel declares its own dependencies; pip installs them.

apt packages:

| Package | Repository | Content | Install target |
| --- | --- | --- | --- |
| `maya-auth` | `maya-auth` | The command `auth` (the vault CLI, the package `maya_auth_cli` with the templates of `create-vault`) and its bash completion, in the virtual environment `/opt/maya-auth` with the wheel `maya-auth`. The wheel does not contain the CLI | Each host and workstation where a person or an agent uses a vault |
| `maya-auth-vaultkeeper-daemon` | `vaultkeeper_daemon` | The credential daemon, its systemd units, its configuration example, in `/opt/maya-auth-vaultkeeper-daemon` with the wheels `maya-auth` and `peercred-rpc` | A host with service containers |
| `gustaw-hostops` | `gustaw_hostops` | The host operation daemon, its systemd units, its configuration example, in `/opt/gustaw-hostops` with the wheel `peercred-rpc` | A host with gustaw service containers |

- A GitHub Actions workflow builds each apt package for a tag `<package>-vX.Y.Z`. It installs the pinned wheels into
  the virtual environment of the package. It adds the package to the apt repository. In the repository `maya-auth`,
  the tag `maya-auth-vX.Y.Z` makes the wheel and the apt package of the same version.
- Each apt package declares its system dependencies, e.g. `python3` and `python3-venv`.
- The apt repository is the repository `apt`. It is not signed. GitHub Pages serves it. The user writes the source
  line on each host one time: `deb [trusted=yes] https://npstash.github.io/apt stable main`.

### Container images

- GitHub Actions builds the image of each internal project and publishes it in the GitHub container registry as
  a public image.
- A release asset holds the deploy files of the project: `compose.yaml`, `prepare.sh` and the configuration
  examples.
- A deployment pulls the image and the deploy files, syncs the configuration and starts the services. It needs
  no clone of the project. A rollback uses an earlier image tag.
- The deployment sets `AUTH_TRANSPORT_SOCKET` beside the mount of the socket folder.

### Names and lookup

- Code, skills and the rules of a tool contain no vault name and no system name. A tool gets them as required
  arguments. An agent gets them from a rule of the repository.
- Examples use only names that do not exist, e.g. `vault-example` or `Example API 01`.
- The submodule lookup is removed: the lookup script and its copies, `dependencies.txt` and
  `tests/repositories.txt`.

## Consequences

- Each service, tool and CI job changes to the wheel and to the credential store. The copies of the reference
  code and of the lookup script are removed.
- The new protocols are not compatible with the old ones. The daemons and all services change in one deployment.
  The services stop during it.
- The rule for credentials gets the name `credentials-from-auth`. It forbids vault names and system names in code.
- The rule for Docker deployments uses one procedure for internal and external images.
- An apt repository without a signature trusts each package that its URL gives. The user accepts this risk.
- A wheel without an attestation is checked only by its SHA-256 pin.
- These decisions replace earlier decisions:
  - ADL `20261126-03` of the auth tool: the provider of the daemon in the reference code.
  - ADL `20261126-03` of `gustaw_vaultkeeper`: the fixed socket folder and group.
  - ADL `20261204-05` of plan-today: the default vault and system.
