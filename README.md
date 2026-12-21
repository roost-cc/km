# km

The `km` CLI — a project-driven, plugin-extensible key-management tool.
Manifests under a project's `manifests/` directory declare the secrets each
project owns; `km` mints fresh values via a registered **producer** and
distributes them via one or more registered **publishers** (Infisical,
env-file rendering, …). km itself ships a handful of built-in producers
and publishers; project-specific implementations live under each
project and are loaded by name at dispatch time.

## Install

km needs Python ≥ 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/roost-cc/km.git
cd km
uv tool install .
km --version
```

`uv tool install` puts the `km` command in uv's tool bin directory (`~/.local/bin` by
default). If the shell does not find `km`, run `uv tool update-shell` and open a new shell.

To update km, run `git pull`, then `uv tool install --reinstall .`. With
`uv tool install --editable .`, `km` runs the code in the checkout, so `git pull` alone
updates it.

## Commands

A km project is a directory that holds a regular file named `.km`, beside its
`config.yaml`. The content of `.km` does not matter. A `config.yaml` in a directory
without `.km` is not a project: `km init <dir>` marks an existing project. The
`config.yaml` of a project is in its directory: a `config.yaml` that is a link to a file in
another directory is an error. km takes the first of these rules that applies:

1. `--config <file>`: the file's directory must hold `.km`, else km exits with an
   error. km does not search. An empty value is an error.
2. `-C/--dir <dir>`: km searches from `<dir>` and does not read `$KM_PROJECT_DIR`. A
   value that is empty or not a directory is an error that names `--dir`.
3. `$KM_PROJECT_DIR`: if it names a directory that holds `.km`, that directory is
   the project. Else (unset, empty, not a directory, no `.km`) km ignores it.
4. km searches from the cwd.

The search checks the start directory, then each directory above it. A directory
that holds `.km` is the project, so km finds the project from any directory inside
it. Else one subdirectory one level down, with no hidden name, that holds `.km` is
the project: so km finds `$ROOST_DIR/credentials` from any sibling checkout. Two
such subdirectories are an error that names both; set `$KM_PROJECT_DIR` to choose
one. The nearest level wins. The search does not move up into a directory listed in
`$KM_CEILING_DIRECTORIES` (absolute paths separated by `:`, as git reads
`GIT_CEILING_DIRECTORIES`). If no project is found, km exits 2 and names the start
directory and the directory where the search stopped.

**Confirmation before a write.** If a subdirectory listing found the project, km asks
before a command writes to it: `km rotate`, `km new`, `km publish --execute`,
`km infisical rotate-encryption-key --execute` and `km infisical rotate-auth-secret --execute`.
km asks on stderr before it reads `config.yaml`:
`km <command> writes to the project <dir>, which km found by its search. Continue? [y/N]`.
Only `y` or `yes`, in any case, continues. Any other answer prints `aborted: nothing written`
and exits 1. `-y/--yes` skips the question. If stdin is not a terminal and `-y` is not given,
km writes nothing and exits 2; pass `-y`, name the project with `-C <dir>` or
`$KM_PROJECT_DIR`, or run km inside the project. km does not ask when the cwd or the `-C`
directory is inside the project, when `--config` or `$KM_PROJECT_DIR` names it, for a dry run,
or for a command that does not write.

| Command                                                                            | Purpose                                                                                                                                                                      |
| ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `km init [DIR] [--gpg <id>]…`                                                      | Mark the project in `DIR` (default: the cwd) with `.km`, or write a new project in a missing or empty `DIR`. See [New projects](#new-projects).                              |
| `km new (login \| vendor) <slug> [-y]`                                             | Write manifest `<slug>` from km's template of that kind. See [New projects](#new-projects).                                                                                  |
| `km which`                                                                         | Print the directory of the project that km uses.                                                                                                                             |
| `km publish <target> [<env>…] (--all \| --only <slug>[:<name>]…) [--execute] [-y]` | Write all or the selected manifest secrets to the target's destinations (dry run by default). See [Publishing](#publishing).                                                 |
| `km validate <target> [<env>…] [--json] [--verbose] [--schema-only]`               | Verify the target is in a valid state (schema + freshness + publication). See [Validity](#validity) below.                                                                   |
| `km rotate [<slug>] [--force <group>] [--from-file <name>=<path>]… [-y]`           | Rotate stale or forced groups of every manifest, or of the one named by `<slug>`; `--from-file` reads an `interactive` secret from a file.                                   |
| `km mfa <slug> [--no-copy]`                                                        | Print the current TOTP of manifest `<slug>`'s login and copy it to the clipboard. See [Logins](#logins).                                                                     |
| `km login <slug> [--no-open]`                                                      | Open manifest `<slug>`'s login `url` or start its `command`, then copy username, password or MFA token on keypress, or answer a security key request. See [Logins](#logins). |
| `km key <slug> [--timeout SECONDS]`                                                | Act as a USB security key for one register or sign-in request, with manifest `<slug>`'s passkey. See [Security key](#security-key).                                          |
| `km exec <slug> --env NAME=<secret>… -- <command> [<arg>…]`                        | Run the command with each named secret of manifest `<slug>` in its environment variable `NAME`; km exits with the command's exit code.                                       |
| `km infisical rotate-encryption-key <target> [--execute] [-y]`                     | Rotate the target's Infisical `ENCRYPTION_KEY` (dry run by default). See [Infisical master keys](#infisical-master-keys).                                                    |
| `km infisical rotate-auth-secret <target> [--execute] [-y]`                        | Rotate the target's Infisical `AUTH_SECRET` and every token km records (dry run by default).                                                                                 |

`km login`, `km mfa` and `km key` take the slug of any manifest with a `login:` block (written
there, or a `$ref` to another manifest's) and read its effective login. An unknown slug, or a manifest
without `login:`, is an error listing the slugs that have one (for `km mfa`, those whose login has an `mfa`).
`km login` shows a one-key menu: `u` copies `id`, `p` copies `password`, `t` copies a fresh TOTP
from `mfa`, and `x`, `q`, Esc, Ctrl-C or Ctrl-D exit. Only the keys the login can use are
listed, and no value is ever printed. `k` runs one `km key` exchange for the same login (see
[Security key](#security-key)), with its lines as the menu's status lines; the menu lists it as
`k  use security key` when the login has a `passkey`, else as `k  register security key`. After
the exchange, a timeout, a denial or an error, km shows the menu again; after a register the line
says `use`. The exchange waits `key.timeout_seconds` from `config.yaml`. Running the command
hands km the clipboard: each key overwrites it, and km always clears it when the process exits.
km never reads the clipboard. Clearing does not stop a clipboard-history manager from keeping the value.

`km exec <slug> --env NAME=<secret> -- <command> [<arg>…]` replaces km with the command and sets
each `NAME` to the secret `<secret>` of manifest `<slug>`; the command gets the rest of km's
environment too. `--env` may be given more than once. km puts each secret in the environment and
never in an argument, so it stays out of shell history and `ps`, and km prints no value. These
exit 2 and run nothing: a missing manifest, a manifest that km cannot read or that does not
parse, a missing or empty secret, a secret that is not a scalar, a secret that an environment
variable cannot hold (a NUL byte or a character that cannot be encoded), a bad `--env`, and an
empty command name. A command that is not found exits 127, and one that cannot start exits
126, as `env(1)` does. To give a secret to a command's stdin, let a shell pipe it; `printf` is
built into `sh`, so the value is in no process's arguments:
`km exec <slug> --env TOKEN=<secret> -- sh -c 'printf %s "$TOKEN" | <command>'`.

### New projects

A project directory holds a regular file named `.km`, the marker. Its content does not matter,
and km never reads it. `km init [DIR] [--gpg <id>]…` (`DIR` default: the cwd) looks at `DIR` in
this order:

1. `DIR` holds `.km`: `km init` changes nothing, prints `.km already present in <DIR>`, and
   exits 0. It checks no tool first. So `km init` run again on its own result does nothing.
2. `DIR` has `config.yaml` and no `.km`: `km init` marks the existing project (see
   [An existing project](#an-existing-project)).
3. `DIR` is missing or empty: `km init` makes a new credentials project that is ready to push,
   with the steps below.

In any other state, `km init` exits non-zero and writes nothing: a `DIR` that has any entry
(also a dot file or a `.git`) and no `config.yaml`, a `config.yaml` that is not a regular
file, or a `.km` that is not a regular file. The error names what it found. Two `km init` runs
in one parent directory take turns: the second waits until the first ends, also until a failed
first run has removed what it made, then looks at `DIR`.
`--gpg` acts only when `km init` makes a new project (state 3); in states 1 and 2, `km init`
does not use it.

A new project:

1. If `DIR` is missing, `km init` creates it and its missing parents. To bring in existing data,
   copy it in after `km init`.
2. `km init` writes `config.yaml` with the newest `schema:` km supports, every `directories:`
   key, and empty `environments:` and `targets:`. It creates each directory, with an empty
   `.gitkeep` in it. It writes the empty `.km` last, so a run that stops half way leaves no
   marked directory.
3. `DIR` becomes a git repo on branch `main`, whatever `init.defaultBranch` says, with git-crypt
   set up. `.gitattributes` makes git-crypt encrypt every file by default, then allow-lists what
   stays plain text: `.gitattributes`, `.gitignore`, `.km`, `**/.gitkeep`, `README.md`,
   `runbooks/**`, `producers/**` and `publishers/**`. So `config.yaml`, the manifests, the
   templates and any file outside that list, such as a mapping file, are encrypted. A repo may
   add its own lines below km's.
4. `km init` makes the first commit, `km init`, with `.gitattributes`, `config.yaml`, the
   `.gitkeep` files and `.km`. With `--gpg <id>`, `km init` then runs `git-crypt add-gpg-user <id>` for
   each id, in order, and git-crypt adds one commit for each key that the repo does not have
   yet: two ids for one key (its fingerprint and its email) give one commit. Last, `km init`
   checks the result, because a git template (its `info/attributes` or hooks) can change it:
   the branch is `main`; the history is the first commit and one collaborator commit for each
   key; the first commit holds only km's files, a collaborator commit changes only `.git-crypt`,
   and `.git-crypt` holds the key of each GPG user and no other; each of km's files has km's
   text; git encrypts every path but the allow list (km asks git about sample paths at the top
   and in each directory); the committed `config.yaml` is git-crypt ciphertext; and
   `git status` prints nothing, also no ignored file.
5. Before it writes anything, `km init` checks that `DIR` is missing or empty, and that `git`
   and `git-crypt` are on the `PATH`. After `git init`, it checks that git has an identity for a
   commit. With `--gpg`, it then checks, in the new repo and with `DIR` as the working
   directory, that the GPG program (git's `gpg.program`, else `gpg`; a relative path is relative
   to `DIR`) is on the `PATH` and has a public key for each id. That is where git-crypt runs it,
   and an `includeIf` on the repo's path or branch, or a template's `config`, applies only
   there. These checks come before `km init` writes its files. If a step fails, or you press
   Ctrl+C, `km init` removes everything it made, and `DIR` is as it was before. A file that
   `km init` did not write stays. If `km init` cannot remove something that it made, its error
   names it.

`km init` runs git and git-crypt without git's repo variables (`GIT_DIR` and the others that
`git rev-parse --local-env-vars` lists), so a `GIT_DIR` set for another repo does not change it.
It also sets `GIT_CEILING_DIRECTORIES` to the parent of `DIR`, so git never uses a repo above
`DIR`.

`km init` does not defend against another process that renames, replaces or deletes `DIR`,
`DIR/.git` or another path that `km init` made while it runs. Then `km init` may commit into
another repo, or its cleanup may remove a file that took the place of one of its own. Do not
change `DIR` while `km init` runs.

`km init` leaves the repo's key in `.git` and does not export it. It prints the next steps,
which are these. Without `--gpg`:

1. Save the key: `git-crypt export-key <file>`. Keep `<file>` safe and outside the repo. Until
   you do, the key is only in this checkout. A new clone needs it: `git-crypt unlock <file>`.
2. Create an empty remote repo. It must be private: git-crypt does not encrypt file names.
3. `git remote add origin <url>`
4. `git push -u origin main`

With `--gpg`, step 1 is instead:

1. Each GPG user that you named unlocks a new clone with `git-crypt unlock`. To add a user
   later, run `git-crypt add-gpg-user <id>`, then push.

`km init` does not pass `--trusted` to `git-crypt add-gpg-user`. So each key must be valid in
your GPG: GPG must know that the key belongs to the user it names. Your own key is valid. For a
key that you imported, do these steps before `km init --gpg <id>`, and before each later
`git-crypt add-gpg-user <id>`:

1. Check the key's fingerprint (`gpg --fingerprint <id>`) with its user, by a channel that you
   trust.
2. Sign the key: `gpg --sign-key <id>`, or `gpg --lsign-key <id>` for a signature that GPG
   never exports.
3. `gpg --list-keys <id>` now shows the user ID as `full`, not `unknown`.

Setting the key's owner trust (`gpg --edit-key <id> trust`) is not enough. Owner trust says how
far you trust that person's signatures on other keys. It does not make that person's own key
valid. Without a valid key, `git-crypt add-gpg-user` fails with GPG's `Unusable public key`,
and `km init` fails too.

If you change `directories.runbooks`, `directories.producers` or `directories.publishers` in
`config.yaml`, change that line of `.gitattributes` to match. Else git-crypt encrypts that
directory's files.

#### An existing project

A project that an older km made has `config.yaml` and no `.km`. `km init DIR` marks it. It
does not read `config.yaml`, so it also works on a locked checkout, where `config.yaml` is
git-crypt ciphertext.

- If `DIR` is the top of a git repo, `km init` first checks that no change is staged. If one is,
  `km init` exits non-zero, names the staged changes as the reason, and writes nothing. Commit
  or unstage them, then run `km init` again. Else `km init` writes `.km` and makes one commit,
  `km init: add .km`, whose tree is the last commit's tree with `.km` added. km builds it with
  git's plumbing in an index of its own, so no hook runs and no other file reaches the commit.
  km moves the branch to it only if no other commit came in between, then adds `.km` to the
  index. A modified or untracked file stays as it was.
- If the last commit already holds `.km` and only the file is gone, `km init` writes `.km` again
  and makes no commit.
- If a step fails before the branch moves (for example git has no identity, or another commit
  came in between), or you press Ctrl+C then, `km init` removes `.km` and exits non-zero with
  git's error text. The repo is as it was, and the next run starts from the same state. If km
  cannot remove `.km`, its error names it: remove it before the next run, else that run finds
  `.km` and makes no commit.
- After the branch moved, `km init` keeps `.km` and the commit, also on Ctrl+C. If git then
  fails to add `.km` to the index, the error says to run `git reset -- .km`. If km cannot tell
  whether the branch moved, it keeps `.km`, exits non-zero, and says how to check.
- If `DIR` is not the top of a git repo (no repo, a subdirectory of a larger repo, or no `git` on
  the `PATH`), `km init` writes `.km`, makes no commit in any repo, prints that it made no
  commit and why, and exits 0. If a larger repo tracks `DIR`, commit `.km` there yourself.
- If git fails to say whether `DIR` is the top of a repo (for example "detected dubious
  ownership"), `km init` writes nothing and exits non-zero with git's error text. Fix git, then
  run `km init` again.

If `km init` is killed (SIGKILL, power loss) after it wrote `.km` and before the branch moves,
the next run finds `.km` and does nothing. Ctrl+C before the branch moves, and every failed step
before it, still remove what `km init` made. If `km init` is killed after the branch moves and
before git adds `.km` to the index, `git status` shows `.km` as deleted and untracked: run
`git reset -- .km` in `DIR`. A Ctrl+C there waits until git has added `.km` to the index.

`km new <kind> <slug>` writes `manifests/<slug>.yaml` (the project's `directories.manifests`)
from the template of that kind for the project's `schema:`. A nested slug such as `a/b` creates
`manifests/a/`:

- `login`: a `login:` whose `password` is `{ $ref: "#/secrets/password" }`, with `url` and
  `command` commented out, the `password` secret, and one rotation group named `<slug>` with the
  `interactive` producer. It fails `km validate` until you give exactly one of `url` and
  `command`.
- `vendor`: a commented `# login: { $ref: "<login manifest>.yaml#/login" }` line (uncomment it
  and name the login's manifest), one `api_key` secret, and one rotation group named `<slug>`
  with the `interactive` producer. It passes `km validate` as written.

`km new` refuses a text that is not a slug, a path outside the project (also through a symlink)
and an existing file, and then writes nothing. The templates live inside km, one set per schema
number (`km/templates/<schema>/`).

#### GitHub

With the [GitHub CLI](https://cli.github.com/), in `DIR`, steps 2 to 4 of the next steps
above are one command:

```sh
gh repo create <name> --private --source . --push
```

On the web: open **New repository**, give the name, choose **Private**, and add no README, no
`.gitignore` and no license. Then, in `DIR`:

```sh
git remote add origin <url>
git push -u origin main
```

## Projects

A "project" is any directory containing a `config.yaml`. The directory
and everything under it belong to that project.

A manifest is `manifests/<slug>.yaml` (default subdir: `manifests/`), at
any depth. Its **slug** is its path under `manifests/` without `.yaml`:
`manifests/apple-user.yaml` is `apple-user`, and
`manifests/infisical/local.yaml` is `infisical/local`. Every command
names a manifest by its slug: `km rotate <slug>`, `km publish --only
<slug>`, `km login <slug>`, `km mfa <slug>`, `km key <slug>`, `km exec <slug>` and a target's
`manifests:` list. A slug's
segments are separated by `/`; a slug with an empty segment, a segment
that starts with `.` (so also `..`), or a `\` names no manifest, so a
file below a dot directory is not a manifest. To start a manifest from
km's template, run `km new` (see [New projects](#new-projects)).

`config.yaml` is per-project. Its first key is the required `schema:`,
the number of the layout of `config.yaml`, every manifest and every
mapping file of the project. The schema belongs to km; this km supports `schema: 2`. Every
command exits 2 on a missing or unsupported number and names the
numbers km supports. It carries two axes: **environments**
(the application's deployment environments, declared once) and
**targets** (named mappings of the manifests the target publishes, by
slug, and an ordered list of destinations, each naming a publisher, its
configuration and the environments it accepts):

```yaml
# Required: the layout of this file, every manifest and every mapping file
# (km supports 2).
schema: 2

# Project-relative directories — defaults applied when omitted.
directories:
  manifests: manifests
  producers: producers
  publishers: publishers
  runbooks: runbooks
  templates: templates # ${var} templates consumed by template_file live here

environments: [dev, test]

# How long `km key` and the menus' `k` wait for an approved request (see Security key).
key:
  timeout_seconds: 120

targets:
  local:
    manifests: [infisical/local, jwt, postgresql, synapse]
    destinations:
      - publisher: template_file
        envs: [dev]
        root: $HOME/secrets # rendered files land here, outside every repo
        mapping: mappings/template_file.yaml # where each secret goes
      - publisher: infisical
        host: http://localhost:8888
        envs: [dev, test]
        admin_email: admin@example.com # ensure: bootstrap an empty instance
        org_name: Example Org
        project_name: example-app # ensure: create the project
        credentials: manifests/infisical/local.yaml#/secrets # ensure records here
        mapping: mappings/infisical.yaml
      - publisher: postgresql
        envs: [dev]
        mapping: mappings/postgresql.yaml
        dev: { host: localhost, port: 5432, database: postgres, user: postgres, password: postgres }
      - publisher: yaml_file # after template_file, which renders its files
        envs: [dev]
        files:
          homeserver: $HOME/secrets/synapse/homeserver.{env}.yaml
          appservice: $HOME/secrets/synapse/app-bot.{env}.yaml
        mapping: mappings/yaml_file.yaml
        apply: [docker, compose, -f, $HOME/stack/docker-compose.yml, restart, synapse]
  staging:
    manifests: [jwt, postgresql, synapse] # the same manifests, no copies
    destinations:
      - publisher: template_file # remote: written through the transport, nothing locally
        envs: [dev]
        transport: [ssh, deploy@staging.example.com]
        remote_dir: /home/deploy/secrets
        mapping: mappings/template_file.yaml # shared with local
        apply: [ssh, deploy@staging.example.com, systemctl, --user, restart, app-stack]
      # Producer configuration, not a destination (most producers need none).
      - producer: aws_iam
        aws_profile: example-admin
      # The cloudflare producer's admin token: an account-owned token with
      # Account API Tokens Write, and Zone Read for a `zone` policy's zones.
      - producer: cloudflare
        account_id: c10318540b7aba8e13f5836e5390862c
        api_token: { $ref: 'manifests/cloudflare-admin.yaml#/secrets/api_token' }
```

A target publishes and validates only the manifests its `manifests:`
lists, so a key one target needs (a CI App key) never lands on another.
The list is required and non-empty, and a slug that names no manifest
is a load error listing the slugs. A manifest is never copied per
target: targets that share manifests list the same slugs, and what
differs per instance lives in a manifest of its own (see
[Instance credentials](#instance-credentials)).

`key:` is optional. Its one key, `timeout_seconds`, a positive integer,
is how many seconds `km key`, and `k` in the `km login` and `km rotate`
menus, wait for a request that the operator approves. km has no built-in
value: `km key` and `k` fail without it, unless `km key --timeout
SECONDS` gives one for the run. No other command reads it.
`km init` writes `timeout_seconds: 120`.

Leave out a key to take its default. A present null fails the load with
exit 2: a key with nothing under it, such as `directories:` with every
line commented out, or a `~` value. This holds for `directories:`, the
five `directories.<key>` that km knows (`manifests`, `producers`,
`publishers`, `runbooks` and `templates`), `environments:`, `targets:`,
`key:` and `projects:`. The rule does not cover a key that km does not
know, under `directories:` or at the top level.

Every destination carries its whole configuration: there are no shared
defaults to inherit. Destinations run in the order listed (the files
that let a store start come before the store). Each publisher maps an
environment to its store's notion of one (an Infisical environment slug,
`{env}` in a rendered file name).

### Mapping files

A manifest says what a secret is, never where it goes. Every
`publisher:` destination requires `mapping:`, the project-relative path
of a **mapping file**, `mappings/<publisher>.yaml`. The file maps a
manifest slug to that publisher's section: where inside the store each
secret goes, per environment. Each section is read by its publisher
(see [Manifest schema](#manifest-schema) for the common shapes):

```yaml
# mappings/infisical.yaml
jwt:
  dev: { private_key_dev: /jwt/account/private_key }
  test: { private_key_test: /jwt/account/private_key }
google:
  dev: { client_id: /oauth_client/google/client_id }
```

A destination applies only the entries whose slug its target's
`manifests:` lists, so targets whose instances serve the same
application name the same file (`local` and `staging` above share
`mappings/template_file.yaml`). km loads a mapping file as it loads a
manifest: `$VAR` expands, and a `$ref` inside the file works, but a file
that is one whole `$ref` does not. `mapping:` itself is a plain path, not
a `$ref`. A destination whose `mapping:` is missing, names a missing
file, names a file that is not a mapping of slug to section, or has a
null entry for a listed slug fails like a target with an unresolved
`$ref`. In `km validate <target>`, an entry whose slug names no manifest
is an error, and so is an entry for a manifest that the target lists and
that has no `secrets:`. A
manifest that still has a `publishers:` key fails to load, naming
`mappings/<publisher>.yaml`.

A publisher gets the manifest's slug. `km publish` names each manifest
by its slug, and `km validate` puts the location in front of each
publisher message: `<mapping file>: <slug>: <message>`, for example
`mappings/infisical.yaml: jwt: …`.

`directories:` has no `files` key: km writes nothing rendered into the
project. Each `template_file` destination names where its outputs go
(`root:`, or `transport:` and `remote_dir:`), and a destination without
one is a load error (exit 2); a config that still sets
`directories.files` (or the retired `directories.accounts`) fails to
load naming it.

The old top-level `publishers:` and `producers:` sections are a load
error naming the new keys, and so is a target that is still a bare list
of destinations (the message names the `{manifests, destinations}`
shape; its `producer:` entries move into `destinations` unchanged). See
`config.example.yaml` for the full
annotated shape. String values support `$VAR` / `${VAR}` env-var
expansion (an undefined variable is an error, not a silent empty
string). Any value except `schema:` and `projects:` may be a `$ref`
(see [References](#references)); km follows it after the expansion. The
optional `projects:` maps an `https://` URL prefix to a local checkout of
another credentials project, so a `$ref` can read that project's files
(see [References](#references)); the checkout must hold `.km`. km expands its `$VAR` only when a
reference uses the entry. Each
target expands and follows its references on its own: a target that
references an unset variable, or a `$ref` km cannot read, fails, naming
it, only when a command names that target, so `km publish local` needs
none of the variables and files another target uses.

A `producer:` entry is not part of its target's read: km reads it when
its producer loads: in `km rotate`, in `km publish` when it mints a
missing secret, and in `km validate` when it calls a producer's `check`
(only for a producer that overrides `check`). A producer gets the first
entry that names it across all targets, with `$VAR` expanded, each
`$ref` followed and `./` paths resolved. So an unset variable, or a `$ref` into a project km cannot
read, in a producer entry written in `config.yaml` fails only that
producer's load, with the `$ref` error of [References](#references); the
rest of `km publish` and `km validate` of its target still run. This
holds for the entry's keys other than `producer:`. km reads the
`producer:` value with its target, to name the entry, so a problem there
leaves the whole target out. It also does not hold for an entry that km
reaches through a `$ref` (for example `destinations: {$ref: …}`): km
reads that entry with its target.
`km validate <target>` prints a `warn:` line for a `$ref` of a producer
entry into a project km cannot read, and reports every other `$ref`
problem and an unset variable of the entry as an error.

### Instance credentials

A few secrets exist per secret-manager instance and can never be shared
(an Infisical project id, the token the services read with, km's own
publishing token). km keeps no separate file for them (F-177 D13): they
live in the credentials repo like every other secret, under the node
that the infisical destination's required `credentials:` names, a
`<file>#<JSON pointer>` relative to `config.yaml` (F-177 D15). The
usual node is the `secrets:` of a manifest of the instance's own, which
the target lists, so a template renders the values:

```yaml
# manifests/infisical/local.yaml
service: infisical
secrets:
  project_id: dd26…
  services_token: eyJ…
  # ... and what else ensure and the rotate commands record

# mappings/template_file.yaml
infisical/local:
  - template: client.env.tmpl
    output: client.{env}.env
    envs:
      dev: { project_id: INFISICAL_PROJECT_ID, services_token: INFISICAL_TOKEN }
```

Nobody writes these values by hand: the infisical publisher's `ensure`
writes them. On an instance with no admin it bootstraps one
(`admin_email`, `org_name`, a minted password) and records
`admin_password`, `admin_token` (the bootstrap identity, which creates
projects and identities) and `org_id`. With no `project_id` it creates
the project (`project_name`) and records `project_id`, then the `km`
identity (project `admin`; its token is `token`) and the `services`
identity (project `viewer`; its token is `services_token`), both with
Token Auth. Each value is written under the node the moment the
instance issues it. A node that already holds the project id and every
token makes ensure create nothing and leaves the file byte-identical.
An instance that already has an admin while the node holds no
`admin_token` cannot be ensured: km holds no credential for it, and
publish fails naming the target and the node.

After each ensure, publish reads the run's manifests again. A value
that ensure recorded is published, in the same run, to each destination
listed before the infisical one (the rendered client file comes before
the store it reads from). km writes every key under the node, and a
write never follows a `$ref`, so `km validate` reports a `$ref`, or a
plain key that km reads as another type, at or above a key under the
node (F-177 D3). Each infisical destination names
its own node, so one target may publish to two instances.

The target values file (`targets/<target>.yaml`) and the infisical
destination's `values:` are retired. km never reads a `targets/` file;
`directories.targets` and `values:` in `config.yaml` fail the load, and a
leftover `targets/` directory fails `km validate`, each naming
`credentials:`.

## Manifest schema

Two shapes. Most files use the **rotation-bearing** shape — every
group declares a `producer:` that mints (or no-ops on, or paste-back-
collects) its values. A **login-only** manifest holds one login (a
console or vendor account the operator signs into) and nothing a
target publishes.

### Rotation-bearing shape

```yaml
# Optional human-facing label.
service: google

# Optional: the login used to rotate this credential (see Logins below).
# Exactly one of url and command, and some of id, password and mfa; or a
# `$ref` to another manifest's login.
login: { $ref: 'google-user.yaml#/login' }

# Optional: anything else about the account (backup codes, SSO
# settings, hints). km never reads it.
notes:
  project_id: example-org

# Required: actual secret values. Producers write fresh values here on
# rotation; `km publish <target>` writes them into each destination.
secrets:
  client_id: '…'
  client_secret: '…'

# Required: rotation metadata.
rotation:
  runbook: runbooks/rotate-vendor-api-key.md#google
  groups:
    google:
      max_age_days: 365 # required positive int; max_age_days: 0 + producer: static = never auto-rotate
      last_rotated: null
      producer: interactive
      secrets:
        - name: client_id # required; matches a key in `secrets:`
        - name: client_secret
          format: opaque # optional; producers consume it as needed
          multiline: true # optional; interactive producer reads lines until "."
```

A manifest has no `publishers:` key: where each secret goes is in the
[mapping files](#mapping-files). Each section of a mapping file is
interpreted by its publisher (the publisher table below lists every
built-in). The most common:

- `infisical`: env-parent. Each top-level key is an env slug; the
  value maps local secret names to Infisical paths. Glob keys
  (containing `*`) match against `secrets:` names, with the value
  treated as a folder prefix:
  `"pub_*": /jwt/account/` → `/jwt/account/<matched_name>`.
- `template_file`: renders `${var}` templates to disk. The section
  is a list of `{template, output, envs}` specs (see the
  template_file source for the spec shape). `output` is relative
  to the destination's `root`.
- `yaml_file`: env-parent. Each value is `<key>:<query>`, a file key
  of the destination's `files:` and an RFC 9535 JSONPath query that
  selects exactly one existing scalar node:
  `db_password: homeserver:$.database.args.password`.

`last_rotated` is a scalar — a date, an ISO date string, or `null`
(never rotated).

A producer that needs per-manifest parameters reads them from its
rotation group, beside `producer:` (`aws-iam`'s `iam_user`, `cloudflare`'s
`token:`). If the producer overrides `group_problems` (today only
`cloudflare` does), `km validate`'s schema gate checks them through it,
with no network call. A `cloudflare` group declares its
token: the name (at most 120 characters), then each policy's `kind`
(`account` or `zone`), `permissions` (named exactly as Cloudflare's
`permission_groups` call names them) and, for a `zone` policy only,
`zones` (zone names). An `account` policy's resource is the producer
entry's `account_id`.

```yaml
rotation:
  groups:
    cloudflare-ioc-token:
      max_age_days: 365
      producer: cloudflare
      token:
        name: Roost IoC Token
        policies:
          - kind: account
            permissions: [Cloudflare Tunnel Read, Cloudflare Tunnel Write, Email Sending Write]
          - kind: zone
            permissions: [DNS Read, DNS Write, Cache Settings Read, Cache Settings Write, Zone WAF Read, Zone WAF Write]
            zones: [roost.cc]
      secrets:
        - name: api_token
```

### Login-only shape

```yaml
# manifests/aws-root.yaml
service: aws
login:
  url: https://signin.aws.amazon.com/console
  id: robert@example.com
  password: { $ref: '#/secrets/password' }
  mfa: '<base32 TOTP secret>'
notes:
  backup_codes: ['…']
secrets:
  password: '…'
rotation:
  runbook: runbooks/rotate-file-credential.md#aws-root
  groups:
    password:
      max_age_days: 0
      producer: static
      secrets:
        - name: password
```

No target lists it and no mapping file names it; `km rotate` writes only
the manifest. Without `secrets:` it may omit `rotation:` too, and
`km rotate` then rejects it with a "no rotation block" message.

### Logins

A login lives in one manifest (F-56 D2). `login:` is a mapping of
exactly one of `url` (the well-known login URL, a string) and `command`
(the program `km login` starts and its arguments, a non-empty list of
strings), and some of `id` (the username), `password` and `mfa` (a
base32 TOTP secret), each a string, and `passkey` (the security key's
passkey that `km key` or `km login`'s `k` writes, see
[Security key](#security-key)). A null value counts as absent.
`login:` itself and each of its values, or an item of `command`, may be
a `$ref` (see References below):

```yaml
# manifests/s3.yaml: the console login from the access key
login:
  url: http://localhost:9001
  id: { $ref: '#/secrets/access_key_id' }
  password: { $ref: '#/secrets/secret_access_key' }

# manifests/apple-api.yaml: the login used to rotate the API key
login: { $ref: 'apple-user.yaml#/login' }

# manifests/aws-sso.yaml: `km login aws-sso` runs `aws sso login` and
# copies the credentials of `aws-user` (which has the console `url`)
login:
  command: [aws, sso, login, --profile, roost]
  id: { $ref: 'aws-user.yaml#/login/id' }
  password: { $ref: 'aws-user.yaml#/login/password' }
  mfa: { $ref: 'aws-user.yaml#/login/mfa' }
```

With `url`, `km login` opens the page in the browser. With `command`,
it starts the program as a child process and shows the menu at once,
without waiting for the program. The program runs in its own session
on a pseudo-terminal: the pseudo-terminal is its stdin, stdout, stderr
and controlling terminal, so it writes as it would to a terminal
(colours included), and a prompt through `/dev/tty` reads from it too.
Every key goes to the menu until the operator presses `i` (listed as
`i  type to the command` while the program runs). After `i`, km passes
each key to the program, Ctrl-C and Ctrl-D included, up to and
including Enter; then the menu takes keys again. The pseudo-terminal
echoes the keys in the program's output, and hides them when the
program turns echo off (a password prompt); it turns Ctrl-C into
SIGINT and Ctrl-D into end-of-file for the program. A status line says
when the typing starts (`typing to aws; Enter ends`) and ends. When
the program exits, the typing ends and `i` does nothing; with the
scroll region below, km redraws the menu without the `i` line. The
program leads its session, so when it exits, the kernel sends SIGHUP to
the programs it started in the background, unless they ignore SIGHUP
or left its process group. When stderr is a terminal with at least the menu
lines plus 4 rows, the menu lines and one status line hold the bottom
rows. A scroll region over the rows above (the `ESC [ top ; bottom r`
sequence of VT100 and xterm terminals, tmux included) holds the
program's output: km writes it there unchanged, and the
pseudo-terminal has the region's size. Each status line (a field
copied, the MFA wait, an error, the program's exit code such as
`aws exited with code 0`, each line of a `k` exchange) replaces the one before it, under the menu.
If the program exits during a `k` exchange, km keeps the exchange's
question on the status line; after the exchange, one status line says
its result and the exit, such as
`site: no request within 120s; aws exited with code 0`. In plain mode,
km prints the exit line at once.
After a resize of the terminal, km sets the region again, redraws the
menu and resizes the pseudo-terminal. When the menu ends, km resets the
region and erases the menu rows; the output stays on screen. Otherwise
(stderr is not a terminal, or the terminal is too small) km copies the
output to its stdout unchanged, mixed with the menu lines, and prints
each status line on stderr. Known limits of the scroll region: a
program that moves the cursor itself (a progress bar, a clear screen)
can draw outside the region; after a resize, rows of the old menu can
stay in the output area; outside tmux, lines that scroll off the region
may not reach the terminal's scrollback; and the `warn: cannot start`
line lands in the output area. When the program exits, the menu stays
open. When the operator leaves the menu while the program
runs, km stops it (SIGTERM, then SIGKILL after 2 seconds). If the
program cannot start (for example, it is not installed), km prints one
`warn: cannot start <program>: …` line and still shows the menu.
`--no-open` skips both. A login with `command` or `passkey` may have
none of `id`, `password` and `mfa`: `km login` then shows a menu with no
copy keys, and starts the program if the login has a `command` and
`--no-open` is not set. Without a `passkey`, km rejects a
`url` login with nothing to copy, and so does `km login --no-open` for a
`command` login (``no non-empty string `login.id`, `login.password` or
`login.mfa`, and no `login.passkey` ``).
The `interactive` producer shows the menu only for a login with `url`,
so a rotation never starts a command. Its menu offers `k` only for a
login with a `passkey`, and there `k` only signs in: km refuses a
register before it asks (`<slug>: refused before asking: the rotation
menu does not register a passkey`), so a rotation never writes a passkey.

A manifest's **effective login** is its `login:` with every `$ref`
followed, each hop against its own file, so `apple-api`'s password is
the secret that `apple-user`'s login names. A value that is null (a
secret before its first rotation) is left out. The login's password is
only what `password` states: a login without it has no password, and
`km login` then offers the id and the TOTP only. `km login`, `km mfa`
and the `interactive` producer read the effective login. `km rotate`
fails a group whose producer would remove a secret that a `$ref` in the
manifest's own `login:` names, and the error names that reference.

Every other field goes in `notes:`, an optional mapping (`notes: {}`
is allowed) that km never reads.

`km validate`, `km login`, `km mfa`, `km key` and `km rotate` report,
naming the manifest and never a value: a `login:` key other than `url`,
`command`, `id`, `password`, `mfa` and `passkey`; a value that is not a
string or null (naming the `$ref` it was read through); a `passkey`
that is not a mapping, or that misses one of its four keys, has another
key, or has a value that is not a non-empty string (naming keys only,
and the `$ref` it was read through); a `command` that is not a non-empty
list of strings or null (`` `login.command` must be a non-empty list of
strings ``, naming the `$ref` it was read through); a login with
neither or both of `url` and `command` (`` `login:` needs exactly one
of `url` and `command` ``); `login: {}`; a `login:` that is not a
mapping; a `$ref` that does not resolve; a non-mapping `notes:`; and
each retired form, with its replacement:

| Retired                      | Replacement                                 |
| ---------------------------- | ------------------------------------------- |
| `login: {from: <slug>}`      | `login: { $ref: '<slug>.yaml#/login' }`     |
| `login.id_secret: <name>`    | `login.id: { $ref: '#/secrets/<name>' }`    |
| `login.password_secret: <n>` | `login.password: { $ref: '#/secrets/<n>' }` |
| `account:`                   | `login:` (other fields go in `notes:`)      |

km no longer reads `secrets.password` as the login's password, and it
reports nothing for it: such a login has no password until it states
`password: { $ref: '#/secrets/password' }`. A leftover `accounts/`
directory fails `km validate`, and `directories.accounts` in
`config.yaml` fails the load: both are retired.

### Security key

`km key <slug>` makes km a USB security key for one request, then km
exits (S-1146). It creates a virtual FIDO2 device named `km security
key` through Linux's `/dev/uhid`, so a browser lists it like a plugged-in
hardware key (in Chrome: "Use a phone, tablet, or security key"). km
answers that one register or sign-in request with the passkey in the
manifest's `login.passkey`, then removes the device. km has no daemon
mode: a key that stays plugged in could be asked by any page.

The flow:

1. The site asks for a security key.
2. The operator runs `km key <slug>`, or presses `k` in `km login <slug>`'s menu.
3. km asks one line: the site that asks (the request's `rp.id` or
   `rpId`), what the request does, and `approve? [space/y]`. For example
   `www.npmjs.com: sign in with the stored passkey; approve? [space/y]`,
   `example.com: register a new passkey; approve? [space/y]` or
   `example.com: register a new passkey, replacing the stored passkey for other.com; approve? [space/y]`.
   km asks about a sign-in only when the stored passkey is for that site.
4. Space or `y` approves. Any other key, Ctrl-C or Ctrl-D denies. A key
   typed before the question does not answer it.
5. The browser continues, and km prints one result line, for example
   `npm: signed in to www.npmjs.com`. `km key` then exits: 0 when it
   registered or signed, 1 otherwise. The menu shows itself again.

A register makes a new P-256 (ES256) key pair, writes it to the
manifest's `login.passkey`, and only then answers the site, with
attestation `none`. It replaces a passkey that is there and names the
site of the one it replaced. A login read through a `$ref` (for example
`login: { $ref: 'other.yaml#/login' }`) cannot be written, so km denies
the register before it asks. A sign-in signs with the stored key when
the site is the stored `rp_id` and the site asks for the stored
credential or for any (a discoverable sign-in, which also returns the
user handle); any other sign-in gets "no credentials" without a
question. The signature counter is always 0, so a sign-in never writes
to the manifest. km offers no PIN and no user verification: a site that
requires one is refused, and km says so.

km reports that it keeps no discoverable passkeys (the getInfo option
`rk: false`), though it still answers a sign-in that names no
credential. For a site that prefers a discoverable passkey, Chrome asks
a key that reports one for it and then requires user verification,
which km does not offer. With `rk: false`, Chrome sends km an ordinary
register instead. In Chrome, km still cannot serve a site that requires
a discoverable passkey or user verification, or a sign-in without a
username. For those, Chrome sends a touch check: a register for the
site `.dummy` that only collects a touch. km answers it at once without
a question, stores nothing, prints that it was a touch check, and
exits 1. Chrome then says that the device cannot be used with the site.

km waits for an approved request for `key.timeout_seconds` (see
[Projects](#projects)) from when it creates the device, or for
`--timeout SECONDS`. Then it answers a request that waits for approval
with a timeout error, and exits 1. A browser that cancels the request
while km waits gets the cancel answer, and km exits 1.

The passkey sits beside the login's other fields, each value a string:

```yaml
login:
  url: https://www.npmjs.com/login
  id: operator
  password: { $ref: '#/secrets/password' }
  passkey:
    rp_id: www.npmjs.com
    credential_id: 3q2-7w… # base64url without padding
    user_handle: dXNlci0x… # base64url without padding
    private_key: '<the PKCS#8 PEM text of a P-256 private key>'
```

The private key is as safe as the `password` and the `mfa` seed next to
it: encrypted by git-crypt in the remote, plain text in an unlocked
checkout. The browser still binds the passkey to its site, so it still
resists phishing, but unlike a hardware key's it is a secret that can be
copied. Only a hardware key resists a compromise of the operator's user
account.

`/dev/uhid` belongs to root until a udev rule gives the logged-in user
access, and udev applies the rule only after the `uhid` module loads.
systemd already gives the user the device's `hidraw` node, so the
browser can open it. Set it up once, in this order; the last command
prints a line with your user name:

```sh
echo 'KERNEL=="uhid", SUBSYSTEM=="misc", TAG+="uaccess"' | sudo tee /etc/udev/rules.d/70-km-uhid.rules
sudo udevadm control --reload
sudo modprobe uhid
echo uhid | sudo tee /etc/modules-load.d/uhid.conf
getfacl -p /dev/uhid | grep "$USER"
```

If km cannot open `/dev/uhid`, `km key` and the menus' `k` fail with
one message that points here. km never asks for sudo. `km key` and `k`
need an interactive terminal and Linux.

### References

A value can name another value with a reference (F-177): a mapping with
the one key `$ref`. Its value is an RFC 3986 URI reference with an RFC
6901 JSON Pointer as its fragment.

```yaml
# manifests/s3.yaml
login:
  url: https://console.aws.amazon.com
  id: { $ref: '#/secrets/access_key_id' }
  password: { $ref: '#/secrets/secret_access_key' }
console: { $ref: 'aws-root.yaml#/login' }
backup: { $ref: '../shared/codes.yaml#/aws/0' }
```

- A relative reference resolves against the file it is written in.
  `#/secrets/x` names a node of the same file; a reference without a
  fragment names the whole file.
- The pointer names any node. In a key, `~1` stands for `/` and `~0`
  for `~`; other characters are percent-encoded as in any URI.
- Any value of `config.yaml` or of a manifest may be a `$ref`, and
  every reader of those files gets plain data: publishers and producers
  never see a `$ref`. These places are refused: a mapping key (a `$ref`
  is a value), `schema:` and `projects:` in `config.yaml` (km reads them
  before it follows anything; the load fails), and a secret of a rotation group
  (`km rotate` writes it).
- km follows a `$ref` wherever it meets one: at the node a pointer
  names, inside that node, and at any step of the path. Each hop
  resolves against its own file, and km reads the values as written:
  km expands `$VAR` in a file's own values first (in `config.yaml`, and
  in a manifest outside `secrets:`, `login:` and `notes:`), and never in
  a value read through a `$ref`.
- A reference names a file in the project directory, or (below) a file
  of another project: no scheme other than `file:` and `https:`, no host
  for `file:`, no query for `https:`, and no path outside the project.
- An absolute `https://` URL names a file of another credentials project
  (F-180). The URL is a name: km never fetches or clones it. The
  `projects:` map of the referring project's `config.yaml` maps a URL
  prefix to a local, unlocked checkout of that project:

  ```yaml
  # config.yaml
  projects:
    https://github.com/roost-cc/credentials/: $ROOST_DIR/credentials
  # manifests/cloudflare-workers.yaml
  login: { $ref: 'https://github.com/roost-cc/credentials/manifests/cloudflare-user.yaml#/login' }
  ```

  Each key is an absolute `https://` URL that ends in `/` and has no
  query or fragment; each value is a directory. The longest key that the
  URL starts with wins, and the rest of the URL's path, percent-decoded,
  is the file's path inside that checkout (never outside it). A URL that
  no key matches is an error that says to add a `projects:` entry. km
  expands `$VAR` in the directory when a reference uses the entry, so an
  unset variable fails only the references through that entry; a
  relative directory resolves against the project directory. A checkout
  that exists and holds no `.km` is not a project: a reference into it
  fails with an error that names the directory and `km init <dir>`. km reads
  the other project's `config.yaml` first and stops when its `schema:`
  is one km does not support. Each hop resolves against its own file and
  its own project's `projects:`, and each project opens once per run. km
  never writes to a file of another project. `projects:` itself may not
  be a `$ref`, and errors name a file of another project by its URL.

  When km cannot read a file of another project, a command that needs
  it stops with one error that names the reference, the URL prefix and
  the fix. The cases are: the checkout directory is missing, km cannot
  open its `config.yaml` or the file (it is missing or not readable),
  the `projects:` entry names an unset variable, or the file is still
  git-crypt ciphertext. km treats a file whose first 10 bytes
  are `\0GITCRYPT\0` (git-crypt's header) as ciphertext, in every
  project, and never reports it as a YAML error. In `km validate`, such
  a `$ref` in a manifest is a `warn:` line and does not fail the check:
  km checks the rest of the manifest as if that node were absent. A
  target in `config.yaml` with such a `$ref` stays unresolved, and
  `km validate` of that target fails.

- km writes a file as written and never through a reference. When a
  `$ref` is at or above a node that km would change, km writes nothing
  and the error names the reference.

- km never changes a key that is already in a file. When a key at or
  above a node that km would change is plain and km reads it as another
  type (for example `on:`, which km reads as `true`), km writes nothing,
  and the error names the key and says to quote it.

km stops with an error that names the reference, and never prints a
value read through one, for: a cycle (the message lists the chain of
references), a file it cannot read, a path that names no node, a `$ref`
beside another key, a `$ref` whose value is not a string, and a
reference outside the project. `km validate <target>` reports, as
errors naming the file and pointer, every `$ref` of the target's
manifests that does not resolve and each refused place. When the
target's own `$ref`s in `config.yaml` do not resolve, it reports each of
them and the reason the target failed, and reads none of the target's
mapping files. When they resolve and the target fails on a mapping
file, it reports the reason and each `$ref` of the target's entries in
its mapping files that does not resolve. The loader is `km/refs.py`.

## Producers

A producer mints fresh values for one rotation group. The km package
ships these built-ins; a project-local `producers/<name>.py` file
overrides any built-in by name (the loader checks the project's
`producers/` directory first).

| Producer      | Behaviour                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `static`      | No-op — preserves the values currently in `secrets:`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `interactive` | Opens the effective login's `url` and shows the `km login` menu (u/p/t, and k to sign in for a login with a passkey), then prompts for each new value (paste-back); a `multiline: true` secret reads lines until a line holding only `.`. `km rotate <slug> --from-file NAME=PATH` reads secret NAME from a file instead. The clipboard is cleared when km exits.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `ed25519`     | Mints an ed25519 private key (PKCS8 PEM) per entry. Public keys are derived from the private on demand by consumers; historical verification is the publisher's job (e.g. Infisical's per-secret version history).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `uuid`        | Mints a UUIDv4 per entry.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `base64-32`   | Mints 32 random bytes encoded as base64-with-padding per entry.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `passphrase`  | Mints a uniform random string per entry. Each entry's `format:` may be a mapping of `{length, alphabet}`; defaults are length=32, alphabet=alphanumeric. Built-in alphabets: `alphanumeric`, `alpha`, `lower-alphanumeric`, `upper-alphanumeric`, `numeric`, `hex`, `hex-upper`, `urlsafe`, `printable`. Or pass an explicit char-set string of length ≥ 2.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `aws-iam`     | Mints a fresh IAM access-key/secret pair for the group's `iam_user`; with `--revoke-old`, deletes prior keys after the new pair is live.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `sendgrid`    | Mints a new API key with the prior key's scopes; with `--revoke-old`, deletes the prior key.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `twilio`      | Rotates the auth token via Twilio's Secondary → Promote flow.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `cloudflare`  | Creates or replaces an account-owned Cloudflare API token through Cloudflare's API. The group declares its token in `token:` (its name and policies, see [Rotation-bearing shape](#rotation-bearing-shape)), and `km validate` reports a missing or malformed declaration. The group declares one secret, the token. The admin token (the producer entry's `api_token`, an account-owned token with Account API Tokens Write and Zone Read) resolves the declaration's permission and zone names to ids, and an unknown name stops the rotation before km creates anything. If the secret has a current value, a verify call finds the old token. If verify rejects it or it is not `active` (a user token, or a deleted one), a `warn:` line says that km does not delete it. If no reply comes, the rotation stops. The admin token then creates the token from the declaration; with an empty secret, this is the first token. With `--revoke-old` and an old token, deletes the old token; a failed delete is an `error:` line with its id, and the new value is still written. `km validate` compares the token's grants with its declaration: it reads the current token with the admin token and reports each difference (its name, a policy, a `condition`) as a `producer_problems` row; an empty secret is `no token`, and a token verify does not accept as `active` is one row. |

The Producer ABC and contract live in `km.producers.contract`. To add
a producer drop a file at `<project>/producers/<name>.py` containing
exactly one concrete subclass of `Producer`; manifests reference it by
the file's stem (hyphens map to underscores: yaml `aws-iam` →
`aws_iam.py`). Constructors receive their config block (`{}` if
absent) and demarshal it.

## Publishers

A publisher writes secret values to a backing store and reads them
back for `km validate`'s publication check. Its contract, in the order
`km publish` drives it per destination and env: `ensure` (create the
destination's structure if missing; idempotent), `publish` (write the
values, unconditionally: no compare-before-write), `apply` (restart or
reload what reads the destination; default nothing). `collect` reads
back for validate. km ships:

| Publisher           | `ensure` creates                                                      | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `infisical`         | instance admin, project, environments, identities and tokens, folders | Drives Infisical via HTTP. Per-env client lifecycle owned by the publisher; `pub_*` glob mappings expand to per-secret paths.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `template_file`     | the output directories under `root`                                   | Renders `${var}` templates to `<root>/<output>` (`root` is required: absolute after `$VAR` expansion, or `./`-relative to the config dir; km supplies no default). Section is a list of `{template, output, envs}` specs. Drift is whole-file; deletions are no-ops (rendering replaces). `transport` + `remote_dir` instead of `root` make it remote, and `apply` runs a command once per env after its files are written (below).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `yaml_file`         | nothing                                                               | Sets secrets in place in existing yaml files the destination names (`files: {<key>: <path>}`, `{env}` substituted; absolute or `./`-relative). The env-keyed section maps `<local_name>: <key>:<query>`, split at the first `:`, where `<query>` is an RFC 9535 JSONPath query that must select exactly one existing scalar (a filter picks a list entry by content: `homeserver:$.listeners[?@.type=='http'].port`). Comments, quoting and indentation are kept. An env's update is all or nothing: every manifest's addresses are checked first (in a dry run too, and two addresses may not select one node), then every file is written under a lock on its directory, the originals put back if one write fails. If putting one back fails too, those files keep the new values and the others the old, and the error names them. Optional `apply` runs once per env after the writes. Validate reads each node back; a file or node that is absent is `missing`. A destination writes only the addresses whose key its `files` name: a key another target's `yaml_file` destination names is left to it, and a key no destination names is an error. |
| `postgresql`        | missing roles (`CREATE ROLE … LOGIN`)                                 | Sets role passwords with `ALTER USER`; validate test-authenticates as the role. An env connects with `user`/`password`, or with `login_file`: a yaml file of `user:` and `password:` read at connect time, so the admin login stays outside the project.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `cloudflare_worker` | nothing                                                               | Sets Worker secrets through Cloudflare's API. The destination gives `account_id` and `api_token`, the token as a string, usually a `$ref` to a manifest's secret: `api_token: { $ref: "manifests/cloudflare-workers.yaml#/secrets/api_token" }` (the manifest need not be in the target's `manifests:`). The retired `<manifest>:<secret>` string fails the config load and names the `$ref` form. The env-keyed section maps `<local_name>: <worker>/<VARIABLE>`. Validate checks that each mapped variable is on the Worker, not its value (Cloudflare never returns values); a Worker secret no manifest maps for the env is `store_only`. Publish never deletes a secret.                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

A remote `template_file` destination (`transport:`, `remote_dir:`)
writes each file straight to `<remote_dir>/<output>` by running a shell
command through the transport, the bytes on stdin: it is staged beside
the target's file, then moved over it, so a failure leaves the live file
as it was. Nothing is written locally, and `root:` is not allowed. The
transport is any command that runs its one argument as a shell command
on the target: `[ssh, <host>]`, or `[sh, -c]` locally.
`km validate <target>` hashes the remote file through the same
transport (no secret travels back).

Project-local publishers live at `<project>/publishers/<name>.py`.
The Publisher ABC lives in `km.publishers`.

## Publishing

`km publish <target> [<env>…] (--all | --only <sel>…) [--execute]`
writes the selected manifest secrets to every destination of `<target>`
that publishes them, for the given environments (default: every
environment the target accepts). It is a dry run unless `--execute` is
given. Exactly one of `--all` (every secret of every manifest the
target lists) and `--only` is required, so writing everything is always
said out loud. `--only` repeats; `<sel>` is a manifest slug (`synapse`,
`apple-api`: the whole manifest) or `<slug>:<name>`, where `<name>` is
one of the manifest's rotation groups, else one of its secrets. An
unknown slug or name is a usage error listing the manifest's groups and
secrets, and a slug the target does not list is a usage error saying
the target does not publish it. In order:

1. Every manifest the target lists is loaded. A manifest that km
   cannot read, that fails to parse, that uses an undefined env var
   outside `secrets:`, `login:` and `notes:`, that has a `publishers:`
   key, whose `secrets:` is not a mapping, or that has a secret that is
   not a scalar (a mapping, a list or a date) stops the run; a manifest the
   target does not list is never read.
2. Among the selected secrets, an empty generated secret (`passphrase`,
   `uuid`, `base64-32`, `ed25519` producer) is minted into its manifest.
   An empty `static`, `interactive` or vendor secret fails the publish
   naming manifest and secret, before anything is written: only a human
   or the vendor can produce it. Unselected secrets are neither minted
   nor checked.
3. Per destination, in the target's order, per env: `ensure`,
   `publish`, `apply`. `infisical` and `postgresql` write
   only the selected addresses; `template_file` re-renders, in full,
   every file that uses a selected secret. `apply` runs only when the
   destination wrote something for that env and no write there failed.
   The dry run lists every address or file it would write and every
   apply it would run.
4. After each `ensure`, the run's manifests are read again. When it
   recorded new values in them (a fresh Infisical's project id and
   services token, under its `credentials:` node), the destinations
   before it that use them (the rendered client file) are published
   again with just those values. An empty secret an `ensure` provides is
   not a step-2 error.

`km rotate <slug>` rotates the due (or `--force`d) groups of
`manifests/<slug>.yaml`; an unknown slug is a usage error listing the
slugs. With no slug it sweeps every manifest under `manifests/`, skipping
`interactive` and `static` groups unless `--force` names one. It
changes the manifest only and calls no publisher; publish the rotated
group afterwards to each target that should get the new values:

```
km rotate synapse --force roost_bot
km publish local dev test --only synapse:roost_bot             # dry run
km publish local dev test --only synapse:roost_bot --execute
```

For an `interactive` group, `km rotate <slug>` prompts for each new
value. A secret entry with `multiline: true`, such as a PEM key, reads
lines until a line that holds only `.`, with the terminal's echo off, so
the pasted lines do not show. km writes a multi-line value to
the manifest as a YAML literal block (`|`). If the value holds a control
character or a line break other than `\n`, km writes it as a
double-quoted string with escapes instead, so it reads back exactly. km
does the same when the lines after the value in the file would change
the block: a comment as indented as the block's text, or, for a value
that ends in more than one `\n`, a blank line.

`--from-file NAME=PATH`, which you can give more than once, reads the new
value of secret `NAME` from file `PATH` instead of the prompt. `NAME`
must be a secret of an `interactive` group of the manifest, declared
once in its rotation groups. km reads the
file as UTF-8 after the login menu, and turns each `\r\n` into `\n`; it
keeps any other `\r`. A `multiline: true` secret takes the file as it
is, with a final newline added if it is missing; another secret takes
the file without its outer whitespace. A file that is no longer a
regular file when km reads it aborts the group. A bad `--from-file`, or
one with no `<slug>`, exits 2 before any manifest write, login menu or
value prompt. km checks the `NAME=PATH` shape, a repeated name, the
file and the `<slug>` before the project question `Continue? [y/N]` of a
project that km found by its search. It checks that `NAME` is a secret
of an `interactive` group after that question, because that check reads
the manifest:

```
km rotate apple-api --force apple --from-file key=~/Downloads/AuthKey_ABC123.p8
```

## Bootstrap chain (empty project → fully populated)

1. `km publish <target> --all` — dry run: lists what would be minted,
   created and written; fails on secrets only a human can provide.
2. `km publish <target> --all --execute` — mints the empty generated
   secrets into the manifests, creates what is missing, writes every
   value.
3. `km validate <target>` — verifies the target is in a valid state.

## Infisical master keys

An Infisical instance has two master keys: `ENCRYPTION_KEY` wraps its
KMS root key, and `AUTH_SECRET` signs every token it issues. Both are
instance credentials. `km infisical rotate-encryption-key <target>` and
`km infisical rotate-auth-secret <target>` rotate one key each, on the
target's one `infisical` destination (a target with two is refused).
Each is a dry run unless `--execute` is given.

The commands need:

- A `credentials:` node that is the `secrets:` of a manifest the target
  lists: the commands record `encryption_key`, `auth_secret`,
  `root_key_label`, `root_key_active` and the new tokens there, and
  publish each key with `km publish --only <slug>:<secret>`. Before any
  change, each command runs the publish dry run of each value it
  publishes, and stops if one fails.
- `admin_email` on the destination, and `admin_password` and `org_id`
  under the node (`ensure` records them when it bootstraps an
  instance). The user must be an instance admin without MFA.
- A destination that renders the server env file from those values,
  with an `apply:` that restarts Infisical with it.

`rotate-encryption-key`, in order:

1. Logs in as the instance admin and prints the active, staged and
   expiring root-key labels.
2. Asks Infisical for a new key (it replaces a staged key that no
   instance started with) and records it under the node.
3. Runs `km publish <target> --only <slug>:<secret> --execute` for the
   key, which renders the server env file and restarts Infisical.
4. Checks that the new key's label is active. The old key becomes
   expiring: an instance can still start with it for
   `KMS_ROOT_KEY_RETENTION_DAYS` (7 days by default).

`rotate-auth-secret`, in order:

1. Logs in and lists the identity of each token km records
   (`admin_token`, `token`, `services_token`), and the live token
   records of each identity. Infisical lists at most 200 records of an
   identity, so with 200 or more the command stops here, before any
   change. Each run adds one record to each identity, so a run at 199
   records leaves 200. Infisical deletes revoked records at each full
   hour: rerun the command after the next full hour.
2. Records a new secret (base64 of 32 bytes), then publishes it as
   above. Every token the instance issued before is then invalid.
3. Logs in again and checks that Infisical signed the new login token
   with the recorded secret, which proves that it runs on that secret;
   if not, it stops. Then it mints a new token for each identity and
   records each one at once, then publishes `services_token` (the
   client env file).
4. Checks that each token km records reads each env of the project,
   then revokes the records that step 1 found live.

After a good run, run `km validate <target>` and commit the
credentials file.

Recovery: when a run stops, it exits 1 and names what is left to do.
A rerun finishes the rotation: it logs in with the password, whichever
secret the instance runs, and it replaces a staged key. When the key
that the stopped run recorded is already active, a rerun of
`rotate-encryption-key` finishes that run (publish, check) and creates
no new key, so the expiring key stays usable. km records the key's label
as `root_key_label` under the node, and the label a run saw active as
`root_key_active`. To go back, restore the credentials file from the
credentials repo's history and
run `km publish <target> --only <slug>:<secret> --execute`. Within the
retention window Infisical starts on the old `ENCRYPTION_KEY`; with the
old `AUTH_SECRET`, the old tokens work again until they are revoked.
Two rotations of one target at once are not handled.

## Validity

`km validate <target> [<env>…]` answers a single question: is the
target in a valid state? Three gates run in order:

1. **Schema** — every manifest the target lists parses, has the
   required keys, references resolve (every `producer:`
   resolves via the loader), every entry of each destination's mapping
   file names a manifest, and each publisher's own `validate()` accepts
   the section of each manifest the target lists.
2. **Freshness** — every rotation group's `last_rotated` is non-null
   and within `max_age_days`.
3. **Publication** — read back through the same destinations
   `km publish` writes through:
   every secret in `secrets:` matches the same value at every address
   it declares, for the given envs (default: every env the target
   accepts), and no destination holds a secret no manifest declares.
   The same gate calls each rotation group's producer's `check`, which
   compares what the vendor holds with what the group declares (F-207
   A8). Each line it returns is a `producer_problems` row. This gate
   does not build a producer whose `check` is not overridden, so it
   does not read that producer's entry. The schema gate still checks
   every producer entry of the target.

The system is valid iff all three pass. Schema errors short-circuit
their file (a malformed manifest can't sensibly be checked for
freshness/publication). Freshness and publication then run on every
file that passed schema.

Output rows fall into five categories:

| Category   | Meaning                                                                                                |
| ---------- | ------------------------------------------------------------------------------------------------------ |
| schema     | Manifest is malformed.                                                                                 |
| stale      | Group's `last_rotated` is null or older than `max_age_days`.                                           |
| missing    | Manifest claims a secret; publisher has no entry at the declared address.                              |
| differs    | Manifest and publisher both have the secret, but the values diverge (typical right after `km rotate`). |
| store_only | The destination holds a secret no manifest declares (the mirror of `missing`).                         |
| producer   | A producer's `check` found a difference between the vendor and the group's declaration.                |

A `store_only` row invalidates the target like a `missing` one: nothing
is created in a store by hand, so an extra is drift. `template_file` has
no store-only (the rendered file is the store).

A producer that fails to load, or a `check` that raises, is a reach
error (exit `2`), as a publisher's read is. If the producer's entry in
`config.yaml` has a `$ref` into a project km cannot read, km prints a
`warn:` line that names the group and skips its check. So does a `$ref`
of the rotation group into such a project: the schema gate then does
not check the group's producer keys either. In each of these
cases, the `producers` section lists the group as not checked
(`producers_unchecked` in `--json`), and does not say `ok`.

Pass `--json` for machine-readable output (`{schema, freshness,
publication, producer_problems, producers_unchecked, valid}`, with
`publication.store_only` rows); `--verbose` adds the `manifest=… store=…`
value pair on `differs` rows; `--schema-only` skips freshness,
publication and the producer checks, and builds no producer (useful in pre-commit hooks where we don't want network
calls). There is no offline mode: a remote destination is always read
through its transport, because a local copy written by the same publish
could never show drift on the target.

Exit codes: `0` valid; `1` invalid; `2` configuration / IO error
(couldn't load config, couldn't reach a publisher to compute
publication state, or a producer's `check` failed).

## Development

```sh
uv sync            # the package and its test tools (the `dev` dependency group) into .venv/
uv run km --help   # km from .venv/, not the installed one
uv run pytest -q -m 'not integration'
```

`uv sync` installs the `dev` dependency group by default, so `uv run pytest` is the
venv's pytest, not whatever is on `PATH`. The `.venv/` directory is gitignored.

## Tests

```sh
uv run pytest                          # everything
uv run pytest -m 'not integration'     # unit only (no network, no creds)
uv run pytest test/infisical_int_test.py
```

The pytest marker `integration` splits the tests into two tiers, which
`.ci-cd.json` declares as two stages. The `unit` stage runs
`-m 'not integration'`, and the `integration` stage runs `-m integration`.
Each stage writes a JUnit report and an LCOV coverage report under
`reports/`. `uv run pytest` runs both tiers, and is the pre-push gate.
The [`ci`](https://github.com/roost-cc/ci-cd) runner can run the stages
(`ci gate`), but km does not need it.

`scaffold_unit_test.py` runs the real `git`, `git-crypt`, `gpg` and
`gpgconf` in temporary directories, with its own git configuration and
GPG home. It does not skip without them: it fails.

`ensure_int_test.py` and `infisical_rotate_int_test.py` start a
throwaway Infisical from `test/infisical-empty.compose.yml` with docker
compose, and remove it when they finish.

The three integration tests (`infisical_int_test.py`,
`publishers_infisical_int_test.py`, `bootstrap_int_test.py`) all read
the same two env vars:

| Variable                    | Purpose                                                         |
| --------------------------- | --------------------------------------------------------------- |
| `INFISICAL_TEST_PROJECT_ID` | Workspace id of a **throwaway** project the tests may mutate.   |
| `INFISICAL_TEST_TOKEN`      | Bearer token for a machine identity with R/W/D on that project. |

The pytest harness loads them from `test/.env` automatically (gitignored
— each developer keeps their own). One-time setup walkthrough — how to
create the throwaway project, mint the token, and populate the file —
lives at [docs/integration-tests.md](docs/integration-tests.md).
Without the file, `infisical_int_test.py` and
`publishers_infisical_int_test.py` skip-on-miss; `bootstrap_int_test.py`
errors loudly (no silent skip — by design).

`key_int_test.py` registers a passkey with `km key` on a real uhid
device and signs with it, through python-fido2's client. It needs read
and write access to `/dev/uhid` (see [Security key](#security-key)).
Without that access it skips, and the skip reason names that section, so
`uv run pytest` and the pre-push gate still pass (operator decision,
2026-12-09).

## Prerequisites

- Python ≥ 3.12
- [uv](https://docs.astral.sh/uv/): installs km and its test tools, and
  runs every stage in `.ci-cd.json`
- docker with the compose plugin, for the `integration` tests (see
  [Tests](#tests))
- `git` 2.28 or later and `git-crypt`, for `km init` and the tests
- `gpg`, for `km init --gpg` and the tests, and `gpgconf` (part of
  GnuPG), for the tests, which stop each test GPG home's agent with it
- The credentials project unlocked (`git-crypt unlock`), if git-crypt
  encrypts its `config.yaml` or manifests, as it does in a project from
  `km init`
- A file-name limit of at least 22 bytes in every directory km writes
  a file in, locally or on a remote target. km writes each file through
  a staging file beside it, named `.<name>.<16 hex>.tmp`, and cuts only
  `<name>` to fit the limit. With a shorter limit, the write fails with
  `File name too long`.
