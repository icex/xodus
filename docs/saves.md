# `saves`: a game's saves in Xbox's cloud

Games that save with `XGameSave` have their saves synced by Windows and the
consoles through Xbox connected storage. `xodus-cli saves` reads and writes that
store for a launcher that does the same on Linux. Games with PlayFab Game Saves
do it themselves and have nothing to do with this.

**State: experimental.** All of it is tested against a stand-in server in this
repository. The real service has not been tried with this client.

The client does sign-in and network, and nothing else. It does not know where a
game keeps its saves, which side is newer, what was synced last or what to back
up. That is the launcher's part, and so are all decisions.

A launcher can tell that a client has these commands by `cloud-saves-v1` among
the `capabilities` of `account-profiles --json`.

## What is known about the service

Microsoft does not document this service for programs like this one.

| | |
|---|---|
| Reported by other projects from their own use | the token's shape, the headers, the routes, the lock and its answers, both forms of a manifest, "never saved" as 404 with code 2005 |
| Read in this client's code, not tried | that it can ask for such a token |
| Guesses | a slash in a name is not encoded; uploaded parts that no save names do no harm; the form `{"code":N}` of a service code |
| Only a real account can tell | whether this client is let in, for reading and for writing; whether the lock keeps another device out and how long it lasts; whether Windows and consoles load what is written here; whether `If-Match` does anything |

The sources are in [titlestorage](./xbox/titlestorage.md), the pull request
[xodus#192](https://github.com/xodus-gaming/xodus/pull/192), and the documents of
Flightdeck (MIT). They were read for facts; no code was taken.

**If the service says no, that is the end of it.** A 403 is reported as
`forbidden`. No other identity, title claim or package name is tried, and the
lock is never taken by force: that request is not in the program.

## Common

```
xodus-cli --profile <id> saves <list|fetch|push> --json
    --game-dir <dir> --scid <GUID with dashes> --family <Name_hash> ...
```

- `--profile` is the Player, never a separate Store account.
- `--game-dir` has the game's `MicrosoftGame.config`. The sign-in is the game's
  own, from its `TitleId` and, if there is one, `MSAAppId`. `--family` has to be
  the package family name of that config, otherwise the command ends with
  `no-title-identity`.
- **stdin is a pipe that stays open. Closing it cancels**, and so do SIGTERM,
  SIGINT and SIGHUP: the request under way may end, the lock is given back, and
  the command ends within 10 seconds with `cancelled`. With `< /dev/null` a
  command is cancelled at once.
- stdout has only JSON. stderr is for people and names no token, user, save or
  address. Without `--json`, stdout is for people too.
- The exit status is 0 if it went well, 1 if not (the JSON says why), 2 for wrong
  arguments (then there is no JSON).
- Unknown fields are to be ignored, and their order means nothing.
- Times are FILETIME (100 ns since 1601) as decimal **text**, `"0"` if the
  service gave none. Sizes are numbers. GUIDs are in upper case with dashes,
  SHA-256 in lower case. `owner` is the Player's XUID in 16 hexadecimal digits.

## `saves list [--lock]`

Reads only. One document:

```json
{"schema":1,"command":"saves-list","status":"ok","owner":"0009000000000001",
 "never_saved":false,"size":123,
 "containers":[{"name":"slot1","display_name":"Slot 1","etag":"\"0x8D..\"",
                "time":"133700000000000000","size":123}]}
```

`never_saved` is true, without containers, only if the service says just that.
Anything else that is not a complete list is an error, never an empty list:

```json
{"schema":1,"command":"saves-list","status":"error","code":"forbidden","http":403}
```

`http` is there if the storage service gave a status, `retry_after` (seconds) if
there is one, and always with `throttled`.

Without `--lock` it sends nothing but GET requests and writes nothing on this
computer. With `--lock` it holds the service's lock meanwhile, which is how
"another device has it" (`locked`) is found out.

## `saves fetch --into <dir> [--want <file>] [--lock]`

Reads only, as `list`. Downloads all saves, or those in `--want`, which have to
be there with these etags:

```json
{"schema":1,"containers":[{"name":"slot1","etag":"\"0x8D..\""}]}
```

`<dir>` is new, empty, or one that an earlier fetch left; anything else is
refused. What is already there and still right is not downloaded again, so after
a cut the same command goes on. JSON lines, the last one is `done` or `error`:

```json
{"schema":1,"event":"started","owner":"0009000000000001","total":123}
{"event":"progress","done":60,"total":123}
{"event":"done","snapshot":"snapshot.json"}
{"schema":1,"event":"error","code":"changed"}
```

There are at most four `progress` lines in a second, and there may be none. The
folder:

```
snapshot.json    written last: if it is there, the folder is complete
blobs/<sha256>   content, one file for equal contents
part.json        the client's own note, for going on
```
```json
{"schema":1,"scid":"<GUID>","containers":[
 {"name":"slot1","display_name":"Slot 1","etag":"\"0x8D..\"","time":"133700000000000000","size":123,
  "blobs":[{"name":"data","atom":"<GUID>","size":123,"sha256":"<64 hex>"}]}]}
```

The list is read again at the end. If a save changed meanwhile, the command ends
with `changed` and there is no snapshot.

A part has to have the size that the manifest gives. If it does not, but is gzip
and has that size unpacked, the unpacked bytes are taken. One form of the
manifest has no sizes; then the sum has to be the size in the list. Otherwise it
is `damaged`. If an answer says `Content-Encoding: gzip`, is gzip, and has the
size that was given while still compressed, it is not clear what the game saved:
that is `unsupported`, and the compressed bytes are never taken for the save.
Whether the real service ever answers so is not known.

The parts of a save cannot have more bytes than the list gives for it. If the
manifest says so, that is `changed`.

## `saves push --plan <file> --blobs <dir>`

Writes. The plan:

```json
{"schema":1,"owner":"0009000000000001",
 "expect":[{"name":"slot1","etag":"\"0x8D..\""}],
 "put":[{"name":"slot1","display_name":"Slot 1","time":"133700000000000000",
         "blobs":[{"name":"data","size":123,"sha256":"<64 hex>","atom":null}]}],
 "delete":["slot9"]}
```

- `owner` has to be who is signed in, else `wrong-owner`, before any request to
  the storage service.
- `expect` is **all** that the cloud has, as the launcher last saw it.
- `put` replaces a save as a whole or adds one. A blob with an `atom` is already
  in that save under this GUID and stays; one with `null` is uploaded from
  `<dir>/<sha256>`.
- The plan and all files are checked before the first request.

What it does, in this order:

1. Signs in and compares the owner.
2. Takes the lock.
3. Lists the saves. If they are not exactly `expect`: `changed`.
4. Checks that the sum afterwards fits the quota that the lock's answer gave.
5. For each save, by name: checks that parts that stay are in it; uploads the new
   ones under new GUIDs, in blocks of 1 MiB; renews the lock; stores the save;
   reads list and manifest, to see that it is there and nothing else changed.
6. Deletes, one after the other, each with a renewed lock and a look at the list.
7. Lists once more and gives the lock back.

The lock is also renewed when it is 45 seconds old. If the answer to that is
anything but "still yours", the command stops with `lock-lost` and does not give
back what it does not have.

```json
{"schema":1,"event":"started","owner":"0009000000000001","total":123,"quota":268435456}
{"event":"progress","done":60,"total":123}
{"event":"stored","container":{"name":"slot1","display_name":"Slot 1","etag":"\"0x8E..\"",
 "time":"133700000000000000","size":123,
 "blobs":[{"name":"data","atom":"<GUID>","size":123,"sha256":"<64 hex>"}]}}
{"event":"deleted","name":"slot9"}
{"event":"done","released":true,"containers":[{"name":"slot1","etag":"\"0x8E..\"", ...}]}
{"schema":1,"event":"error","code":"lock-lost","outcome":"partial"}
```

`stored` and `deleted` come after the change was read back. `outcome`:

| | |
|---|---|
| `not-done` | no save in the cloud was changed |
| `partial` | those that were reported were changed, no others |
| `unknown` | those that were reported were changed, and one more may have been: list the saves |

The service cannot change several saves at once, so there is no "all or nothing".

A request that stores or deletes a save is never sent again after its answer was
lost. The client looks: if it was done, it goes on; if not, it stops with
`unknown`, since the request may still arrive. Only the upload of a part, which no
save names yet, is tried up to three times.

## Codes

| Code | Meaning |
|---|---|
| `network` | no connection, or one that broke |
| `timeout` | nothing moved for 30 seconds (90 while a block is sent), or 408 |
| `unauthorized` | the sign-in works, but Xbox or the service refuses the token, a new one too |
| `forbidden` | 403 from the storage service |
| `not-found` | 404, except "never saved". Not to be taken for an empty cloud |
| `locked` | another device has the lock, or another command of this profile on this computer |
| `lock-lost` | the lock was ours and is not any more |
| `changed` | the cloud has other saves than expected |
| `quota` | no room in the cloud |
| `throttled` | 429; wait `retry_after` seconds. The client does not ask again by itself |
| `unavailable` | the service failed (5xx), or the storage host did |
| `bad-response` | an answer that is not what is described here, such as a page of a hotel's network |
| `signed-out`, `sign-in-expired`, `sign-in-failed` | as for `social` |
| `no-title-identity` | the game's config is missing, has no usable `TitleId`, or is not the one of `--family` |
| `damaged` | a part of a save in the cloud does not have its size |
| `unsupported` | a name, number or size outside of the limits |
| `local` | a file or folder that was given, or one of the client's own |
| `cancelled` | stdin was closed or a signal came |
| `wrong-owner` | another account is signed in than the plan is for |

Limits: 4096 saves on 64 pages, 4096 parts in a save, 64 MiB a part, 1 GiB in one
command. Names of saves have 1 to 256 characters without `\`, control characters
and empty, `.` or `..` parts; names of parts 1 to 63 UTF-16 units. Names that
differ only in case are refused.

## On this computer

`list` and `fetch` without `--lock` write nothing of their own. Otherwise there
is `.saves` below the account profiles, only for the user: the lock's ID, 32
random digits for each profile, and an empty file that keeps two commands of the
same profile and game apart. The ID lets the client take back its own lock after
a crash. The computer's name is not sent.

## Tests

`crates/saves-stand-in` is the server. It is strict about what a client may send
and can be made to fail; see its `lib.rs`, and `main.rs` for tests in another
process. It listens on 127.0.0.1 only.

```
cargo test -p saves-stand-in
cargo test -p xodus-cli
cargo test -p xodus-cli --features saves-test-server --test saves_build --test saves_process
```

A client that is built with `--features saves-test-server` takes the server from
`XODUS_SAVES_TEST_URL` (only `http://127.0.0.1:<port>`) and the Player from
`XODUS_SAVES_TEST_OWNER` (16 hexadecimal digits). It signs in nobody, does not
touch the credential store, and its `saves` never talks to the real service: without
the two settings it ends with status 2. A usual build does not have them, and a
test looks for that.

## A first try with a real account

`list`, then `fetch` into a new folder, both without `--lock`. They send only GET
requests, so nothing can change in the cloud. In a terminal stdin is open, so
nothing else is needed:

```
xodus-cli --profile <id> saves list \
    --game-dir <dir> --scid <GUID> --family <Name_hash>
```

`forbidden` is a final answer. For `not-found`, look at the SCID and the family
name first.
