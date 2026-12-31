# hifiberry-smb

Finds the file servers on the local network and lists their shares. The HiFiBerry
configurator uses it to offer network shares in the web interface. It takes the
place of `smbclient` and `nmblookup`, which need about 76 MB. Mounting is not
part of it: that is the job of `mount.cifs`.

## Commands

The result is one line of JSON.

    $ hifiberry-smb servers
    {"servers":[{"ip":"192.0.2.9","name":"NAS","workgroup":"HOME"}]}

    $ hifiberry-smb shares nas
    {"version":"SMB3","dialect":"3.1.1","shares":[{"name":"music","comment":""}]}

    $ hifiberry-smb shares nas --login < credentials
    {"error":{"code":"login_failed","message":"Authentication failed"}}

`servers` asks with NetBIOS and multicast DNS on all networks, takes about 1.5
seconds and leaves out servers that accept no connection. Only IPv4.

`shares` logs in as a guest, or with `--login` as the user on standard input, in
the format of a `mount.cifs` credentials file (`username=`, `password=`,
`domain=`). A password on the command line would be visible to every user, so there
is no such option. Hidden shares and printers are left out.

Exit codes: 0 if it worked, 1 with an `error`, 2 for a wrong command line.

| Code | Meaning |
|---|---|
| `not_found` | the name of the server is unknown |
| `unreachable` | nothing answers, or the connection was lost |
| `timeout` | the server did not answer in time |
| `login_required` | guests may not list the shares |
| `login_failed` | wrong user or password |
| `access_denied` | the user may not list the shares |
| `failed` | anything else, see `message` |

SMB 2 and 3 are supported. SMB 1 is not: it is insecure, and most servers have it
switched off.

## Build and test

    cargo test
    tests/samba               # against real Samba servers, needs Docker
    packaging/build-deb.sh    # package for arm64, needs Docker

The protocol itself is in the [smb2](https://crates.io/crates/smb2) library.
