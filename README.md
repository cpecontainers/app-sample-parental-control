# app-sample-parental-control

A sample app from [cpecontainers](https://github.com/cpecontainers): it
keeps a household's per-device access rules, held by a policy service
somewhere else, in force on the gateway.

Every poll it asks the service for the household's policy, checks it,
and makes the gateway's own access control table say the same thing: a
row for each blocked device, with the hours when it is blocked. Then it
tells the service what it did.

It decides nothing and blocks nothing. The policy is the service's,
which is where subscriptions, accounts and the parent's app live. The
blocking is the gateway's, through `Device.Hosts.AccessControl.`, the
table TR-181 defines for it. The app is the piece in between, and that
piece is the same on every gateway that has the table.

It is built from the
[cpecontainers app template](https://github.com/cpecontainers/app-template)
on the [usp](https://github.com/cpecontainers/usp) library.

## What it was seen to do

On prplOS 5.2.1, emulated, with a device on the gateway's LAN (the
[cpe-labs](https://github.com/ispx-limited/cpe-labs) harness's
`HOME_DEVICE`), watching that device's own traffic:

| Policy for the device | The device could reach the internet |
|---|---|
| None | Yes |
| Blocked always | No. It could still reach the gateway |
| Blocked in a window covering now | No |
| Blocked in a window later today | Yes |
| Blocked, then the app uninstalled | Yes, once the app had removed its row |

The gateway turned each row into a firewall rule on the device's MAC
address within seconds.

**Releases before 0.2.1 blocked a scheduled device at all hours** on
this firmware. They wrote the blocked windows under `AccessPolicy`
`Deny`, and TR-181 says that under `Deny` a schedule is ignored. The
gateway did as the standard says; the app was wrong.

## This app changes the gateway

The other samples observe. This one writes, so:

- **It writes to one table and its schedules, nowhere else:**
  `Device.Hosts.AccessControl.`, and the schedules of its own rows. Up
  to TR-181 2.16 those are the `Schedule.` rows under each row. From
  2.17 they are rows of `Device.Schedules.Schedule.`, which a row names
  in `ScheduleRef`; the app uses these when the gateway has that table.
  RDK-B has neither, and the app writes its own parental control rows
  instead, `Device.X_Comcast_com_ParentalControl.ManagedDevices.Device.`:
  one a blocked stretch of a day, `AllowAll` on so that only those rows
  block.
- **It touches only rows it made.** Its rows carry an alias beginning
  `cpec-pc-`. A rule set by the operator, the subscriber or another app
  is never changed or removed.
- **A policy is applied whole or not at all.** One bad address or hour
  anywhere in it refuses the document.
- **A row is enabled last.** It is made disabled, given its hours, and
  only then switched on, so the gateway never acts on half a rule. If
  the hours are refused the row is removed.
- **A household goes in with three messages, however many devices.**
  All the rows in one, all their schedules in one, and the enabling in
  one. A gateway whose access control is its firewall may rebuild the
  firewall for each message. If the gateway refuses a batch, the app
  adds the devices one by one, so one device it refuses does not keep
  the rest out.
- **When the service cannot be reached, nothing changes.** The rules in
  force stay in force. The same when a policy is refused.
- **When the app stops, its rows go.** A stop is usually an uninstall,
  and a rule left behind would block a device with nothing on the
  gateway to lift it. Set `PARENTAL_KEEP_RULES_ON_STOP=1` for the other
  choice. See Limitations for what this means across a reboot.
- **It keeps no state.** What it has done is read back from the gateway
  each time, so a restart or a crash halfway picks up from the table as
  it is.

## The policy API

Two calls under one base URL, which names the household. Plain HTTP
with HTTP Basic. The gateway is always the one that calls.

### `GET <base>/policy`

```json
{
  "version": "2026-12-11-1",
  "devices": [
    { "mac": "02:00:00:00:00:0a", "name": "Tablet", "blocked": true },
    {
      "mac": "02:00:00:00:00:0b",
      "name": "Console",
      "schedule": [
        { "days": ["mon", "tue", "wed", "thu", "sun"], "start": "21:00", "minutes": 600 },
        { "days": ["fri", "sat"], "start": "23:00", "minutes": 480 }
      ]
    }
  ]
}
```

| Field | |
|---|---|
| `version` | Required. Any string of 1 to 64 characters. The app sends it back with its status, so the service knows which policy is in force |
| `devices` | Required. At most 64. A device not listed is not touched; an empty list lifts every rule |
| `mac` | Required. Six pairs of hex digits with colons, either case |
| `blocked` | `true` blocks the device at all times, and any `schedule` is then ignored |
| `schedule` | At most 8 windows during which the device is blocked. Outside them it is not |
| `days` | One or more of `mon` `tue` `wed` `thu` `fri` `sat` `sun` |
| `start` | `HH:MM`, 00:00 to 23:59, in the gateway's local time |
| `minutes` | 1 to 1440. A window may run past midnight into the next day |

Fields the app does not know, such as `name`, are ignored. The answer
has a `Content-Length`, is not chunked and is at most 64 KB.

### `POST <base>/status`

Sent after every poll, and once more as the app stops:

```json
{"app":"parental-control","version":"0.1.0","time":1796956523,"policy_version":"2026-12-11-1","enforcement":"tr181-hosts-accesscontrol","rules":2,"added":2,"removed":0,"errors":[]}
```

| Field | |
|---|---|
| `policy_version` | The version just applied, or `null` when none was: the policy could not be fetched, was refused, or the app is stopping |
| `enforcement` | `tr181-hosts-accesscontrol` when the gateway's table was read and written, `rdkb-managed-devices` when RDK-B's own parental control table was. `unavailable` when the gateway's data model could not be reached, so nothing is enforced. `unchanged` when no policy was applied this time |
| `rules` | Rows of this app in the table now, or `null` when the table was not read |
| `added`, `removed` | Rows made and removed this time |
| `errors` | What went wrong, as text |

A service should treat `unavailable` as "this gateway cannot enforce",
and a household whose status stops arriving as unknown, not as fine.

### A server to try it with

`server/policy_server.py` serves each household's policy from a JSON
file and prints the statuses it is sent. It is for trying the app, not
for production.

```bash
python3 server/policy_server.py server/households --port 8080 --password s3cret
# the household "example" then signs in as example:s3cret
```

## Settings

Environment variables, set at install.

| Variable | Sets | Default |
|---|---|---|
| `PARENTAL_API_URL` | The household's base URL, with its credentials: `http://<id>:<password>@<host>/households/<id>`. Required | none |
| `PARENTAL_POLL_SECONDS` | Time between polls, 30 to 86400 | 300 |
| `PARENTAL_KEEP_RULES_ON_STOP` | `1` leaves the rules in the gateway when the app stops | unset |
| `PARENTAL_RESOLVER` | Resolver address | first `nameserver` in `/etc/resolv.conf`, or else the default gateway |
| `PARENTAL_USP_SOCKET` | The Broker's socket for clients | `/var/run/usp/broker_agent_path`, then `/run/usp/broker_agent_path` |

## How a policy becomes rows

TR-181 gives a schedule meaning only under `AccessPolicy` `Allow`: each
`Schedule` row is a time the device may be online, and outside every
row it is blocked. Under `Deny` the device is blocked at all hours and
any schedule is ignored. So the app writes the opposite of what the
policy lists: the hours the device is free.

| Policy | Row in `Device.Hosts.AccessControl.` |
|---|---|
| `mac` | `PhysAddress` |
| `blocked: true` | `AccessPolicy` = `Deny`, no schedule |
| `schedule` | `AccessPolicy` = `Allow`, with a `Schedule.` row for each stretch of the week outside the blocked windows: `Day` as `Monday,Tuesday`, `StartTime` as `HH:MM`, `Duration` in seconds |
| `schedule` covering the whole week | `AccessPolicy` = `Deny`, no schedule |
| the device and its rule | `Alias` = `cpec-pc-<mac>-<hash of the rule>` |
| a schedule in `Device.Schedules.Schedule.` | `Alias` = the row's alias with `_` for `-`, then `_<n>`. The iopsys stack takes only letters, digits and `_` here |

Free stretches are cut at midnight, and days with the same free hours
share one `Schedule` row. A device blocked Monday and Tuesday from 21:00
to 22:00 gets three: Monday and Tuesday 00:00 for 21 hours, Monday and
Tuesday 22:00 for 2 hours, and the other five days whole.

The alias is how the app knows its rows and whether one is current: a
changed rule has a different hash, so its row is replaced. Rows written
by releases before 0.2.1 hash differently and are replaced the first
time 0.2.1 runs.

## Install

The app needs the Broker's sockets and a way out to the policy service.
On prplOS:

```
Device.SoftwareModules.InstallDU(
  URL="docker://ghcr.io/cpecontainers/app-sample-parental-control:<version>-amd64",
  UUID="<a version 5 UUID>",
  ExecutionEnvRef="generic",
  HostObject=[{Source="/var/run/usp", Destination="/run/usp", Options="type=mount,bind,create=dir"}],
  NetworkConfig={AccessInterfaces=[{Reference="Lan"},{Reference="Wan"}]},
  EnvVariable=[{Key="PARENTAL_API_URL",Value="http://<id>:<password>@<host>/households/<id>"}])
```

The tag names the gateway's architecture. A release's plain tag,
`<version>`, is a multi-architecture image, which prplOS 5.2.1 cannot
pull; `<version>-amd64`, `<version>-arm64`, `<version>-armv7` and `<version>-mips64` each
name one architecture's image by itself.

### On RDK-B

RDK-B's software module manager fetches a tar of an OCI bundle over
HTTP, and an install passes the app no settings: they are in the bundle.
To change a setting, make a bundle around the released binary with
[`rdkb/bundle.sh`](rdkb/bundle.sh), which needs `jq`:

```bash
rdkb/bundle.sh parental-control-aarch64-unknown-linux-musl arm64 parental-control.tar \
  PARENTAL_API_URL=http://<id>:<password>@<host>/households/<id>
```

Serve it from a host whose name has a dot in it, then:

```
Device.SoftwareModules.InstallDU(
  URL="http://<host>/parental-control.tar",
  UUID="<a UUID>",
  ExecutionEnvRef="default")
```

The bundle shares the gateway's network and its resolver, and binds in
the Broker's sockets. **The RDK-B reference image has no
`Device.Hosts.AccessControl.`**, so the app installs, polls and reports,
and blocks nothing: each device's rule is reported as an error. The
bundle is for RDK-B builds that add it.

## Footprint

| | |
|---|---|
| Binary, armv7 | 434 KB |
| Binary, aarch64 | 425 KB |
| Binary, mips64 | 627 KB |
| Binary, x86_64 and the image | 469 KB |
| Resident memory at its peak, running on prplOS 5.2.1 | 416 KB |
| Threads | 1 |
| Writes to storage | none |

The JSON parser is `serde_json`: the policy comes from outside the
gateway, and a parser written here would be the riskiest code in the
app. CI fails a binary over 1 MB.

## Where it has run

`compatibility.yaml` has the record: prplOS 5.2.1, emulated in the
[cpe-labs](https://github.com/ispx-limited/cpe-labs) harness, against
`server/policy_server.py`. Besides the device's traffic, above, seen
there by reading the gateway's table:

- two devices' rules written with their schedules;
- a changed policy replacing them, with an operator's own row untouched;
- an invalid policy and a stopped service each changing nothing;
- an uninstall removing the app's rows and reporting it.

On RDK-B 2026Q1, emulated, it installed from a bundle and wrote its rows
to `Device.X_Comcast_com_ParentalControl.ManagedDevices.`, as the image
has no `Device.Hosts.AccessControl.`. The device on the gateway's LAN lost
the internet in a window covering the time and had it back when the
window moved later. The agent reaches that table only with the cpe-labs
harness's additions to its configuration. An uninstall removed its rows
with the harness's patch to Dobby, which otherwise kills a container half
a second after asking it to stop, too soon for the app to remove them.

On OpenWrt with the iopsys stack, emulated in the same harness, it
wrote its rows with schedules in `Device.Schedules.Schedule.`, named by
`ScheduleRef`. The device on the gateway's LAN lost the internet in a
window covering the time and had it back when the window moved later.
That needs the harness's patch to hostmngr: at its pinned commit,
hostmngr looks schedules up where bbfdm no longer keeps them, so it
accepts a `ScheduleRef` and stores nothing.

## Build

```bash
PARENTAL_API_URL=http://example:s3cret@127.0.0.1:8080/households/example cargo run -- --once
docker build --target binaries -o out .     # static binaries per architecture
```

## Releases

Each release publishes static binaries for armv7, aarch64, x86_64 and mips64
with `SHA256SUMS` and a build provenance attestation each, and an image
for the same architectures at
`ghcr.io/cpecontainers/app-sample-parental-control:<version>`, signed
with cosign's keyless signing. `image.txt` on the release gives the
image by digest.

Each architecture's image is also tagged by itself, `<version>-amd64`,
`<version>-arm64`, `<version>-armv7` and `<version>-mips64`, for gateways whose puller
cannot read a multi-architecture image. `images-by-architecture.txt` on
the release lists them by digest, and each is signed.

Each release also carries `parental-control-rdkb-arm64.tar` and
`parental-control-rdkb-armv7.tar`, for RDK-B, which pulls no image: OCI
bundles around the same binaries, in the same `SHA256SUMS` and
attestations.

## Limitations

- Releases before 0.2.0 were signed when the organisation was named
  broadbandhub. To verify one, give
  `https://github.com/broadbandhub/app-sample-parental-control/` as the certificate identity.
- Blocking has been watched on prplOS only. Check it on any other
  firmware the same way: a device on the LAN, and its traffic. The
  RDK-B reference image has no `Device.Hosts.AccessControl.` to block
  with.
- The armv7 RDK-B bundle has not been run. The template's has, as a
  32-bit process on the 64-bit reference image.
- Plain HTTP: the household's password and its policy cross the network
  in the clear. A real deployment needs TLS, which this sample does not
  link.
- A device is known by its MAC address. A phone that randomises its
  address per network keeps one for the home, but a device that changes
  it escapes its rule.
- A reboot stops the app, so its rules go and are put back when it has
  started and reached the service again. If the service cannot be
  reached then, there are no rules until it can. With
  `PARENTAL_KEEP_RULES_ON_STOP=1` the rules hold across a reboot and
  outlive an uninstall.
- It polls. A change waits up to a poll interval.
- Blocking is all or nothing for a device: no site filtering, no time
  allowance.
