# controlvault3

A Linux driver project for the Dell/Broadcom **ControlVault 3** fingerprint sensor (BCM58200, USB
`0a5c:5843`): a Rust protocol core and probe, with a thin C shim for the libfprint TOD interface.

Status: a working libfprint TOD plugin plus the protocol probe. The core speaks the sensor's ECDH
handshake and secure session and performs capture, enrolment, verification and identification;
`crates/cv3-tod` drives it through `fprintd` (open/close, enrol with a binding confirmation, verify
with the id binding, cancel, delete) and through libfprint for identification and clearing. Templates
live on the sensor and the host print names one by its handle. Deletion uses the vendor's object
delete (`0x0A`). The sensor refuses to enumerate its store (`0x0D` answers `0x100015`), so the
plugin records the handle of every template it commits and deletes or clears only those: templates
another operating system stored on the same chip are never touched.

## What a match proves

A match means the sensor compared the presented finger with the template whose handle is recorded
in the print and answered with that same handle. It does **not** mean:

- that the chip proved who it is on first contact: the protocol has no attestation (the bytes after
  the sensor's public key are zero) and the host does not authenticate itself to the chip. The plugin
  pins the sensor's static ECDH public key at the first enrolment (or the first match of a print
  enrolled before the pin existed) and refuses any other key afterwards. A device that presents
  another key is refused at open; one that replays the pinned key cannot derive the session key, so
  its replies do not decrypt. This is trust on first use: a device that impersonated the sensor
  before the first enrolment would be pinned instead;
- that a reply is fresh beyond the session: the MAC key is a fixed constant published in the
  protocol, so the MAC proves the frame was built by something that knows the protocol. Freshness
  comes from the session key, which a new host key makes different on every open;
- that a replayed reply is detected: binding checks the reply's content, not when it was made;
- that the confirmation touch at enrolment was the same finger as the twelve samples.

An unknown print-payload version, a foreign payload and an unbound print are refused rather than
guessed. What the driver does not claim is as important as what it does.

## What the probe can do

| Command | What it establishes |
|---|---|
| `devices` | Finds the sensor and prints its stable USB location. |
| `handshake` | Runs `0x23`/`0x24`, derives the session key and releases the handle. |
| `open` / `close` | Opens the wrapped `0x02` session and releases it with plain `0x04`. |
| `capture` | Arms `0x66`, waits for the finger, reads the sample hash and tears the session down. `--hex` also prints the decrypted arm reply: its lengths, hex rows and TLV scan. |
| `inventory` | Sends the reference tool's wrapped `0x2F` "inventory" query and dumps its reply. The sensor refuses it with `0x0E`; the vendor library has no such call. Kept as a measurement tool. |
| `objects` | Sends the vendor's object enumeration (`0x0D`, `--type` selects an object type) and prints the handles, or the refusal status and its decrypted body. The sensor measured here refuses every type with `0x100015`. |
| `delete-object` | Deletes one object by `--handle` with the vendor's `0x0A`. A handle the sensor does not hold answers `0x1B`. It deletes whatever handle it is given, including another system's template: use it only for handles you enrolled. |
| `enroll` | Discards, starts, captures, submits, commits and prints the template id it now holds. `--commit-sample-hash` forces the last sample hash into the commit; `--show-commit` prints the decrypted `0x6E` reply, its lengths and TLV scan. |
| `enroll-then-verify` | Enrols and commits, then takes one confirmation touch and matches it in the **same session**. It reports whether a match immediately after a commit works, and when the commit reply names a handle it matches on `0x2F`, records that handle in the `CV3P` payload and prints `print accepted`/`print rejected`; with no handle it falls back to `0x73`. `--commit-sample-hash` forces the last sample hash into the commit and the confirmation match; `--show-commit` dumps the commit reply; `--handle` adds `u32` template handles. When the commit reply names a handle, the confirmation matches it with `0x2F` and the probe prints the bound print payload it would store. |
| `verify` | Captures and sends the vendor's identify: **`0x2F`** by default (no hash, matches the `u32` handle array) and **`0x73`** when `--template` supplies a hash. Prints the command sent, the raw status, the verdict word, the matched template handle, the reply lengths and the decrypted plaintext with a TLV scan. `--template <40 hex>` adds the optional `(3,20,hash)` entry; `--handle` adds `u32` template handles to the one-to-many array and enables the binding check (`binding accepted` only when the reply carries that exact id); `--command 72` sends the one-to-one verify instead. |
| `cancel-then-verify` | Cancels a capture mid-session and verifies in the same session; it is the run that can settle the wrap-sequence question when the first arm answers `0x85`, and the current reading is unmeasured. |
| `handshake`/`open`/`close --record` | Writes a wire-only transcript; `cvctl replay <file>` reproduces it without hardware. |

## Layout

| Path | What it is |
|---|---|
| `crates/cv3-core` | Protocol core. Performs no I/O: events in, actions out. |
| `crates/cv3-probe` | `cvctl`, the probe used to establish protocol facts on hardware. |
| `crates/cv3-tod` | The libfprint TOD plugin: the C shim plus the Rust crate, open/close, enrol, verify, cancel, identify. |
| `docs/adr/` | Why the shape is what it is. |
| `docs/agents/` | Issue tracker, triage and domain-doc conventions for agents. |
| `GLOSSARY.md` | The project's vocabulary. Read it before naming anything. |

## Reference material (not part of the build)

`extracted/`, `*.deb` and `tmp/` hold the vendor blob, the downloaded packages and an audited
third-party C implementation; they are reference only, never built, never installed, and excluded
from the crates and from git. `notes/` is tracked reference material — the audit of that
implementation and extracted strings — and is likewise not part of the build.

`*.cvrec` files written by `cvctl ... --record` are local recordings of one real session. They
are **wire-only**: handshake, open and close only, storing the frames as they went on the wire but
not the host secret key or any separate session material. Replay uses a fresh ephemeral host key,
so frames match on command, attribute and handle rather than byte for byte. A recording still
contains real device traffic, so `.gitignore` keeps `*.cvrec` out of git. Committed fixtures are
synthetic and built from the frame codec; `cvctl replay <file>` reproduces a recording without
hardware. `verify` has no `--record`: a match reply cannot be decrypted on replay without storing
the session's key material, which the SPEC forbids.

## Building

```sh
cargo test               # core and probe; no headers and no hardware needed
cargo build --release
cargo test --workspace   # adds the TOD plugin; needs libfprint-2-tod-dev
```

The probe drives the sensor through the kernel's USB device nodes and therefore runs as root.
`cv3-tod` additionally needs `libfprint-2-tod-dev` (headers), `pkg-config` and a C compiler; it is
a workspace member but not a default one, so the core and the probe build without them.

`./scripts/check-core.sh` mechanically checks that the core's direct dependencies are only the
pinned crypto set and that its source contains no `unsafe`; the GitHub workflow runs it alongside
formatting, clippy, the workspace tests, and `cargo-deny` for RustSec advisories and licences
(`deny.toml`).

## Installation

The complete procedure, from a checkout to a finger unlocking `sudo`. It is written for
Debian/Ubuntu, the distribution this driver was tested on; on another distribution install the
equivalent packages for libfprint's TOD headers, GUsb, GLib and a C toolchain.

Tested with libfprint `1.95.1+tod1`, fprintd `1.94.5` and the sensor on USB `0a5c:5843`. The
plugin needs libfprint's TOD ABI; a libfprint without `libfprint-2-tod-dev` cannot build it.

### 1. Check the sensor and the prerequisites

```sh
lsusb -d 0a5c:5843                 # must list the ControlVault 3
rustc --version                    # needs 1.93 or newer
pkg-config --modversion libfprint-2-tod-1
```

Then install the build and runtime packages:

```sh
sudo apt install build-essential pkg-config libfprint-2-tod-dev libfprint-2-dev \
    libgusb-dev libglib2.0-dev fprintd libpam-fprintd
```

If the distribution's Rust is older than 1.93, install a current toolchain with rustup:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustc --version
```

Building needs no root. The probe does: it opens the kernel's USB device nodes directly.

### 2. Remove a competing driver

libfprint's TOD loader scans one directory, and only one driver may own the reader. Remove the
vendor Broadcom TOD package — or move its shared object out of the directory — before installing
this one, or the sensor can stay with the old driver:

```sh
pkg-config --variable=tod_driversdir libfprint-2-tod-1
ls "$(pkg-config --variable=tod_driversdir libfprint-2-tod-1)"
dpkg -l | grep -i 'tod1-broadcom'
```

If the listing shows `libfprint-2-tod-1-broadcom.so`, `libfprint-2-tod-1-broadcom-cv3plus.so` or
another driver claiming `0a5c:5843`, remove its package (`sudo apt remove <package>`) or move the
file aside. Keep a copy if you want to restore it.

### 3. Build and test

From the repository root:

```sh
cargo test --workspace             # core, probe and TOD plugin
./scripts/build-plugin.sh          # release build, symbol-version check, class/open checks
```

`cargo test --workspace` and `build-plugin.sh` need `libfprint-2-tod-dev`; `cargo test` alone (the
default members) does not. `build-plugin.sh` produces `target/release/libcv3_tod.so` and runs the
link and class checks described under [The TOD plugin](#the-tod-plugin).

### 4. Install and restart fprintd

```sh
./scripts/install-plugin.sh
sudo systemctl restart fprintd
fprintd-list "$USER"
```

`install-plugin.sh` builds the plugin and copies exactly one file,
`libfprint-2-tod-1-cv3.so`, into libfprint's TOD directory. It never runs `sudo`: if the directory
is not writable it prints the exact `sudo install` command; run that instead. Nothing else on the
system changes. If the TOD directory does not exist, the script prints the `sudo install -d`
command that creates it; install `libfprint-2-tod-dev` first.

`fprintd-list` must name `Dell/Broadcom ControlVault 3 (press)`. If it does not, see
[Troubleshooting](#troubleshooting).

### 5. Enrol and verify

```sh
fprintd-enroll -f right-index-finger "$USER"    # place the finger until enroll-completed
fprintd-verify -f right-index-finger "$USER"    # expect verify-match
```

Enrolment collects up to twelve samples and one confirmation touch; follow the prompts. The finger
name is an fprintd label, not a hardware fact, so verify with the same label you enrolled.

### 6. Enable fingerprint authentication (optional)

`fprintd` alone does not change PAM. Add `pam_fprintd` to the services that should accept a finger,
keeping the password after it. The tested setup is `sudo` and the KDE lock screen:

```sh
sudo cp -a /etc/pam.d/sudo /etc/pam.d/sudo.bak-cv3
sudo cp -a /etc/pam.d/kscreenlocker /etc/pam.d/kscreenlocker.bak-cv3
sudoedit /etc/pam.d/sudo
sudoedit /etc/pam.d/kscreenlocker
```

Add this line **before** `@include common-auth` in each file:

```text
auth       sufficient   pam_fprintd.so
```

If the service already has an `auth` module for a PIN before that line (for example a
`pam_pin.so` entry), it can answer first and `pam_fprintd` never runs; comment that line out for
that service only. Leave `@include common-auth` in place: it is the password fallback.

Keep a root shell (`sudo -s`) open while you edit PAM. Then test:

```sh
sudo -k        # drop the cached credential
sudo -v        # fingerprint prompt; Ctrl+C falls back to the password
```

Ctrl+C at the prompt falls back to the password; Esc does not cancel `pam_fprintd` 1.94.5. If
`sudo` stops working, restore the backup from the root shell:
`cp /etc/pam.d/sudo.bak-cv3 /etc/pam.d/sudo`.

Lock the session and unlock it with the enrolled finger to test the lock screen. On KDE the PAM
service is `kscreenlocker`; this project was tested with KDE only.

### 7. Uninstall

```sh
fprintd-delete "$USER"          # optional: delete this user's prints first
./scripts/uninstall-plugin.sh
sudo systemctl restart fprintd
```

The uninstall script removes the one `.so` and leaves `fprintd` working as it was. It never runs
`sudo`: without write access it prints the exact `sudo rm` command; run that instead. Fingerprints
live under `/var/lib/fprint`, and removing the plugin does not delete them; `fprintd-delete` needs
the driver, so delete them first or remove `/var/lib/fprint/<user>` as root. PAM changes are
separate system configuration: restore the backups.

### Troubleshooting

| Symptom | What to check |
|---|---|
| `fprintd-list` shows no `ControlVault 3` device | Is `libfprint-2-tod-1-cv3.so` in the TOD directory? `systemctl status fprintd` and `journalctl -u fprintd -b`; another TOD driver may own the sensor. |
| `cvctl` exits 3, "sensor is busy" | `fprintd` holds interface 0: `sudo systemctl stop fprintd`, run the probe, then start it again. |
| `cvctl` exits 4, permission denied | Run the probe as root. `fprintd` runs as a system service and needs no extra rule. |
| No fingerprint prompt on `sudo` | `pam_fprintd` is missing, after a module that succeeds, or after `common-auth`; check the order. |
| The sensor stops answering | `docs/recovery.md`: USB `authorized` toggle, then a full power-down. Do not reset the device. |

Optional: identification. fprintd 1.94 has no identify call, but `scripts/identify-hardware.sh`
builds a small libfprint harness and prints the root command to run it. It needs `libfprint-2-dev`
and `fprintd` stopped.

## The TOD plugin

`crates/cv3-tod` builds `libcv3_tod.so`, a libfprint TOD driver. The class id is `cv3`, the full name is
`Dell/Broadcom ControlVault 3 fingerprint` and the device name `fprintd-list` prints is
`Dell/Broadcom ControlVault 3`, the id table matches `0a5c:5843`, the scan
type is press, and enrolment declares thirteen stages. The class advertises `VERIFY`, `IDENTIFY`,
`STORAGE`, `STORAGE_DELETE` and `STORAGE_CLEAR`; enrolment is gated by the non-zero stage count
because this libfprint ABI has no `ENROLL` feature bit. `STORAGE_LIST` is not declared: the sensor
cannot be listed, and a list built from the host's own record would let `fprintd` delete host prints
whenever that record and the sensor disagreed.

The plugin keeps one record, `/var/lib/fprint/.cv3-tod/host-state` (mode 0600 in a 0700 directory,
replaced atomically): the SHA-256 of the pinned sensor key and the template handles this host
committed. A damaged record refuses the sensor instead of guessing. After a sensor or system board
replacement the open is refused, and so is a claim to delete prints: as root, remove that file and
the prints under `/var/lib/fprint/*/cv3`, then enrol again.

What works through `fprintd`: Claim opens the `0x23`/`0x24` handshake and the wrapped `0x02`
session, Release sends `0x04`; `fprintd-enroll` collects up to twelve samples, commits, takes one
confirmation touch and stores a bound print; `fprintd-verify` captures, sends `0x2F` with the print's
recorded handle and accepts only a verdict `1` for that handle; cancelling a prompt aborts only the
finger wait, tears the session down and returns at once; `fprintd-delete` deletes the template the
print names (a template the sensor no longer holds counts as deleted; a reply without a body keeps
it recorded), and `fprintd` clears the host's recorded templates before the first enrolment on a
host with no prints. The plugin records a committed handle, with the session's sensor key, before
the confirmation touch. An enrolment whose confirmation fails deletes that template on the same
session, or leaves it recorded for the next clear when the session is gone. Missing: listing, and identification through
`fprintd`, whose 1.94 D-Bus interface has no identification call. Identification works at the libfprint level, and
`scripts/identify-hardware.sh` drives it.

Build, install and uninstall are in [Installation](#installation). Installing adds exactly
`libfprint-2-tod-1-cv3.so` to the TOD drivers directory and changes no `libfprint` or `fprintd`
configuration; a relative `CV3_TOD_DIR` is resolved against the directory you run the script from.

`./scripts/check-tod-link.sh` (run by `build-plugin.sh`) inspects the built object with
`readelf -sW` and fails when a `fpi_*` import is unversioned or binds any version other than the
library's default, older or newer. That is the trap where `fpi_ssm_new_full` silently binds the
legacy 4-argument `@LIBFPRINT_TOD_1.0.0` thunk and crashes `fprintd` inside `fp_device_open`.

`./scripts/check-tod-class.sh` (also run by `build-plugin.sh`, so CI runs it) checks what the link
check cannot. It `g_module_open`s the built object and reads the class, then drives it with a fake
GUsb and scripted frames: a refused open sends `0x04` and releases interface and handle, a second
open succeeds, Release sends `0x04`, a failed `0x04` still completes, a vanished device reports
`REMOVED`, a cancelled enrolment stores no print, and the bound payload round-trips through
`fp_print_serialize`/`fp_print_deserialize`. A real successful enrolment or verify needs the
sensor's session key, so those stay on hardware. It needs no root, no sensor and no USB.

## `cvctl` exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | any error without a more specific code, including a usage line |
| 2 | sensor `0a5c:5843` not found |
| 3 | sensor busy: another process holds interface 0 |
| 4 | permission denied opening the sensor |
| 5 | the sensor rejected the wrap sequence (`0x0F`) |
| 6 | a replay diverged from its transcript |
| 7 | a capture arm answered `0x85`: a capture was already armed; the session was torn down |
| 8 | a finger wait timed out; the session was torn down |
| 9 | `verify` completed with a genuine no-match; this is a result, not an error |
| 10 | a transport failure during a command operation; distinct from a finger timeout |
| 128 + signal | interrupted by a catchable signal (for example 130 for `SIGINT`) |

`capture` prints the sample hash on success (and, with `--hex`, the decrypted arm reply) and always runs the cancel-then-close teardown before
exiting. `verify` sends `0x2F`, the vendor's one-to-many identify, by default; `--template` switches to
`0x73` with a hash. The request is the parameter list measured from `cv_do_fingerprint_identify` — `(0,4,handle)`, `(0,4,0x48)`, `(0,4,0x53e2)`,
`(0,4,0)`, `(2,4*count,handles…)` and, only with `--template`, `(3,20,hash)`. `--handle` supplies
`u32` template handles (decimal or `0x` hex, repeatable or comma-separated); with no handle the
type-2 entry is size zero; what the sensor does with an empty type-2 array is not established
(measured only with at least one handle). `--command 72` sends the
one-to-one `cv_do_fingerprint_verify` instead. The decode prints the command actually sent and the
raw reply status (`0x00` or the `0x89` the vendor special-cases), then the verdict word with its
meaning (`verdict 1 (match)`, `verdict 2 (no match, unexpected word)`), the matched handle (or
`value absent`), the raw reply length and the decrypted plaintext length, and then the decrypted
plaintext in 16-byte hex rows with a `type=… len=… value=…` TLV scan. A refused request prints the
same command/status/length dump so a `0x0E` that still carried a body is visible. The verdict still
comes from the decoded body, whatever the status. With `--handle`, the probe also prints
`binding accepted` only when the reply carries that exact handle, and exits 9 when it does not.

`cvctl enroll-then-verify` is the ticket-09 measurement tool: it enrols and commits, prints the
template id and its source, then takes one more touch and sends the match request in the **same
secure session**, printing the command, status, verdict and plaintext dump the way `verify` does.
Its default is `0x73`; `--command 72` swaps in the one-to-one verify. `--handle` adds template
handles to the composed match. It answers whether a capture and match immediately after a commit
are accepted and what value that reply carries. When the commit reply names a handle it matches on
that handle, records it in the versioned `CV3P` print payload and prints whether the confirmation
accepted the print.

`--show-commit` on `enroll` and `enroll-then-verify` prints the decrypted `0x6E` commit reply: the
raw reply length, the plaintext length, 16-byte hex rows and the TLV scan. The vendor's commit
saves its reply through an out list of a type-3 blob and a type-0 `u32`; that `u32` is the template
handle identify later names, so this is the measurement tickets 06/07/09/20 need. Recordings stay
wire-only: the plaintext is printed, never recorded.

`cvctl objects` and `cvctl delete-object` use the vendor's object commands, read from its Linux TOD
library (`cv_enumerate_objects`, `cv_delete_object`): see `docs/protocol-notes.md`.

`cvctl inventory` reports the two lengths, the decrypted plaintext and a best-effort TLV scan of the
`0x2F` reply, without assuming the reply lists stored templates. Measured 2026-10-29: the query is
refused with status `0x0E` and a 44-byte body that does not decrypt, before and after an enrolment,
and the stock driver implements `list` as a no-op. The format stays **undecoded**; it is a
measurement tool, not shipping behaviour.

`--commit-sample-hash` on `enroll` and `enroll-then-verify` commits with the last submitted sample
hash even when the sensor's `0x6C` reply carried an enrolment id, and labels the source as forced.
Ticket 06 has not established which id the sensor wants in the `0x6E` commit, so this is a
measurement variant, not shipping behaviour; without the flag the commit uses the sensor's
enrolment id as before. `--show-commit`, `--handle` and `--command` are measurement tools for
tickets 06, 07, 09 and 20; they change what the probe sends and prints, not what the driver will
ship.

`cvctl cancel-then-verify` owns one session and runs the sequence that can settle the wrap-sequence
question: it arms a capture, cancels it with the mid-session `0x68` before any finger, then runs a
full verification in the same session and prints its verdict the way `verify` does. An arm that
answers `0x85` is consumed, cancelled and re-armed, which is the case the two readings of the rule
disagree about; the current reading is still unmeasured, and the run settles it only when that
`0x85` case actually occurs. See `docs/protocol-notes.md`.

`handshake --show-key` adds the derived session key to the ordinary report. Without the flag only
its short fingerprint is printed, because the key is freshly generated for the run and sensitive.

`--hex` on `handshake`, `open`, `close`, `capture`, `inventory`, `enroll`, `enroll-then-verify`,
`verify` and `cancel-then-verify`
writes every host frame and every device reply body to **stderr** as lowercase hex, prefixed `> `
and `< ` (`< empty` for a reply with no body, `< finger` for the finger event). The host timestamp
request the sensor can raise on interrupt type 5 is answered by the shared exchange (`crates/cv3-wire`); the probe's finger wait still answers it in its own transport before the shared machine sees it; it has no bulk
frame, so the dump shows it as `* timestamp <packed:08x>`. It is sent only when the sensor asks:
the host never volunteers it before a command. The decoded output on stdout is unchanged. The flag is a transport wrapper over the core's
`Transport` seam, so no operation changes.

A catchable signal (`SIGINT`, `SIGTERM`, `SIGHUP`) during the finger wait cancels that transfer,
tears the session down (`0x68`, then `0x04`) and exits `128 + signal`; command transfers are never
cancelled. `docs/recovery.md` is the operator's ladder for a sensor that an external kill did wedge.

## Documentation

| Path | What it is |
|---|---|
| `docs/protocol-notes.md` | Protocol facts: what was measured, what is only read from the reference, and the wrap-sequence question. |
| `docs/recovery.md` | The recovery ladder for a wedged sensor, and what the driver does on failure. |
| `GLOSSARY.md` | The project's vocabulary. Read it before naming anything. |

## Licence

MIT. See `NOTICE` for attribution: the protocol was reverse-engineered by others, and their
write-up is the source of the constants in `crates/cv3-core/src/proto.rs`.
