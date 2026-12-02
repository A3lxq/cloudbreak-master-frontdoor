# VM / OVA -- Front Door

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- the third **multi-host**
box in this VM series (see `domainzero-master-twosites/vm/README.md`
for the reference pattern this follows).

## Multi-host -> single-VM design

The original Docker/Kubernetes build uses two separate hosts:
`frontproxy` (the box's only published front door -- a deliberately
naive, hand-rolled HTTP reverse proxy with a real CL.TE request-
smuggling bug, plus a blind TCP relay on :2222 to admin-api's own
sshd) and `admin-api` (an internal-only admin tool, never published
on its own, reachable only through frontproxy's own forwarding or,
for SSH, through its relay).

A single VM has no such restriction, so this VM runs **both hosts'
services directly on the one guest** instead:
- `admin-api`'s HTTP tool, bound to **127.0.0.1 only** (not 0.0.0.0).
  In the Docker build, "never published" is enforced by container
  network isolation; a single VM has no such boundary, so loopback-
  only binding is what actually keeps it unreachable except through
  frontproxy's own forwarding here. Run as the unprivileged `svc`
  account, matching the Docker build's own `user=svc`.
- `admin-api`'s own SSH, as a **second sshd instance** listening on
  port 2222 with its own config (`/etc/ssh/sshd_config_adminapi`, its
  own host keys, its own systemd unit `sshd-adminapi.service`), scoped
  to the `ops` account only via a `Match User` block -- distinct from
  port 22 (`ctfbuilder`, key-only, build/provisioning only, untouched).
- `frontproxy`'s HTTP reverse proxy, listening directly on the
  published port 80 -- **completely unmodified smuggling logic**, the
  only edits are pointing `BACKEND_HOST` at `127.0.0.1` instead of the
  Docker network alias `admin-api`, and disabling (never starting) its
  own blind TCP relay thread, since port 2222 now belongs to the real
  sshd above instead.

`frontproxy`'s blind relay thread is **defined but never started**
here -- there is nothing left for it to relay to that isn't already
reachable directly. The security *property* the Docker build gets
from container network isolation (admin-api must be reached over a
real network path -- through the smuggling bug or the SSH foothold it
reveals -- never assumed via shell access) holds exactly the same way
here, because a remote player only ever has network access to this VM
in the first place, and admin-api's own HTTP port is loopback-only.

**This follows the reference pattern `domainzero-master-twosites/vm/README.md`
documents** -- read that first if this is your first multi-host box.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

`verify.sh` drives the real exploit chain end-to-end, including a
genuine **CL.TE HTTP request-smuggling desync**: `scripts/smuggle_poc.py`
sends a crafted request whose Content-Length-framed body (what
frontproxy, the front-end, honors) is a complete chunked terminator
plus a second, fully-formed HTTP request appended right after it --
admin-api, the back-end, genuinely honors Transfer-Encoding over
Content-Length, so it parses that leftover as a brand-new pipelined
request and answers it. frontproxy only ever reads back one response
per request it forwards over its single, reused backend connection,
so the smuggled response for a blocked `/admin/*` path is left sitting
unread -- to be handed, unread and unmodified, to whichever later,
unrelated request happens to trigger the next read. Two smuggle
requests plus two harmless follow-ups are enough to pop both stolen
`/admin/*` responses out in the right order; see `smuggle_poc.py`'s
own docstring for the exact backlog bookkeeping. From there, a real
SSH foothold and a GTFOBins `env` escape (`sudo env /bin/sh <script>`)
reach root -- a binary not already used by any other GTFOBins escape
in this project (`less`/`tar`/`vi`/`python3`/`find`/`nmap`/`awk`/`perl`).

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy both "hosts'" own content via SSH
        remote-provision.sh    (runs inside the VM) actual setup logic for
                               BOTH original hosts -- see the design note
                               above. NOT confirmed safely re-runnable --
                               rebuild the disk from scratch
                               (create-disk.sh --force) to retry.
        smuggle_poc.py          the real CL.TE smuggling proof-of-concept,
                               uploaded and run on the guest by verify.sh
        verify.sh               proves all 10 flags work, over SSH, incl.
                               the smuggling desync and the env GTFOBins escape
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot. Find its IP (depends on your chosen
networking mode) and browse to HTTP (80, the front door -- this is
where the smuggling bug lives) or SSH (22 for build-only key access
only -- players use 2222 for `ops`, once they have the credential the
smuggling attack reveals).

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
