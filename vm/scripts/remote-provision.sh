#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build of BOTH of this
# box's original hosts (frontproxy, a deliberately naive HTTP reverse
# proxy with a real CL.TE request-smuggling bug; admin-api, an
# internal-only admin tool with the real SSH foothold + GTFOBins
# privesc) onto this one guest -- a direct translation of
# docker/frontproxy/app.py + docker/admin-api/app.py (see
# ctf-orchestrator/boxes-src/cloudbreak-master-frontdoor/docker/).
#
# MULTI-HOST -> SINGLE-VM DESIGN NOTE (same pattern as
# domainzero-master-twosites' own vm/README.md -- read that first if
# this is your first multi-host box): the Docker/K8s build needs
# frontproxy's own blind TCP relay (RELAY_LISTEN_PORT=2222 inside
# app.py) purely because admin-api has no published port of its own
# under either backend -- without it, a real external player would
# have no network path to admin-api's sshd at all. A single VM has no
# such restriction: admin-api's own sshd just listens directly on port
# 2222 (a SECOND sshd instance, scoped to the "ops" account only) on
# this one guest, published the normal way. frontproxy's own relay
# thread is therefore DISABLED below (its code is left in app.py,
# simply never started) so it doesn't fight the real sshd for that
# port. The actual challenge -- the CL.TE smuggling bug in frontproxy's
# HTTP reverse-proxy logic -- is NOT simplified at all; that logic is
# deployed completely unmodified.
#
# admin-api's own HTTP app is bound to 127.0.0.1 ONLY (not 0.0.0.0) --
# in the Docker build "never published" is enforced by container
# network isolation; a single VM has no such boundary, so loopback-only
# binding is what actually keeps admin-api unreachable except through
# frontproxy's own forwarding here.
#
# NOT safely re-runnable in a meaningfully different way twice (user/
# sudoers setup is idempotent, but re-running is untested) -- rebuild
# the disk from scratch (create-disk.sh --force) to retry after a
# failure.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other box in this series.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

flag() { python3 -c "import sys; sys.path.insert(0,'/tmp/app'); from generate_flags import flag_for; print(flag_for('$CTF_SECRET', $1))"; }

OPS_SSH_PASSWORD="NimbusOps-Patch-Me-2026!"  # matches admin-api app.py's own OPS_SSH_PASSWORD constant

echo "========================================================="
echo "== PART 1: admin-api -- internal admin tool + SSH foothold"
echo "========================================================="

sudo mkdir -p /opt/shared /opt/app
sudo cp /tmp/app/generate_flags.py /opt/shared/generate_flags.py
sudo cp /tmp/app/admin_api_app.py /opt/app/admin_api_app.py

echo "== Binding admin-api to loopback only -- in the Docker build this is =="
echo "== enforced by container network isolation; a single VM has no such =="
echo "== boundary, so loopback-only binding is what keeps it unreachable =="
echo "== except through frontproxy's own forwarding here. =="
sudo sed -i 's/("0.0.0.0", LISTEN_PORT)/("127.0.0.1", LISTEN_PORT)/' /opt/app/admin_api_app.py

sudo id -u svc >/dev/null 2>&1 || sudo useradd -m -s /usr/sbin/nologin svc
sudo id -u ops >/dev/null 2>&1 || sudo useradd -m -s /bin/bash ops
echo "ops:${OPS_SSH_PASSWORD}" | sudo chpasswd

sudo tee /etc/systemd/system/cb-admin-api.service >/dev/null <<EOF
[Unit]
Description=cloudbreak-master-frontdoor -- admin-api internal tool
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/app/admin_api_app.py
WorkingDirectory=/opt/app
Environment=CTF_SECRET=${CTF_SECRET}
Restart=always
User=svc

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now cb-admin-api

echo "== ops's SSH foothold (flag 6), the privesc hint (flag 7, readable =="
echo "== without sudo -- that's the hint being found, not the exploit), and =="
echo "== the GTFOBins 'env' escalation chain (flags 8-10) =="
flag 6 > /tmp/user.txt
sudo mv /tmp/user.txt /home/ops/user.txt
sudo chown ops:ops /home/ops/user.txt
sudo chmod 600 /home/ops/user.txt

cat > /tmp/notes.txt <<EOF
To-do:
- Ops left passwordless sudo on 'env' for a one-off deploy wrapper years
  ago and never got around to scoping it down. GTFOBins has the escape
  for this one if I ever forget: sudo env /bin/sh.

Flag 7: $(flag 7)
EOF
sudo mv /tmp/notes.txt /home/ops/notes.txt
sudo chown ops:ops /home/ops/notes.txt
sudo chmod 644 /home/ops/notes.txt

echo "ops ALL=(ALL) NOPASSWD: /usr/bin/env" | sudo tee /etc/sudoers.d/ops >/dev/null
sudo chmod 440 /etc/sudoers.d/ops

sudo mkdir -p /root/secret
cat > /tmp/audit.log <<EOF
[audit] ops's sudo 'env' rule has never been scoped down since it was
[audit] added for the one-off deploy wrapper mentioned in notes.txt

Flag 8: $(flag 8)
EOF
sudo mv /tmp/audit.log /root/secret/audit.log
sudo chown root:root /root/secret/audit.log
sudo chmod 600 /root/secret/audit.log

cat > /tmp/checkpoint.txt <<EOF
Pre-root checkpoint -- if you can read this, the env escalation worked.
root.txt is right next to this file.

Flag 9: $(flag 9)
EOF
sudo mv /tmp/checkpoint.txt /root/secret/checkpoint.txt
sudo chown root:root /root/secret/checkpoint.txt
sudo chmod 600 /root/secret/checkpoint.txt

flag 10 > /tmp/root.txt
sudo mv /tmp/root.txt /root/root.txt
sudo chown root:root /root/root.txt
sudo chmod 600 /root/root.txt

echo "== A SECOND sshd instance on port 2222, scoped to ops only -- this =="
echo "== VM's own representation of 'admin-api's own SSH', distinct from =="
echo "== port 22 (ctfbuilder, key-only, build/provisioning only) =="
sudo mkdir -p /etc/ssh/admin-api
sudo ssh-keygen -q -t ed25519 -f /etc/ssh/admin-api/ssh_host_ed25519_key -N ""
sudo ssh-keygen -q -t rsa -b 3072 -f /etc/ssh/admin-api/ssh_host_rsa_key -N ""
sudo tee /etc/ssh/sshd_config_adminapi >/dev/null <<EOF
Port 2222
HostKey /etc/ssh/admin-api/ssh_host_ed25519_key
HostKey /etc/ssh/admin-api/ssh_host_rsa_key
PidFile /run/sshd_adminapi.pid
PasswordAuthentication no
PubkeyAuthentication no
Match User ops
    PasswordAuthentication yes
EOF
sudo sshd -t -f /etc/ssh/sshd_config_adminapi

sudo tee /etc/systemd/system/sshd-adminapi.service >/dev/null <<'EOF'
[Unit]
Description=admin-api's own sshd (port 2222) -- cloudbreak-master-frontdoor
After=network.target

[Service]
ExecStart=/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config_adminapi
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now sshd-adminapi

echo "========================================================="
echo "== PART 2: frontproxy -- public edge gateway (CL.TE smuggling bug)"
echo "========================================================="

sudo cp /tmp/app/frontproxy_app.py /opt/app/frontproxy_app.py

echo "== Pointing the proxy at admin-api's loopback address (both hosts =="
echo "== are this one guest now) and disabling its Docker-only blind SSH =="
echo "== relay thread -- port 2222 belongs to the real sshd above instead. =="
echo "== The actual challenge, the CL.TE smuggling logic itself, is left =="
echo "== completely unmodified. =="
# Anchored to the exact line -- "BACKEND_HOST = ..." is also a
# substring of "RELAY_BACKEND_HOST = ..." a few lines below, which
# must NOT be touched (it's dead code now, but still).
sudo sed -i 's/^BACKEND_HOST = "admin-api"$/BACKEND_HOST = "127.0.0.1"/' /opt/app/frontproxy_app.py
sudo sed -i '/threading.Thread(target=relay_server, daemon=True).start()/d' /opt/app/frontproxy_app.py

sudo tee /etc/systemd/system/cb-frontproxy.service >/dev/null <<EOF
[Unit]
Description=cloudbreak-master-frontdoor -- frontproxy public edge gateway
After=network.target cb-admin-api.service

[Service]
ExecStart=/usr/bin/python3 /opt/app/frontproxy_app.py
WorkingDirectory=/opt/app
Environment=CTF_SECRET=${CTF_SECRET}
Restart=always
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now cb-frontproxy

echo "Done."
