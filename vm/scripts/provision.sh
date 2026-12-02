#!/usr/bin/env bash
# provision.sh — runs ON THE HOST. Copies both original hosts' own app
# source (frontproxy's smuggling-vulnerable proxy; admin-api's HTTP
# tool + the real generate_flags.py both import) and
# remote-provision.sh into the VM and runs it there.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2224
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

echo "== Waiting for SSH =="
for i in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "$HOST" 'echo ok' >/dev/null 2>&1; then
    echo "SSH is up."
    break
  fi
  sleep 5
  [ "$i" -eq 60 ] && { echo "VM never came up over SSH after 5 minutes." >&2; exit 1; }
done

echo "== Waiting for cloud-init to fully finish =="
ssh "${SSH_OPTS[@]}" "$HOST" 'sudo cloud-init status --wait'

RELEASE_SECRET=$(cat ../organizer/release-secret.txt)

echo "== Copying frontproxy's and admin-api's own app source, and remote-provision.sh =="
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p /tmp/app'
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/frontproxy/app.py "$HOST:/tmp/app/frontproxy_app.py"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/admin-api/app.py "$HOST:/tmp/app/admin_api_app.py"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../flags/generate_flags.py "$HOST:/tmp/app/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/remote-provision.sh "$HOST:/tmp/"

echo "== Running remote-provision.sh =="
# RELEASE_SECRET is passed over the SSH session's environment only --
# never written into remote-provision.sh itself (that file is public).
ssh "${SSH_OPTS[@]}" "$HOST" "RELEASE_SECRET='$RELEASE_SECRET' bash /tmp/remote-provision.sh"

echo "Done. Next: ./scripts/verify.sh"
