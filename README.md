# Cloudbreak Pipeline -- Front Door

![banner](banner.jpeg)

**Difficulty: Master tier.** The fourth box of **Cloudbreak
Pipeline**, a new 8-tier red-team game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating cloud-native/DevOps-flavored red-team
engagement against the fictional "Nimbus Freight" logistics startup.

This box: a real HTTP request-smuggling (CL.TE) desync against a
hand-rolled front proxy (`frontproxy`) reaches an internal-only admin
API (`admin-api`) the proxy is supposed to block direct access to.
`frontproxy` also runs a published raw TCP relay on port 2222
straight through to `admin-api:22` -- a real bastion/jump-host
pattern -- so the SSH foothold and GTFOBins (`env`) privilege
escalation to root are reachable over the box's own published ports
alone, with no shell access to any container required at any point.
10 real flags, no decoys.

> "THE THING MEANT TO PROTECT IT IS THE THING THAT LETS YOU IN." —
> Dana Okafor's note on Ticket 4, in the original all-caps; see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/frontproxy/`, `docker/admin-api/`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a
git submodule under its own `boxes-src/cloudbreak-master-frontdoor/`.

To build and run it standalone for testing, build both images and run
them on a shared user-defined bridge network with `admin-api` given
the network alias `admin-api`:
```bash
docker network create cb-frontdoor-test
docker build -t ctf-boxes/cloudbreak-master-frontdoor-admin-api:latest -f docker/admin-api/Dockerfile .
docker run -d --name admin-api --network cb-frontdoor-test --network-alias admin-api \
    -e CTF_SECRET=<any-string> ctf-boxes/cloudbreak-master-frontdoor-admin-api:latest

docker build -t ctf-boxes/cloudbreak-master-frontdoor-frontproxy:latest -f docker/frontproxy/Dockerfile .
docker run -d --name frontproxy --network cb-frontdoor-test \
    -e CTF_SECRET=<any-string> -p 80:80 -p 2222:2222 \
    ctf-boxes/cloudbreak-master-frontdoor-frontproxy:latest
```

## More

- [`STORY.md`](STORY.md) — the in-universe case file
