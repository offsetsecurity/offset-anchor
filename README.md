# Offset Anchor

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/offset-anchor)

**NIST SP 800-53 Rev. 5** compliance software that runs on your own server. No cloud
account, no per-seat pricing, and nothing leaves the machine you install it on.

This repository is the whole product: the application, the framework content,
and everything needed to build the installers. Nothing is fetched from
anywhere else.

Baselines and tailoring, organisation-defined parameters, and a Get ready plan that follows the Risk Management Framework from a system boundary to an authorisation. Every control carries a plain explanation with NIST's own wording kept underneath.

Every Offset product has HTTPS, backups and restore from the screen, an audit
trail, reminder emails, signed one-click updates, and a Forgot password flow
for administrators.

> Offset Anchor is not affiliated with, endorsed by, or certified by
> NIST.

![Offset Anchor dashboard](docs/screenshots/dashboard.png)

![Offset Anchor control register](docs/screenshots/controls.png)

<sub>Screenshots from the current release, filled with the built-in example data. The people and the company are made up.</sub>

## Try it online

Click **Deploy on Railway** above to get your own copy running online in a few minutes. No terminal and no settings to fill in.

1. Click the button and sign in to Railway, for example with your GitHub account.
2. Click **Deploy** and wait two or three minutes.
3. Open the web address Railway shows and create the first administrator account.

Railway charges for hosting after its free credit runs out; Offset Anchor itself is free. On Railway's free plan the copy sleeps when no one is using it, and stops if the monthly free credit runs out. For real use, install it on your own server from the downloads below.

> **About Railway.** Offset Security has no partnership with Railway and does not promote it. We point to it only because it is a quick, easy way to try our products, and it takes a few minutes. Railway is a separate company with its own terms, charges and data handling. Whether you keep real or production data there is your own decision. For real use, we recommend installing on your own server.

## Download it

**[Releases](../../releases)** — take the newest one.

| | |
|---|---|
| Windows | `OffsetAnchor-<version>-setup.exe`. It carries its own Node, so the machine needs nothing else |
| Linux | `offset-anchor-<version>-linux-x64.tar.gz`, then `sudo ./install.sh anchor` |
| Docker | `docker pull ghcr.io/offsetsecurity/offset-anchor` |

On Docker, pull the updater beside it so an administrator can install updates
from Settings:

```bash
docker pull ghcr.io/offsetsecurity/offset-anchor
docker pull ghcr.io/offsetsecurity/offset-anchor-updater
```

Then copy `deploy/docker/env.example` to `.env`, fill in the two secrets it
asks for, and run `docker compose up -d`.

[INSTALL.md](INSTALL.md) covers installing properly: HTTPS, backups, ports and
what to do when something goes wrong. [docs/user-guide.md](docs/user-guide.md)
covers using it.

## What a customer gets

| | |
|---|---|
| Windows | An installer that carries its own Node. No prerequisites |
| Linux | A tarball installed as systemd services |
| Docker | `ghcr.io/offsetsecurity/offset-anchor` |

An installed copy checks that same Releases page for updates, and an
administrator installs them from Settings.

## Working on it

```bash
corepack enable                 # pnpm ships with Node 24
pnpm install
cp .env.example .env            # fill in SESSION_SECRET and FIELD_ENC_KEY
pnpm migrate                    # creates the schema, a SQLite file
pnpm dev                        # http://localhost:8080
```

No database to install. `pnpm test` runs the suite; the end-to-end half needs
`E2E_DATABASE_URL` pointed at a throwaway file.

### Layout

```
apps/api/       the API, worker and updater
apps/web/       the screens
packs/anchor/   the framework: 1,014 controls, their explanations,
                Get ready, the sample library and the help pages
deploy/         Dockerfile, compose, the Windows and Linux builds, releasing
docs/           what it is, how it works, how to install it
```

**The framework content is data, not code.** `packs/anchor/pack.json` decides
which screens appear, so changing the wording of a requirement never means
touching the application.

## Releasing

Push a version tag and GitHub builds the Windows installer, the Linux bundle
and the images, signs one manifest naming all of them, and publishes it to
its own Releases page:

```bash
git tag -a v0.2.0 -m "What changed, in a sentence or two"
git push origin v0.2.0
```

See [docs/dev/releasing.md](docs/dev/releasing.md) for the one-time setup, and
what to do when a release goes wrong.

## Licence

Free and open source, under the [Apache License 2.0](LICENSE).

---

**Offset Security** — Offset Risk. Enable Growth.
