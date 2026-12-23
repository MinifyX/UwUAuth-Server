# Changelog

Each release gets a section here before its tag is pushed; CI copies the section into the GitHub
release. Versions follow semver; `-beta.N` versions are pre-releases.

## 0.5.0-beta.10

- Container image on the current distroless base (glibc security update, CVE-2026-136270, plus
  OpenSSL and zstd fixes). 0.5.0-beta.9 was tagged but its image stopped at the vulnerability
  scan and was never published; this release contains everything listed for 0.5.0-beta.9 below.

## 0.5.0-beta.9

- UwUSuite Design 2.12.1: Nyu is the painted chibi catgirl now. Her poses (all rights reserved)
  are not part of this repository and come only with the official image (served at `/nyu/`, `UWUAUTH_NYU_DIR`); a build from source shows no Nyu.
  Real errors (server not answering, a broken link, an app sending you to a wrong address) show
  no Nyu, only text.
- UwUAuth has its own app icon, an ID card on a clip; it is the favicon and sits in the bar.
- Notes at the bottom follow the suite's rules: errors stay until closed, the same note counts up
  (×2), several stack. They stay reachable while a dialog is open.
- Dialogs, switches, segmented choices, the password field and the name in the bar are the
  suite's own components now; dialogs get an X to close.
- Times like "vor 3 Min." keep their width while they change.
- Security updates of dependencies: lettre 0.11.26 (SMTP command and header injection, panics on
  odd server replies), serde_json 1.0.157, url 2.5.9.

## 0.5.0-beta.8

- Keyboard and screen readers: the eye on the password field can be reached with Tab, the name
  field has focus when the sign-in opens, and "The two do not match" is linked to its field.
- A cancelled passkey prompt no longer shows an error and is offered again.
- Open dialogs make the page behind them inert, and scrolling no longer runs through.
- A "Skip to content" link, and every page has its own title.
- Web UI on UwUSuite Design 1.16.0.

## 0.5.0-beta.7

- Motion: after signing in the portal opens in a circle from Nyu, pages fade in, the numbers on
  the overviews count up and their tiles come in one after the other, and the active row in the
  side list slides to the page you pick. All of it holds still with reduced motion.
- Enter in a text field no longer submits while an input method is still composing.
- Web UI on UwUSuite Design 1.15.0.

## 0.5.0-beta.6

- People without a picture get a blob (blobatar) instead of initials, the same one for the same
  username everywhere in the web UI; it moves on hover and holds still with reduced motion.
- Web UI on UwUSuite Design 1.13.0.

## 0.5.0-beta.5

- `/healthz` follows the suite format: besides `ok`, `version` and `database` it answers with
  `status` and `checks.database`, and with 503 when the database does not respond.

## 0.5.0-beta.4

**0.5.0-beta.3 did not start on processors without AVX; this one does.** The amd64 image of
0.5.0-beta.3 was built with a compiler that used AVX on its own, and the server ended with
"illegal instruction" as soon as it opened its database, for instance in a VM with QEMU's plain
CPU. `update.sh` put the version from before back by itself, so nothing was lost. The image is
built as before again, and CI now starts it on a processor from 2008.

Everything else is what 0.5.0-beta.3 brought, below.

## 0.5.0-beta.3

**A new look, and a security audit with everything it found fixed.**

The portal and the admin portal now follow the UwUSuite design: its colours, UwU Sans, its icons
and Nyu from `@uwusuite/design`, a side bar that becomes a drawer on small screens, and a choice
of text size in the profile. Keyboard and screen reader use got better along the way: the focus
ring is visible everywhere, the drawer keeps the focus, and segmented controls move with the
arrow keys.

The audit went over all crates, the web app, the image, the scripts and CI. Eight findings of
medium and twenty-one of low severity are fixed, one of low severity is open (a backup is held
in memory while it is downloaded); the report is
[docs/security-review-0.5.0-beta.3.md](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/security-review-0.5.0-beta.3.md).
What you may notice:

- UwUAuth asks "is it you?" again in more places: changing an app's addresses, consent or
  forward-auth hosts, pairing codes, SCIM, and making admins by invitation, by group or directly.
- A group that requires a second factor now also holds for sessions that were open already: at
  sign-in to apps, at forward auth and when tokens are renewed.
- Rights that come through nested groups count everywhere: a manager cannot put somebody into a
  group that makes admins, and an invitation ends when the admin who made it is no admin any more.
- A SCIM token stays with the address it was given for: moving SCIM to another host or port needs
  the token again, and new SCIM addresses are on one of the app's own ports.
- LDAP: binds end when the password, the app password or the group rule behind them changes, and
  pages with photos hold at most 100 entries.
- When too many sign-ins wait at once, the server answers `503 temporarily_unavailable` rather
  than keep more of them in memory.

**Images and release files are signed.** CI signs the image and `install.sh`, `update.sh`,
`compose.yaml` and `env.example` with [cosign](https://docs.sigstore.dev/), without a key of its
own. `install.sh` and `update.sh` check the image they pulled when `cosign` is installed and
stop when the signature is wrong; without `cosign` they say so and go on. How to check by hand:
[docs/deployment.md](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/deployment.md#signatures).

Also: SQLite is newer (rusqlite 0.41, for RUSTSEC-2026-0459), and the image has a newer base
with the fixed zlib.

## 0.5.0-beta.2

**SCIM finds a person an app already knows by UwUAuth's id first.** When an app answers `409`
to a new person, UwUAuth now looks them up by `externalId` before `userName`, and never takes
over an account there whose `externalId` belongs to someone else — that person is reported as
an error instead. Before, a person whose address matched someone else's account in the app
could be tied to it, and changing an address could leave a person unmanaged there, so that
disabling them never reached the app.

## 0.5.0-beta.1

**Forward auth: UwUAuth guards apps that have no sign-in of their own.** Caddy, Traefik, nginx
and Nginx Proxy Manager ask UwUAuth before every request; people sign in once and the same
groups, time windows and second-factor rules as for OpenID Connect apply. Setup for each proxy:
[docs/forward-auth.md](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/forward-auth.md).

- *Apps → New app → Forward auth*: one or more protected addresses (`host[:port][/path]`), who
  may in and whether a second factor is needed. The most specific address wins; a host no app
  has is turned away.
- `/uwu/v1/forward-auth` (Caddy, Traefik, Nginx Proxy Manager) and `/uwu/v1/forward-auth/nginx`
  (`auth_request`) answer 200 with `Remote-User`, `Remote-Groups`, `Remote-Email` and
  `Remote-Name`, send people who are not signed in to the login and back, and answer 403 with an
  event in the log when someone may not in.
- *Settings → Cookie domain* lets the forward-auth cookie reach every host under a domain; off
  by default. Signing out, ending sessions and password changes take effect at once.
- Templates for **Synology DSM** and **Technitium DNS**.
- The interop tests run the whole flow against a real Caddy.
- Dependencies: rustls 0.23.46, rustls-webpki 0.103.16, webpki-roots 1.0.11 and tokio 1.54.1,
  for RUSTSEC-2026-0346 to -0349, -0381, -0382, -0383 and -0386.

## 0.4.0-beta.1

**Pairing with the UwUSuite.** UwUMail, UwULock and the suite's other servers connect with a
code instead of copied client IDs, secrets and redirect addresses — and get the people who may
use them over SCIM. This is UwUAuth's side; each suite app brings its side in its own release
(UwULock Server 0.6 first). How it works, down to the wire: [docs/suite.md](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/suite.md).

- *Apps → Pair a UwUSuite app*: pick who may use the app and who is its admin, get a code
  (`7KQ4-M2XD-9HFT`, once, 15 minutes) and a QR code. The dialog notices when the app took it.
  Open codes can be withdrawn.
- `POST /uwu/v1/pair` makes the app a confidential OpenID Connect client with PKCE and no
  consent screen, maps its roles to groups (claim `roles`) and answers with issuer, client ID,
  secret and a SCIM token. Guarded by rate limits (10 tries per address, 60 in all per 15
  minutes), codes compared in constant time and used up in the same transaction.
- **SCIM push**: the people who may use an app go there as users (disabled there when they may
  no longer, deleted when they are gone for good), its groups with their members; only changes,
  in the background. Works for any app with a SCIM address and token, not only suite apps.
- A paired app's page shows its icon, program, roles (each with the groups that get it) and how
  syncing goes; every app's page can now map groups to roles. "My apps" shows suite apps' icons.
- `/uwu/v1/server` says `"product": "UwUAuth"` (was `UwUAuth Server`), `pairing` and `scim`;
  `/.well-known/uwusuite` tells a suite app that knows only the domain where UwUAuth is.

## 0.3.0-beta.1

**People, and three ways for apps to sign them in.** The first release to use: user management,
OpenID Connect and LDAP, together as one beta. Try it at home before anything depends on it.

**People and groups**

- People with a trash (30 days), nested groups with owners, `admins` and `everyone` from the
  start, extra fields per person, POSIX numbers, pictures, CSV and JSON import and export.
- **Invitations** by link and QR code, once, for seven days, groups preselected, by mail when
  there is a mail server. `install.sh --admin` prints the first admin's.
- **Signing in** with passkeys (also offered in the name field), passwords by NIST's rules
  (Have I Been Pwned by k-anonymity, off unless turned on), an authenticator app and recovery
  codes, a second factor required per group, sessions and devices to sign out of, "forgot
  password", a soft lock after wrong passwords, a mail about new devices.
- **Kids' accounts**: managers for people or groups, accounts without an address, a setup link
  as a QR code for the kid's tablet, time windows.
- **The self-service portal** for everybody and **the admin portal** at `/admin`: a first-run
  assistant (family or office), settings with a test mail, the event log in sentences, the
  server log, backups, API tokens for scripts (`docs/api.md`), import and export.
- CLI commands to get back in without a working admin: `invite`, `admin`, `reset-password`,
  `reset-two-factor`.

**OpenID Connect and OAuth 2**

- Authorization code with PKCE, refresh tokens that rotate (and revoke their whole family when
  one is used twice), client credentials, the device flow for TVs and command lines, userinfo,
  introspection, revocation, RP-initiated and back-channel logout. ID tokens RS256 or ES256.
- Apps in the admin portal from templates (Nextcloud, Immich, Jellyfin, Home Assistant,
  Forgejo/Gitea, Grafana, Paperless-ngx, Proxmox, Portainer, Audiobookshelf, Open WebUI), the
  secret shown once. Per app: allowed groups, time windows, a second factor, consent.
- "My apps" in the portal, with the access one gave and can take back.
- Apps that register themselves (RFC 7591), only with a token an admin made.
- Tested against Grafana, Forgejo and Nextcloud in a real browser.

**LDAP in the style of Active Directory**

- Off unless turned on; for your own network. LDAPS and StartTLS with the server's certificate.
- The same people and groups as `inetOrgPerson`/`posixAccount` and as AD's `user`/`group` at
  once, nested groups with `LDAP_MATCHING_RULE_IN_CHAIN`, paged results, AD's reasons for a
  refused bind.
- Accounts for apps in the admin portal; people bind with their password or an app password
  and see only themselves and their groups. Password changes with `ldappasswd` or AD's
  `unicodePwd`.
- Tested with SSSD on every build and with Nextcloud before releases.

**Security.** Three reviews of all of the above before this beta; what they found and what was
done is in [docs/security-review-2026-09.md](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/security-review-2026-09.md).

## 0.0.1

**The frame.** Nothing to sign in with yet — this release is the ground the rest is built on, and
the proof that building, testing, publishing, installing and updating work end to end. What comes
next, step by step, is in the [plan](https://github.com/MinifyX/UwUAuth-Server/blob/main/docs/plan.md).

- **One container, one volume.** A Docker image for amd64 and arm64, running as an unprivileged
  user on a read-only file system without any Linux capability.
- **TLS three ways**: a certificate from Let's Encrypt that the server gets and renews itself
  (port 443 only), certificate files that are read again when they change, or plain HTTP behind
  a reverse proxy.
- **`install.sh` and `update.sh`**: from an empty machine to a running server, also next to a
  proxy that runs in a container; updates with a backup first and the old version back if the
  new one does not come up. Channels `latest`, `beta`, `edge`.
- **The database**: SQLite with numbered schema steps, a backup every night and before every
  update (the newest seven kept), and `restore` to put one back.
- **`/healthz`, `/alive`** and **`/uwu/v1/server`**, which tells other programs that a UwUAuth
  answers here and which protocols it speaks — none yet.
- **A page of its own** at `/`, in German and English, light and dark, with Nyu as an ID badge.
