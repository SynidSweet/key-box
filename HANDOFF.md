# HANDOFF — codebase map and build state

Read this first, then `docs/spec.md`. It serves whoever builds next (mission control's pipeline; no session that knows the history
is left): this file and the code are the channels. REWRITE it (never append) when you finish; an unchanged file is stale.

## Where things stand

Release v2 is tag `v2` (`e1960a1`); main has moved on since: the journeys, the release download, `pending-watch`, `paste-guards`
(revision 8), `google-jwks` (revision 9), every revision 6 pool unit (`spare-store` to `spare-daily`, see Remaining 1), spec
revisions 6 to 9. Every spec unit is built; what is left is `probe-rev6` (the owner), a tidy unit, the design notes and release v3
(Remaining 1). Release v2 is the box on a Raspberry Pi 3 B+
(1 GB, arm64, Ubuntu Server 24.04 raspi image) reached over Tailscale at `keybox.tail09a879.ts.net`: phone pages on `https://<host>:8443`,
machine API and relay on `https://<host>` (443). The owner has not done the first boot yet; nothing has run on the real Pi.

Release v2: tag `v2` is commit `e1960a1c8e17db1fbfb3816c86aa0e572b02b399`, content hash H `0c3e893542ec55a001be0fc6291a3075760cc8b814858e3bf0f6dbcf31fc8469`
(563 files), time floor `1794761629`. The release asset `user-data` is `deploy/cloud-init.yaml` with five value lines filled
(`scripts/render-user-data.ts`); H comes from `scripts/release-hash.sh`; `scripts/vm-acceptance.sh` booted that exact file twice in an offline
VM, 9/9 checks passed. Release v1 (`f68e398`, Oracle era) is superseded. A new release repeats those three steps.

`src/main-core.ts`: `startCore(env, runtime)` (exported; `main()` is `startCore` plus SIGTERM/SIGINT) serves the machine API, the share
file and, when `KB_DOMAIN` is set, the phone app, approvals, the real `TrustPort`, the update intake and rotation (key routes, paste,
deliveries, the hourly tick, the daily reconcile). `KB_DOMAIN` now holds the full Tailscale host; `trust.json` keeps its field `domain`.

The registry (`createRegistry`, `src/platforms/registry.ts`) holds `anthropic`, `elevenlabs`, `google`, `openai`, `stripe`, `supabase`,
`vercel`. Google is the identity half (KBOX-55 box-made signing key) and the API-key adapter (KBOX-59); since `google-jwks` the box uploads
its own JWKS to the Workload Identity Federation provider through `iam.googleapis.com` (`src/platforms/google/jwks-publish.ts`:
published while a key is issuing, withdrawn while it is revoking). The real provider PATCH and its scope are UNVERIFIED until a real
Google project exists.

Executors wired in `startCore` (the `executors` map): `install_update`; `rotate_key`, `add_key` and `delete_key` (all three via
rotation, `viaRotation`); `set_schedule` and `demote` (KBOX-60, `src/shell/key-executors.ts`); `set_allow_rules` (KBOX-61); the Vercel
operations (KBOX-26: `vercel_set_domain` and `vercel_set_team_setting` are approvals; project creation is a direct route).

Deleting a key (KBOX-62, S-816): the approved `delete_key` opens a deletion (`key-delete.ts`, `delete-run.ts`, ledger `deletion-store.ts`,
meta.db migration 3); it ends the key, waits until the platform refuses every live generation twice, then erases; it never gives up.

KBOX-60's crash rule: at start (`openApproveCore`, before anything is served) every `approved` approval with no recorded result is
recorded `failed` / `interrupted` with one `box.notice` and never re-run, except `install_update`, `rotate_key`, `add_key` and
`delete_key`, which resume themselves (`RESUMES_ITSELF`, `src/shell/approve-core.ts`).

Spec: `docs/spec.md` (Revision 5 is the Pi and Tailscale move, KBOX-63..67; Revision 6 the spare key pool for Anthropic and Stripe,
KBOX-68..74; Revision 7 the release asset host; Revision 8 the paste guards and watched pending values; Revision 9 the box key's JWKS
upload to Google, which settles `google-jwks`; units: the Build units table at
the end for the earlier revisions, and each later revision's own list in its section). Setup guide for the owner:
`docs/setup-checklist.md`. The lane that built v2 (`api-keys-design`) handed over on 2026-11-17; its design
(`briefs/pi-tailnet.spec.md`, cited by the spec as "design 3.x") and unit verdicts are in `/home/petter/.local/share/lanes/key-box/`,
outside the repo.

## Codebase map

- Root: `package.json` (dev dependencies only: `typescript` 6.0.3, `@types/node` 24.19.2, exact; no runtime dependencies),
  `tsconfig.json`, `runtime.lock` (Node 24.11.1 and Caddy 2.10.2 arm64 pins), `docs/spec.md`, `docs/setup-checklist.md`,
  `docs/probes/<id>.md` (one probe report per adapter), `loop/gate.sh` + `loop/probes/arch.sh`.
- `scripts/` (release tooling, not in the running box): `release-hash.sh` (H of a commit as the bootstrap computes it, cross-checked with
  `src/pure/release-hash.ts`), `release-hash-tree.ts`, `render-user-data.ts` (cloud-init plus five values; `src/pure/release-userdata.ts`),
  `vm-acceptance.sh` (hermetic offline VM boot of a `user-data`, needs `/dev/kvm` and docker, about 20 minutes).
- `src/ports/` (interfaces of design 5.1): `vault`, `audit`, `meta` (+TokenStore), `events`, `private`, `clock`, `random`,
  `issuer` (Issuer, KeyLister with `listAt`, Verifier), `destination` (Destination, Redeployer, `DestinationKit`), `relay-profile`,
  `platform` (`PlatformEntry`: id, issuer, lister, relay or denyOnly, verifier, keyPageUrl, shape, destinations, `hosts`, `location`,
  `boxKey`, Vercel `operations`, required `unverified`), `http` (`AdapterHttp`), `approvals`, `notifier`, `push`, `trust`, `share`,
  `minted`, `types`.
- `src/pure/` (no I/O), by concern:
  - Approvals and proofs: `webauthn`, `cose`, `challenge` (every challenge; shared with kb-install), `actions` (closed `Action` union),
    `slots`, `words`, `codes`, `tokens`, `canonical`, `schemas`, `errors`, `address`, `lent`, `pushcrypto`, `pushsub`.
  - Host and time: `box-origins` (the only place that composes an origin: `pagesOrigin`, `machineOrigin`, `relayUrl`, `oidcIssuer`),
    `host-name` (`sameHostName`, the one node-name comparison), `time-gate` (`TIME_OK_FILE`, `/run/keybox-time/ok`), `bench` (the Pi's
    budgets), `qr` (QR encoder, byte mode, level M, versions 1-10, half-block text for tty1).
  - Update: `tar`, `release-hash`, `release-userdata`, `runtime-lock`, `install-request`, `kept-proof`.
  - Relay: `target-parse` (`relayAddressOf`), `rule-match`, `profile`, `registry-entry`, `platform-shape`, `destination-kind`,
    `proposal-vet` (`vetAction(registry)`; `vetWired` refuses a kind with no wired executor), `scanner`, `forms`, `lend-protocol`,
    `relay-errors`, `egress-policy`, `location` (KBOX-57), `project-host`.
  - Rotation: `rotation-machine`, `scheduler`, `class` (class never lowered, KBOX-16), `spares` (the pool's statuses and ids,
    KBOX-68). Share: `coverage`, `share-build` (format v4).
- `src/shell/` (adapters and wiring), by concern:
  - Kernel: `core.ts` (`openCore`: meta.db, audit, events, vault, control routes; writes `box_info.oidc_issuer` when a domain is set),
    `db` (`synchronous=FULL`), `meta`, `meta-schema`, `migrations` (additive only, KBOX-56), `audit`, `events`, `vault-fs`, `http`,
    `routes-control` (incl. `GET /api/bootstrap-facts`), `private-db`, `clock`, `random`, `facts-file` (the one writer of the facts file).
  - Approval half: `approve-core` (`openApproveCore`), `approvers`, `approvals`, `tokens`, `routes-approve`, `push`, `push-transport`,
    `console` (root side of the setup and recovery codes).
  - Update: `updater` (core's intake, `POST /api/updates`; at intake it downloads each new pinned binary through `binary-fetcher`,
    checked by `src/pure/binary-download.ts`), `trust-installer` (real `TrustPort`), `installer` + `safe-open` + `systemd`
    (kb-install's root half; `systemd.ts` has `selfCheck` and `joinCheck`), `update-rehearsal` (kb-bench's rehearsal).
  - Relay: `relay-http` (kb-relay; `src/main-relay.ts`), `lend-core` + `lend-socket`, `minted-values`, `egress` + `egress-system` (the one
    outbound gate; hosts from the registry and `deploy/egress-hosts.json`), `adapter-http`.
  - Rotation: `rotation.ts` (`openRotation`: the one wiring), `orchestrator`, `reconcile`, `revoke-confirm`, `proof-watch` (KBOX-51 step
    10: the one exit from `grace`), `rotation-store`, `rotation-ports`, `platform-source` (registry to kits; master chosen by KBOX-57),
    `key-routes` (`/api/keys`, `/api/rotations`), `deliveries`, `paste`, `new-key`, `held-values` (revision 8's paste guards: a
    paste of a value the box already holds, or of the wrong kind, is refused before the verifier).
  - Spare pool (KBOX-68..74): `spare-store` (table `key_spares`, meta.db migration 4; every `key_spares` statement lives here, a
    source-scan test holds that; in-transaction writers the rotation and deletion stores call; `liveSpareRows` for the relay
    scanner), `spare-ending` (the deletion's ender for spares), `spare-paste` (KBOX-69's per-value checks, binding and store, behind
    one in-process lock; the paste task itself stays in `paste.ts`, whose shared checks moved to `paste-checks.ts`), `spare-take`
    (KBOX-71: step 3 of a run of origin `spare` behind the orchestrator's `SpareTaker` port: claim, activate, duplicate guard, verify,
    store through `putSpareGen`, give back on a rollback with no push; the tick's `SpareSweep` releases spares of ended runs and
    deletes taken spares' files after the promote), `spare-settle` (KBOX-72's settle job: keeps bound Anthropic spares inactive;
    step 0 verifies, step 4 undoes a wrong binding and, if the reactivation never answers, audits `spare.undo_failed` with the id;
    started only by the tick and a holding submit, joined not doubled; `stop()` ends after the current spare; `idle()` waits for it,
    scheduler waits included, so a test on `FakeClock` must advance or stop first; `Rotation.settle` starts it without the tick),
    `spare-upkeep` (KBOX-73: low water, which opens `add_spares` through `paste.open` as the box, and the tick's `lost`, proven-file
    and `key_gone` parts; the proof of dead spares is in `proof-watch.ts`, which never ends a spare whose value a stored key holds in
    a generation file, `valueInUse` in `held-values.ts`, and never settles a `key_gone` row), `spare-daily` (KBOX-73: the daily pool
    check after each daily reconcile, the rebind, live spares; every write compares on status, state and id as read; a binding settle
    step 4 undid is final, `key_spares.bind_undone_at`, meta.db migration 5) and `spare-binding` (KBOX-69 step 6's matching and
    two-way check, shared by the paste and the rebind). `rotationSourceOf` (`rotation-ports.ts`) is the one place that decides `issuer`,
    `paste` or `spare` for a key; `mayHoldOrphan` (`orchestrator.ts`) is the one predicate for resume and retake. The `SpareControl`
    port is in `src/ports/issuer.ts`; Anthropic's adapter is `src/platforms/anthropic/spares.ts`. `hintMatches` is in
    `src/pure/key-hint.ts`.
  - Deletion: `key-delete` (the check, executor, page facts, start-up settle), `delete-run`, `deletion-store`.
  - Executors and identity: `key-executors`, `vercel-routes` (`POST /api/vercel/{projects,domains,settings}`), `box-keys`,
    `identity-routes`, `grant-checks`. Share: `share-source`, `share-writer` (`GET /api/share`, `share.version`).
- `src/cli/` (root and boot-time programs, all run from `/opt/keybox/current` by source): `kb-install` (KBOX-6; refuses everything until the
  time gate file exists), `kb-code` (modes `setup`, `recovery`, `boot`; codes to tty1 only, address as text and QR), `kb-join` (KBOX-64:
  modes `join`, `ready`, `--self-check`: authenticated time, Tailscale join, name check, writes the time gate and the `join` facts; `ready`
  waits for the certificate on :8443 and records start times and memory), `kb-bench` (first-start unit costs and update rehearsal).
- `src/platforms/`: `registry.ts` (`createRegistry(deps)`, one line per adapter; `createRelayRegistry` is kb-relay's; `REGISTRY` is the same
  list with the refusing client, still imported by `test/registry.test.ts`, `test/unverified-probes.test.ts`, `test/main-core.test.ts` and
  `test/delete-key.test.ts`) and one folder per adapter, each with an `unverified.json` (ids its probe report marks STILL UNVERIFIED):
  - `anthropic`, `stripe`: paste-only (no issuer; the entry states its own `shape` and `classify`).
  - `elevenlabs`, `openai`: issuer, lister, verifier, relay profile. `supabase`: project-host relay profile, personal access token (KBOX-58).
  - `vercel`: env destination, redeployer, `operations.ts` and `team-settings.ts` (KBOX-26).
  - `google`: identity half (`oidc`, `minter`, `grant-check`, `signing-key`, `jwks-publish`) and the API-key adapter (`issuer`,
    `lister`, `verifier`, `secret-destination`, `relay`).
  Each entry states `hosts` (exact DNS names its own calls reach; the egress gate refuses any other host for caller `adapter`).
  The registry check refuses an issuer-less entry with both or neither of `shape` and `classify`; a paste-only key is never `ordinary`.
- Adapter HTTP: `AdapterHttp.request({method, url (absolute https), headers?, body?, timeoutMs?})` returns `{status, headers, body}`.
  Every status (3xx never followed) is an answer; only a transport failure rejects, as `HttpTransportError`. `HTTP_TIMEOUT_MS` 30 s, body
  cap 8 MiB. `createAdapterHttp` is caller `adapter` over the egress gate; `main-core` builds the gate lazily (`createLazyEgress`).
  Test kit: `test/kit/adapter-http.ts` `adapterHttpTo(target)` sends each request to a loopback `fakePlatform()`.
- Relay address (KBOX-13, KBOX-32): `https://<host>/r/<keyref with each "/" written "~">` (`relayAddressOf`, `src/pure/target-parse.ts`).
- Env names `src/` reads: core `KB_STATE_DIR`, `KB_SOCKET`, `KB_LEND_SOCKET`, `KB_DOMAIN`, `KB_INSTALL_RESULTS`, `KB_CURRENT`,
  `KB_OIDC_AUDIENCE`, `KB_OIDC_PROJECT`; kb-relay `KB_RELAY_SOCKET`, `KB_LEND_SOCKET`, `KB_DOMAIN`; kb-install `KB_STAGING_DIR`, `KB_RELEASES_DIR`,
  `KB_CURRENT`, `KB_TRUST_FILE`, `KB_CODES_DIR`, `KB_INSTALL_RESULTS`, `KB_BOOT_ID_FILE`, `KB_DOMAIN`, `KB_SYSTEMCTL`, `KB_CORE_SOCKET`,
  `KB_RELAY_SOCKET`, `KB_TIME_OK_FILE` (unset means no gate); kb-code `KB_RUNTIME_CONFIG`, `KB_CODES_DIR`, `KB_BOOT_ID_FILE`,
  `KB_TRUST_FILE`, `KB_DOMAIN`; kb-join `KB_DOMAIN`, `KB_TIME_FLOOR`, `KB_TRUST_FILE`, `KB_TTY`, `KB_STATE_DIR`, `KB_INSTALL_RESULTS`,
  `KB_CORE_SOCKET`, `KB_RELAY_SOCKET`; kb-bench `KB_STATE_DIR`, `KB_CURRENT`, `KB_INSTALL_RESULTS`, `KB_TIME_OK_FILE`.
  `KB_FS_ROOT` is only cloud-init's test prefix.
- `src/web/`: the phone app, plain JS under `checkJs` (`app.js`, `setup.*`, `recover.*`, `register.js`, `paste.*`, `sw.js`).
  `src/data/`: `wordlist.txt`, `push-hosts.json`, `credential-shapes.json`.
- `deploy/`: services `keybox`, `keyrelay`, `caddy`, `kb-code`, `kb-install` (+ `.path`), `kb-join`, `kb-ready`, `kb-firewall`;
  `Caddyfile` (`{$KB_DOMAIN}:8443` pages to core, `{$KB_DOMAIN}:443` `/api/*` to core and `/r/*` to the relay; certificates through
  `get_certificate tailscale`); `keybox-nftables.nft` (own table `inet keybox`); `chrony.conf` (NTS only); `resolved-keybox.conf`;
  `tailscaled.defaults`, `tailscale.sources`, `tailscale-archive-keyring.asc`; `keybox-tmpfiles.conf`; `runtime.config.json`
  (`console_device` `/dev/tty1`); `egress-hosts.json` (non-adapter hosts: the push services, `nodejs.org`, `github.com`);
  `cloud-init.yaml` (the Pi bootstrap: ssh purged, hardening, stage-0 time, apt over `https://ports.ubuntu.com`, release download and H
  check, firewall, chrony and tailscale, `kb-bench`, `kb-ready`, the setup code; each step writes `/var/lib/kb-bootstrap/step`).
- Tests: `test/*.test.ts` named for the behaviour (the spec's rule ids are in the test titles); `test/journeys/` (J1 `admin-rotation`, one process because the real
  TrustPort is root's kb-install; J2 `relayed-call`; J3 `ordinary-rotation` in one process with a clock (grace end, `vercel_env`) and
  `rotation-processes` as core and kb-relay processes; J4 `update-install`, installer logic without root; J5 `recovery`, J6 `share`, `process-split` is root-only); `test/contracts/` (one suite per port, run
  against the fake); `test/arch*` (architecture probe); `test/kit/` (shared helpers; add files, do not edit lines; it must not import
  `src/pure/{webauthn,cose,challenge}`); `test/support/*-world.ts` (`approveWorld`, `rotationWorld`, `routesWorld`, `shareWorld`,
  `relay-world`, `install-world`, `delete-world`, `google-world`, `vercel-world`, `lend-world`) and `demo-pages.ts` (a real core, one URL
  printed per page state); `test/browser/phone-run.ts` + `cdp.ts` (NOT collected by the gate: real Chromium over CDP, a virtual
  WebAuthn authenticator, 390 px screenshots; run under `runq` with `--class browser`); `test/fakes/` (platform, platform-entry:
  `fakeEntry`, `pasteOnlyEntry`, `sourceOf`; per-platform API fakes; destination, push, trust, vault, audit, approvals);
  `test/fixtures/` (`profiles.ts`, `share-v4`, `qr`, `webauthn`, `forms`); deploy text tests: `deploy-units`, `deploy-order`,
  `bootstrap-pi`, `bootstrap-hardening`, `caddy-tailnet`, `release-userdata`, `checklist-pi`.

## Remaining

1. Revision 6's pool units (KBOX-68..74; the owner accepted all seven of its decisions on 2026-12-20, the "Owner decisions" paragraph
   at the end of revision 6). On main: `spare-store`, `spare-control` (the `SpareControl` port and the Anthropic adapter; a failure to
   read the master propagates and is never relabelled as a platform answer), `spare-watch` (the relay scanner holds every live spare's
   value; `liveSpareRows` is in `spare-store.ts`), `spare-delete` (spares end with their key; the evidence alone decides a batch) and
   `spare-paste` (KBOX-69, the 17th kind `add_spares`, with `retire-rev6-pins` commit B) and `spare-take` (KBOX-71: a rotation of an
   admin paste-source key with a usable spare opens a plain approval and takes the spare, no paste) and `spare-inactive` (KBOX-72's
   settle job; ships off, all six probe ids UNVERIFIED), `spare-upkeep` and `spare-daily` (KBOX-73). Next: `probe-rev6` (the owner,
   with the Anthropic admin key; inactive storage stays off until it passes), then a tidy unit (the verifier ask has copies in the
   take, the settle job, the daily check and `paste-checks.ts`; consolidate them), the design notes, and release v3 (the three
   release steps under "Where things stand"). Every caller treats a `SpareControl` throw as its own step failure. Known limits:
   `listAll` is all-or-nothing; the phone page's clearing of values (`src/web/paste.js`) has no test; a value retried after a failed
   submit that the box already holds answers "duplicate"; three narrow crash windows in the take are accepted (KBOX-71's review
   rulings: a lost `spare_dead` notice, a lost `spare.taken` audit row, the activation re-asks after a crash); the take's
   no-leak test checks push bodies and generation files, because `rotationWorld` has no delivery route or lend handler; the
   settle job's accepted limits (KBOX-72's review rulings: a crash mid-spare can leave a wrongly switched key off for up to about
   two hours; a `refused` spare is retried every hour; a deletion's ender inside the 30 s window may end the wrong id itself);
   KBOX-73's review rulings: a crash between `proven` and the file delete loses that `spare.proven` row; a missing spare root marks
   every spare `lost` in one tick; a keyref erased and re-added while the earlier release runs keeps its old held rows; the proof's
   end call trusts the binding (audited); the daily check reads one listing per platform; an outside mark for a spare that never
   reaches `inactive` stays in a small in-memory set until restart.
   Owner question: Anthropic's "ended" is `inactive`, which is reversible; the recommendation is `archived` plus a probe before
   Anthropic's revoked evidence counts.
2. Follow-ups: google-jwks review findings m2, m5 and m6 (`briefs/google-jwks.*` outside the repo); the Google fake admits any
   `kbox-wif@` service account; `revoke_unconfirmed` has no verdict code; a stale happy-path test title; `vault-fs.ts:87` uses
   `existsSync`, which answers false on EACCES or EIO, so a permission fault on `spares/<keyref>/` reads as "file absent" and the
   take (and later the sweep) would mark the whole pool `dead` `lost` (with a notice): `lend` should throw `unknown_key` only on
   ENOENT. Low priority, for a later spec
   revision: the power-generator relay asks (that repo's `docs/planning/ai-relay-spec.md`, "What the key box is asked for"). The relays
   federate for Claude, OpenAI and Gemini; the box supplies only ElevenLabs keys into Secret Manager.
3. After the owner's first boot: read `GET /api/bootstrap-facts` once (`bench`, `bench.over`; any `update.*` item over budget is settled
   before any key is pasted), and confirm what only the real Pi shows: the Tailscale certificate through Caddy's `get_certificate
   tailscale`, chrony NTS time from a cold clock and chrony held until then, the radios soft-blocked through `/sys/class/rfkill`,
   config.txt's `[all]` lines, apt over `https://ports.ubuntu.com`, the setup QR on tty1. Then mission control sets `MC_KEYBOX_ORIGIN` and
   each machine is enrolled with the owner's phone approval. No agent ever gets a login, root or console on the box.
   Owner condition (2026-12-21): the Pi is not installed until updates reach it end to end, because a box holding keys is never connected
   anywhere else. The box half is built (KBOX-6); the sender, mission control's `mctl keybox update <commit>` (its `AKEY-14`, unit
   `akeycalls`, after the box client `akeyclient`), is not. Then: install with no keys, push one real update and one broken update that
   rolls back, each approved on the phone; keys only after both work.
4. Checked against the code (on `e1960a1` unless a line says otherwise):
   - `delete_key` executor: built (KBOX-62; `src/main-core.ts:232` wires it, `src/shell/rotation.ts:124` is the executor). Not open.
   - Journeys J1, J4 and the two-process J3: built 2026-12-19 (`test/journeys/admin-rotation`, `update-install`,
     `rotation-processes`). Not open. J1 runs in one process (the spec says separate processes; a separately started core cannot
     finish setup without root's kb-install); J4 leaves the real systemd restart and health check unverified.
   - Release downloads into `<H>.bin`: built (unit `update-download`). At bundle intake, before the approval opens, core downloads each
     new pinned Node or Caddy binary into `staging/<H>.bin/<name>`, checked against `runtime.lock`'s sha256 (limits: archive 128 MiB,
     unpacked 1 GiB, binary 256 MiB, 10 min each, 3 redirects, https only, one intake at a time); kb-install installs exactly those
     bytes. `release-assets.githubusercontent.com` joined `deploy/egress-hosts.json` for caller `update` (spec revision 7). UNVERIFIED:
     no live download has run, so the real archives' member paths (copied from the bootstrap's tar lines) and GitHub's redirect host
     are first exercised by the next VM acceptance or on the Pi.
   - Trust request `deadline`: the spec does not require one (no request shape has a deadline; `refused:late` is the time gate). Not open.
5. Design notes not built: coalesce repeated `proof.refused` audit rows (one per source and minute with a count; today one row per refusal,
   `src/shell/approvers.ts:187`); carry each platform's own key id per live generation in the snapshot (the store has `platform_key_id`,
   `src/shell/rotation-store.ts:212`; `ControlSnapshot` keys lack it, `src/ports/meta.ts:81`); run kb-install's time budgets on a
   monotonic clock (it uses `systemClock`, `Date.now`, `src/cli/kb-install.ts:52`; `kb-bench` already uses `performance.now`).
6. Probes: ids still listed in an adapter's `unverified.json` stay UNVERIFIED (Google API-key rotations wait on
   `google.apikey-verify-call`). A live SDK run through the relay with a `~` address has not been done.
7. Open, not fixed: the control enrol window is per label only (accepted residual, see Decisions); the phone app ran in real Chromium but
   never on a real phone's browser and passkey; findings of the unit verdicts that no fix commit names are in the verdict files.
8. Tidy: `ports/platform.ts` carries Vercel-only types (`operations?`, `vetSetting?`) on the generic `PlatformEntry`. Google: a disabled
   key is still DELETEd once by the sweep; the Secret Manager destination `remove` throws `remove_unsupported`.
   `README.md` still says "no code yet". `MetaShareSourceDeps.boxMade` is dead since `pending-watch` (every pending generation is
   listed now) but still set at `src/main-core.ts:264` and `test/box-key.test.ts:496`.

## Decisions

- Node 24 LTS; `typescript` 6.0.3. Silent-catch rule strict (throw, return a non-empty value, or `audit.append` / `notifier.*` on every
  path), `src/` and `test/`. No `any`, `!`, ts or eslint suppressions anywhere.
- One host, two ports (KBOX-63): `KB_DOMAIN` is the Pi's Tailscale name; every origin is composed in `src/pure/box-origins.ts`; the
  passkey RP ID is the bare host and the origin check is exact, port included. `src/shell/core.ts` stores `box_info.oidc_issuer`.
- The name is the boundary, not the tag (KBOX-64): `kb-join` compares `Self.DNSName` with `KB_DOMAIN` (and the pinned host) by
  `sameHostName`; every state waits except a wrong name seen on two reads 30 s apart.
- Nothing that decides by the clock runs before an authenticated time (KBOX-65, KBOX-6): `kb-join` writes the time gate file after chrony
  has two NTS sources and the time is at least `KB_TIME_FLOOR`; `kb-install` refuses every request until the file exists.
- Bootstrap facts are names and numbers, never a gate and never a secret; a missed budget is a fact (`bench.over`), not a stop.
- No login anywhere: no sshd, no user, gettys masked; codes and QR codes go to tty1 only (KBOX-66). The box has no backup: a dead card
  means a new setup (spec Revision 5).
- Control enrol window per label only: not built, accepted residual (orchestrator, 2026-11-11). The fix would make the owner copy a hash
  off a machine and buys nothing under S-717 (relay passes are not pinned and every machine is agent-controlled).
- Rotation is opened only with the approval half (`KB_DOMAIN` set); a box with no domain has no key, rotation or paste route. The approval
  executors reach rotation late (`viaRotation`). `rotation.run()` is awaited after the server listens, with no catch: a failed resume
  stops the start, loudly.
- A rotated generation leaves `grace` only on proven evidence (KBOX-51 step 10, `proof-watch.ts`: dead twice, 60 s apart). A failed
  paste run's new key stays `grace`; only an `overlap:false` set's own value is deleted (KBOX-17). A deleted key is erased only after
  that proof (KBOX-62). A retired generation's value file is deleted (`vault.retire`) and leaves the share file as `none`.
- `RotationStore.setGenStatus` writes `key.changed`, so a retirement, a grace and a promote each give the share writer a new version.
  `Orchestrator.stop()` and `startCore().stop()` cancel run timers and are idempotent.
- The share file is format v4 (KBOX-33): every window in 320 SHA-256 slots; `POST /api/retired` is gone. `test/fixtures/share-v4` is the
  corpus devbox's matcher also reads; a corpus change needs a devbox re-vendor (stated at `dcf9e60`, not re-checked here).
- A key's own allow set only narrows its profile; any change, even back to the whole profile, needs the phone (KBOX-61).
- Probe `arch` is the gate's architecture step. `GATE_PINNED_PATHS` pins `loop/probes/arch.sh` and `tsconfig.json`; lockfile pinned.
- Planted mutants (scratch copies, one `runq` run) stand in for missed red steps.
- Tests that pin a rule a correct change must break are retired only in their own unit and commit, naming the reason and the behaviour
  pinned, reviewed by the stronger reviewer (owner law S-795): see `retire-oracle-hosts` C1/C2 and `radio-off` C3 in `git log`.
  Builders never edit pre-existing tests; the last one was `retire-rev6-pins` commit B (`6032d0e`), with `spare-paste`.

## Gotchas

- Run the gate under `runq` naming the skill path, from inside the clone: `runq run --why "<why>" -- bash -c "env
  LOOP_SKILL_DIR=/home/petter/.claude/skills/deterministic-gates LOOP_WORKDIR=<tree> LOOP_BASE_COMMIT=<sha> bash loop/gate.sh"`. Needs
  Docker (`process-split` runs in a container). The base is main's head before the merge.
- The guard refuses `node`, `python3` and other interpreters outside `runq run`, and blocks the whole command line: edit with the Edit
  tool, run tests as `runq run --why "<why>" -- node --test <file>`. No `--place`, except that `scripts/vm-acceptance.sh`'s header names devbox.
- Plain `node --test` runs EVERY file under `test/`; helpers there must do nothing when run directly.
- Other runq jobs may run remotely with a synced tree: a script outside the repo is not there.
- A bearer token on any phone path (even an unknown one like `/r/x`) is 403 from the frame.
- `startCore` takes a `CoreRuntime` (clock, scheduler, random, journal, optional platforms, registry, egress file): a test passes a
  `TimedClock` and checks `pendingTimers === 0` after `stop()`. It reads the real egress gate; set `KB_INSTALL_RESULTS` and `KB_CURRENT`
  to temp paths. The idle watch and its `/proc` reserve are gone (KBOX-21 retired), so a test core holds no reserve.
- `kb-code` makes no code without a well-formed `KB_DOMAIN` (KBOX-66): tests that run it must set one.
- `kb-install` reads its time gate from `KB_TIME_OK_FILE`; unset means no gate, so every older test runs ungated and a deploy test pins
  the line in `deploy/kb-install.service`.
- `scripts/vm-acceptance.sh` reads the guest's root partition from a file of its own: e2fsck drops `?offset=` after a journal replay (see
  the comment above `snapshot()`). The guest is generic x86-64 Ubuntu, so the raspi boot files are faked by its vendor-data.
- `vault.lend` of a retired generation throws `unknown_key`; `shareValuesIn` turns that into `''`.
- A spec rule that lands before its code gets its own Build units row; every KBOX id sits in exactly one row.
- The repo is public: no address, device name beyond the Tailscale host the spec states, or key-like string goes in a file.
  Admin-shaped fixtures are built from `ANTHROPIC_ADMIN_PREFIX` at run time: the gate's secrets check refuses a key-shaped literal.

## Recent

- `spare-daily` (`5c69e31`..`7e36634`, merged with main at `e88e858`): KBOX-73's daily pool check, the rebind and live spares;
  KBOX-69 step 6 moved to `spare-binding.ts`. The review's rulings (`a727620`): an undone binding is final (meta.db migration 5,
  `bind_undone_at`), compare-and-set on status, state and id as read, outside marks consumed by their `inactive` call, one guard per
  spare. `30fbdbe` is an authorised pin edit (S-795) of `test/migrations-v4.test.ts` (the newest-version pin moved to
  `test/migrations-v5.test.ts`); `7e36634` adds the disclosure comments. Test count 2148 to 2203.
- `spare-upkeep` (`330f272`..`170e408`): KBOX-73's low water, the tick's sweep parts and the proof of dead spares. The review's
  rulings (`07ab758`): the proof never ends a key in use, `key_gone` rows are never settled, end answers are audited, one guard per
  key. `9bafc7b` is an authorised edit: the absent-file settle test in `test/spare-inactive.test.ts` starts the job without the
  tick (`settleWithoutTick`); `test/support/spare-pool-world.ts` gained an optional `entry` hook. Test count 2116 to 2148.
- `spare-inactive` (`252304f`..`dfda75b`): KBOX-72's settle job and its two starters (the tick; one call in `paste.ts` after a
  holding submit). The review's rulings (`28ada00`, `dfda75b`) added step 0, step 2 `unreachable` going on to step 3, the undo's
  three asks with `spare.undo_failed` and the notice `spare_undo_failed`, `stop()` after the current spare, `start()` never throwing,
  and the registry check `spare_probes_bad`. `50ce88d` is an authorised pin edit (S-795): `test/spare-vocabulary.test.ts` gains the
  `spare_undo_failed` row and "six" in one title. Test count 2067 to 2116.
- Earlier landings (`spare-take`, `spare-paste` with `retire-rev6-pins` commit B, `spare-store` with commit A,
  `spare-control`/`spare-watch`/`spare-delete`, `google-jwks`,
  `paste-guards`, `pending-watch`, the spec revisions): see `git log` on main.
