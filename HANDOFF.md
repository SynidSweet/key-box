# HANDOFF — codebase map and build state

Read this first, then `docs/spec.md`. It serves whoever builds next (mission control's pipeline; no session that knows the history
is left): this file and the code are the channels. REWRITE it (never append) when you finish; an unchanged file is stale.

## Where things stand

Every spec unit is built, spec revisions 1 to 11. Revision 11 (2027-01-01) is the control program `scripts/kbox.ts`, the admin mark on
`POST /api/keys`, newer pins, and everything a rehearsal WITH a network found (`scripts/vm-rehearsal/`, see Recent). Release v3 is the
tree the owner installs; a release is a tag plus a GitHub release with the rendered `user-data`. What is left is under Remaining.

**Never install release v2.** On every card its setup stops at "network" (tailscaled has no port), its square codes cannot be scanned,
and every update is rolled back, because the relay had no answer to the installer's health question. v3 fixes all three.

The box is a Raspberry Pi 3 B+ (1 GB, arm64, Ubuntu Server 24.04 raspi image) reached over Tailscale at `keybox.tail09a879.ts.net`:
phone pages on `https://<host>:8443`, machine API and relay on `https://<host>` (443). The owner has not done the first boot yet;
nothing has run on the real Pi.

Release v2: tag `v2` is commit `e1960a1c8e17db1fbfb3816c86aa0e572b02b399`, content hash H `0c3e893542ec55a001be0fc6291a3075760cc8b814858e3bf0f6dbcf31fc8469`
(563 files), time floor `1794761629`. The release asset `user-data` is `deploy/cloud-init.yaml` with five value lines filled
(`scripts/render-user-data.ts`); H comes from `scripts/release-hash.sh`; `scripts/vm-acceptance.sh` booted that exact file twice in an offline
VM, 9/9 checks passed. Release v1 (`f68e398`, Oracle era) is superseded. A new release repeats those three steps, and
`scripts/vm-rehearsal/` after them: the offline VM cannot see what only a network shows.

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
upload to Google, which settles `google-jwks`; Revision 10 the tidy and design notes, amending existing rules, with its "Left for
revision 11" subsection, which is still open; Revision 11 the control program, the admin mark and the rehearsal's amendments; units: the Build units table at
the end for the earlier revisions, and each later revision's own list in its section). Setup guide for the owner:
`docs/setup-checklist.md`. The lane that built v2 (`api-keys-design`) handed over on 2026-11-17; its design
(`briefs/pi-tailnet.spec.md`, cited by the spec as "design 3.x") and unit verdicts are in `/home/petter/.local/share/lanes/key-box/`,
outside the repo.

## Codebase map

- Root: `package.json` (dev dependencies only: `typescript` 6.0.3, `@types/node` 24.19.2, exact; no runtime dependencies),
  `tsconfig.json`, `runtime.lock` (Node 24.24.0 and Caddy 2.11.9 arm64 pins; `deploy/cloud-init.yaml` repeats them), `docs/spec.md`, `docs/setup-checklist.md`,
  `docs/probes/<id>.md` (one probe report per adapter), `loop/gate.sh` + `loop/probes/arch.sh`.
- `scripts/` (release tooling, not in the running box): `release-hash.sh` (H of a commit as the bootstrap computes it, cross-checked with
  `src/pure/release-hash.ts`), `release-hash-tree.ts`, `render-user-data.ts` (cloud-init plus five values; `src/pure/release-userdata.ts`),
  `vm-acceptance.sh` (hermetic offline VM boot of a `user-data`, needs `/dev/kvm` and docker, about 20 minutes).
- `scripts/kbox.ts` + `scripts/kbox/`: the control program, run on an agent machine. Verbs `connect`, `status`, `keys`, `add-key`, `grant`,
  `propose`, `update [--wait]`, `drill` (makes an update that cannot start, for the rollback test), `help`. Its pass is
  `~/.config/keybox/control` (`KBOX_HOME` moves it), its offline key list `keys.json` beside it. Exit 0 done, 1 refused or failed,
  2 usage, 3 outcome not known. `scripts/` is not in `tsconfig.json`'s include: files there are type-checked through the tests that
  import them, and `scripts/vm-rehearsal/walk.ts` by hand with a small tsconfig of its own.
- `scripts/vm-rehearsal/`: the setup with a network on an emulated arm64 machine (docker, no kvm, about an hour). `rehearse.sh` prepares
  and runs it; `standin.py` takes tailscaled's place behind the login code, which nobody scans; `walk.ts` then plays the owner's evening
  (setup, control pass, a real update, a broken one, a power cut) with `phones.ts`: a real Chromium, or `--soft` without a browser.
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
    KBOX-68), `revoke-codes` (the closed cause set of `rotation.revoke_unconfirmed`; the publish verdict map is exhaustive by type).
    Share: `coverage`, `share-build` (format v4).
  - Other: `absence` (`isAbsence`: only ENOENT and ENOTDIR mean "no file"; the vault's `lend` answers `read_failed` with the OS code
    for any other fault), `refusal-coalesce` (KBOX-9: one `proof.refused` row per purpose and code per minute; the rest ride on the
    next row as `suppressed`).
- `src/shell/` (adapters and wiring), by concern:
  - Kernel: `core.ts` (`openCore`: meta.db, audit, events, vault, control routes; writes `box_info.oidc_issuer` when a domain is set),
    `db` (`synchronous=FULL`), `meta`, `meta-schema`, `migrations` (additive only, KBOX-56), `audit`, `events`, `vault-fs`, `http`,
    `routes-control` (incl. `GET /api/bootstrap-facts`; `GET /api/meta` lists each key's `live_generations` with the platform's key
    id, read by `liveGenerations` in `rotation-store.ts`), `private-db`, `clock` (`systemClock`; `steadyClock()`, the wall time read
    once then advanced by `performance.now()`, whole ms), `random`, `facts-file` (the one writer of the facts file).
  - Approval half: `approve-core` (`openApproveCore`), `approvers`, `approvals`, `tokens`, `routes-approve`, `push`, `push-transport`,
    `console` (root side of the setup and recovery codes).
  - Update: `updater` (core's intake, `POST /api/updates`; at intake it downloads each new pinned binary through `binary-fetcher`,
    checked by `src/pure/binary-download.ts`), `trust-installer` (real `TrustPort`), `installer` + `safe-open` + `systemd`
    (kb-install's root half; `systemd.ts` has `selfCheck` and `joinCheck`, and `timeoutUntil`, which rounds every `spawnSync` bound up
    to whole ms), `install-wiring` (`wireInstaller`: kb-install hands ONE steady clock to the installer and the units; the wall clock
    only for `refused:late`, a recovery code's age and the `switching.bad-<time>` name), `update-rehearsal` (kb-bench's rehearsal).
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
    `src/pure/key-hint.ts`. `verifier-ask.ts` is the one way a caller asks a verifier (`hintMember`, `verifyTargetAt`, `askOnce`: a
    throw, sync or async, answers `unreachable`; `masterFor`), used by the paste checks, the take, the settle job, the daily check,
    `revoke-confirm` and the orchestrator.
  - Deletion: `key-delete` (the check, executor, page facts, start-up settle), `delete-run`, `deletion-store`.
  - Executors and identity: `key-executors`, `vercel-routes` (`POST /api/vercel/{projects,domains,settings}`), `box-keys`,
    `identity-routes`, `grant-checks`. Share: `share-source`, `share-writer` (`GET /api/share`, `share.version`).
- `src/cli/` (root and boot-time programs, all run from `/opt/keybox/current` by source): `kb-install` (KBOX-6; refuses everything until the
  time gate file exists), `kb-code` (modes `setup`, `recovery`, `boot`; codes to tty1 only, address as text and QR), `kb-join` (KBOX-64:
  modes `join`, `ready`, `--self-check`: authenticated time, Tailscale join, name check, writes the time gate and the `join` facts; `ready`
  waits for the certificate on :8443 and for both sockets, then records start times and memory), `kb-bench` (first-start unit costs and update rehearsal).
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
  `chrony.defaults` (IPv4 only), `tailscaled.defaults`, `tailscale.sources`, `tailscale-archive-keyring.asc`; `keybox-tmpfiles.conf`; `runtime.config.json`
  (`console_device` `/dev/tty1`); `egress-hosts.json` (non-adapter hosts: the push services, `nodejs.org`, `github.com`);
  `cloud-init.yaml` (the Pi bootstrap: ssh purged, hardening, stage-0 time, apt over `https://ports.ubuntu.com`, release download and H
  check, firewall, chrony and tailscale, `kb-bench`, `kb-ready`, the setup code; each step writes `/var/lib/kb-bootstrap/step`).
- Tests: `test/*.test.ts` named for the behaviour (the spec's rule ids are in the test titles); `test/journeys/` (J1 `admin-rotation`, one process because the real
  TrustPort is root's kb-install; J2 `relayed-call`; J3 `ordinary-rotation` in one process with a clock (grace end, `vercel_env`) and
  `rotation-processes` as core and kb-relay processes; J4 `update-install`, installer logic without root; J5 `recovery`, J6 `share`, `process-split` is root-only); `test/contracts/` (one suite per port, run
  against the fake); `test/arch*` (architecture probe); `test/kit/` (shared helpers; add files, do not edit lines; it must not import
  `src/pure/{webauthn,cose,challenge}`); `test/support/*-world.ts` (`approveWorld`, `rotationWorld`, `routesWorld`, `shareWorld`,
  `relay-world`, `install-world`, `delete-world`, `google-world`, `vercel-world`, `lend-world`, `spare-pool-world`, `kbox-box` (kbox against a real core), `box-key-world`,
  the box key over the real Google entry, shared by `box-key-publish` and `revoke-code`), `paste-page.ts` (loads `src/web/paste.js`
  fresh per case with a fake page) and `demo-pages.ts` (a real core, one URL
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
   settle job; ships off, all six probe ids UNVERIFIED), `spare-upkeep` and `spare-daily` (KBOX-73), and revision 10's tidy units.
   Next, after the evening at the Pi: `probe-rev6` (the owner, with the Anthropic admin key; inactive storage stays off until it passes). Every caller treats a `SpareControl` throw
   as its own step failure. Known limits: `listAll` is all-or-nothing; a value retried after a failed submit that the box already
   holds is refused `duplicate`, and the page now says "Already in the box: not added again."; three narrow crash windows in the take are accepted (KBOX-71's review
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
2. Follow-ups, none blocking a release (revision 10's rulings are in `briefs/tidy.spec.r3.md`, outside the repo):
   - Left by ruling: google-jwks review m2 (one end-to-end test from STS refusing N to a silent due-check; no test world has both
     the real Google entry and the daily tick; the halves are pinned at `test/box-key-publish.test.ts` "STS refusing N throughout"
     and `test/key-routes.test.ts` "clearProved makes a due box key silent", joined by the store's `provedAt`); the stale title of
     the happy-path test in `test/box-key-rotation.test.ts` ("no other Google call is made"; titles are not renamed, its assertion
     names the provider PATCHes); `PlatformEntry`'s Vercel-only members and the sweep's one DELETE of a disabled Google key (T1, T2:
     leave, reasons in the brief); the Secret Manager destination's `remove` (T3: revision 11, see the spec's "Left for revision 11").
   - Found while building, not fixed: `platform-source.ts:108-109` leaves a master whose value cannot be read out of the
     candidates, so two masters for one place can become a quiet pick of the readable one instead of `master_ambiguous` (older than
     revision 10; `tryLend`'s comment says so); `orchestrator.ts` labels an unreadable pending value `pending_missing`;
     `vault-fs.ts` `generations` still treats only ENOENT as absent; the identity-client arch check (`test/arch/identity-client.ts`)
     matches only a plain string literal; `test/install-steady-clock.test.ts` test 6 cannot see a wall read made before the clock
     step (`installer.ts` `runDeadline`, the first restart bound; equivalent on the box, whose steady clock starts at the wall time)
     and test 7 pins source text.
   - Found by the review of revision 11, not fixed: a pasted key whose check does not say `works` has already got its machine's grant
     (`src/shell/paste.ts` `putGrant` before the check's refusal; `rotation.ts` does the same on the approval path), while the log says
     the action failed. The owner has seen the machine's name on the phone, so no use is hidden; the order should still be turned round.
   - A second phone whose notification service the box does not know is not told that it gets no notices (`approvers.ts` `add`; the first is).
   - Low priority, for a later spec revision: the power-generator relay asks (that repo's `docs/planning/ai-relay-spec.md`, "What the
     key box is asked for"). The relays federate for Claude, OpenAI and Gemini; the box supplies only ElevenLabs keys into Secret
     Manager.
3. The evening at the Pi, in this order: first boot, `kbox connect`, one real update, one broken update that rolls back, a power cut; each
   update approved on the phone. No key goes in before all four have worked (the owner's condition of 2026-12-21: a box that holds keys is
   never connected anywhere else). Then read `GET /api/bootstrap-facts` once (`bench`, `bench.over`; settle any `update.*` item over
   budget before a key is pasted) and write here what the Pi showed. Only the real Pi shows: Tailscale's own certificate through Caddy's
   `get_certificate tailscale`, the radios soft-blocked through `/sys/class/rfkill`, config.txt's `[all]` lines, a real memory card's
   speed against the install limits, a real phone's passkey, and GitHub's download road. First key: OpenAI. No agent ever gets a login,
   root or console on the box. Mission control's own sender (`mctl keybox update`, its S-3091) is not needed: `kbox` does it.
   After that: counting tokens and a ceiling per key in the relay, the first update after the evening (wishes of the lane spending are in
   `briefs/usage.notes.md`, outside the repo).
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
5. Probes: ids still listed in an adapter's `unverified.json` stay UNVERIFIED (Google API-key rotations wait on
   `google.apikey-verify-call`). A live SDK run through the relay with a `~` address has not been done.
6. Open, not fixed: the control enrol window is per label only (accepted residual, see Decisions); the phone app ran in real Chromium but
   never on a real phone's browser and passkey; findings of the unit verdicts that no fix commit names are in the verdict files.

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
- `enable --now` returns 0 when the unit fails to start (systemd 255, measured): the bootstrap starts what it depends on with `start`.
- An install may take 290 s (copy 150, restart 30, self-check 30, health the rest); `deploy/kb-install.service` allows 300. Only a new card
  changes that unit file, so the limits err on the long side. Measured under emulation: copy 51 s, self-check 10 s, peak 389 MB.
- A master key takes neither the admin mark nor a machine label (`mark_on_master`, `label_on_master`).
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
- A fresh `git worktree` has no `node_modules`: the gate's typecheck and the arch tests then fail with `MODULE_NOT_FOUND`. Link the
  clone's (`ln -s <clone>/node_modules <worktree>/node_modules`; git ignores it) and remove the link before `git worktree remove`.
- `test/vault-no-backup.test.ts` (KBOX-19) scans the vault adapter's text, comments included, for copy and link words (`symlink`,
  `cp`, `writeFile`, ...): name a fault by its code (`ELOOP`), not in words.
- The gate's classifier reads a removed test or assertion as a weakening unless its explanation (words such as "moved to") is in the
  SAME hunk; an authorised edit is listed in the tree's `.loop-forced-flips` (gitignored) and in `LOOP_AUTHORISED_FLIPS`.
- Stacked units: gate each on the one below it (`LOOP_BASE_COMMIT` = the lower unit's tip), so each gate's suite runs the tree that lands.

## Recent

- Revision 11 (`cbb22b8`.., 2027-01-01). `kbox` and the admin mark; the phone names the machine a new key is for and lists the pastes that
  wait; Node 24.24.0 and Caddy 2.11.9 (the earlier pins had published holes); the guide says v3. Then the rehearsal with a network, which
  found, each fixed test first: tailscaled ended at once without `PORT`; a firewall that failed to load went unnoticed; kb-install could
  not start before core's staging folder existed; a login prompt stood on tty1 until the first restart; the install limits were too tight;
  one of three time servers hardly answers and IPv6 stalled another (now System76, IPv4 only); Ubuntu's console font cannot draw half
  blocks, so no phone could read either code; `ready` spoke before core and the relay had their sockets; the relay had no `/healthz`,
  so EVERY update was rolled back (`test/health-real-processes.test.ts` now asks both real programs; stand-ins had answered for them); and a
  second press of "Set up this phone", after a lost answer or after success, replaced the accepted keys and locked the phone out: new keys now
  take the place of the phone's own only when the box has them (`test/register-page.test.ts`).
  A request written by a release that was rolled back closed the phone's whole list (`test/approvals-later-release.test.ts`).
  A screen that cannot take the font (none plugged in, or plain text mode) stopped the whole setup; the offline VM showed it, the emulated Pi could not.
  And one crash of `kb-join` at a boot left the box dead until its plug was pulled: the four boot programs now start again after a crash.
  The same in the setup script: a crash of `kb-code setup`, its last program, of `kb-bench` or of the installer's first start ended the setup; each was seen once
  in the emulated Pi. The crashes were the emulator's: counted on one disk with one Node, 18 of 70 starts under QEMU 7.2 (two machines, two processors), 0 of 40 under
  QEMU 10.0, which the rehearsal uses since.
  Authorised S-795 edits, each a commit of its own: `test/bootstrap-pi.test.ts`, `test/bootstrap-text.test.ts`,
  `test/deploy-units.test.ts`, `test/kb-bench.test.ts`, `test/kb-join.test.ts`, `test/install-time-gate.test.ts` (new numbers and names).

- Revision 10 (`086f121`..`094bfe3`, 2026-12-23): the spec text and README (`086f121`, `c1126c3`), then eight units, each gated
  on the one below: `verifier-ask` (T6), `tidy-small` (T5 `boxMade` gone, T10 `box_key_publisher_alone` and the one identity
  client), `units-timeout` (T13, v2's bench defect), `vault-lend-fault` (T7), `paste-page` (T11 tests of the page's clearing, T12
  the duplicate's words; the shared `call`'s Error carries the refusal code), `revoke-code` (T8 the cause code, T9 the Google fake's
  switches), `install-steady-clock` (D3; adversary review: no blocker), `snapshot-ids` (D2) and `proof-coalesce` (D1). Authorised
  S-795 edits: `17311c8` (`test/box-key.test.ts`, the `boxMade` fixture line), `d2d0dbe` (the box-key world moved verbatim to
  `test/support/box-key-world.ts`), `2481438` (`test/control-read.test.ts`, `live_generations` in the exact keys), `520efbc`
  (`test/approval-binding.test.ts`, a one-minute advance between two refusals). Test count 2203 to 2248.
- `spare-daily` (`5c69e31`..`7e36634`) and `spare-upkeep` (`330f272`..`170e408`): KBOX-73. Rulings `a727620` and `07ab758`;
  authorised edits `30fbdbe` (the newest-version pin moved to `test/migrations-v5.test.ts`) and `9bafc7b` (`settleWithoutTick`).
- Earlier landings (`spare-inactive`, `spare-take`, `spare-paste` with `retire-rev6-pins` commit B, `spare-store` with commit A,
  `spare-control`/`spare-watch`/`spare-delete`, `google-jwks`, `paste-guards`, `pending-watch`, the spec revisions): see `git log`.
