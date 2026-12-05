# Push policy

Context: **normative spec** of the per-repo push policy language (D16, superseded storage by D44), for anyone
implementing, reviewing or writing a policy. Technical detail for one sub-module (`crates/walgit-server/src/policy.rs`);
the operating decision is `AGENTS.md §3 D16`. Read when touching receive-pack authorization or the policy API.

Normative. Implementation: `crates/walgit-server/src/policy.rs`.
Authoritative state: inline revisioned policy in `manifest.pb`. Legacy
`repos/<owner>/<repo>/policy.json` is checked for migration only. `GET`/`PUT`/`DELETE /{owner}/{repo}/policy` and
`walgit repo policy get|set|clear`.

This file is a **small rule language whose combination law is fixed**, then
serialized. It is not a JSON bag that mixes ACL, protection, and size ceilings
under one list. Other hosts have paid for that lesson.

## What the file is for

A repo policy answers one question at push time:

> Given `(principal, tags, old, new, ref, quarantine objects)`, is this
> publish allowed, and if not, **which named rule** said so?

If a fact cannot change that answer, it does not belong here. Timeouts,
umbrella `off|audit|enforce`, last-good path, HTTP bind address — those are
operator levers. Put them in flags / `walgit.toml` so an incident can roll a
policy back without editing the policy.

Leave out anything receive-pack cannot enforce: required reviews, required CI,
“must go through a PR.” Those are merge-queue rules. Putting them in the push
file just lies.

In authenticated (`token`/`oidc`) mode, a missing policy protects deletion and force-push
of every `refs/**` reference. Fast-forward updates and creation remain allowed for
write-authorized principals. An explicitly installed empty `rules` document allows all
write-authorized ref operations; clearing that document restores the secure default.
Loopback-only `none` mode retains the permissive development default.

HTTP policy/settings mutation and repository deletion require both write authority and
an exact principal in `server.auth.repo_admins` (default empty in authenticated modes).
The direct object-store CLI is an operator surface and requires separately controlled
storage credentials. Existing deployments must configure administrator principals on
every serving instance before using these HTTP operations. This is not repository RBAC.

Policy publication and receive-pack share the manifest CAS. Each authenticated
push carries the exact policy state it evaluated; every publish attempt, including
a retry after contention, rejects a decision whose revision or document differs.
A clear publishes a new revision with no JSON (restores defaults); rewriting
identical JSON also increments the revision. Policy-only commits advance the
manifest revision, not the ref-event sequence. The document is capped at 64 KiB.
All existing-repo manifest mutators confirm that the CAS version corresponds to
the exact base manifest, rather than pairing an old manifest with a new version.

**Exclusive writer upgrade required.** Old binaries do not preserve the new
protobuf field and must not coexist with new writers or maintainers. Stop old
writers, retain an independently verified backup, deploy all participants as
one migration, and explicitly install the legacy policy through the operator
CLI/API. A legacy `policy.json` without a migrated manifest policy fails closed;
it is never silently interpreted as the permissive default. Direct object-store
credentials and import operations are privileged operator surfaces; this fence
does not constrain a principal with unrestricted bucket access.
No deployment or legacy policy migration is authorized by the test fixtures.

## Envelope

```json
{
  "version": 1,
  "groups": [
    { "name": "bypass-admin", "members": ["alice@example.com", "@okta:sre"] },
    { "name": "bots", "members": ["svc:ci", "svc:merge-queue"] }
  ],
  "rules": [
    {
      "name": "lock-main",
      "_comment": "only the queue and break-glass may move main",
      "match": { "refs": ["refs/heads/main"] },
      "effect": {
        "protect": {
          "restricts": ["create", "update", "delete"],
          "bypass": ["group:bypass-admin", "svc:merge-queue"]
        }
      }
    }
  ]
}
```

Two collections, not one:

| Key | What it is | Combination |
|---|---|---|
| `groups` | A roster. Names, not decisions. | Exact name lookup at eval time. |
| `rules` | Ordered named decisions. | Derived from the effect type. Never declared in the file. |

`version` is an integer. Readers accept the versions they know and refuse the
rest. Do not invent `version: "1.2-beta"`. Current: `1`.

`_comment` is legal everywhere and never read.

Unknown key **inside a rule** (or inside `match` / `effect`): parse error. A
typo `bypass_actrs` must not become an empty bypass list.

Unknown key **beside** `groups` / `rules` / `version`: ignore. During a binary
roll the fleet runs two parsers against one object. Rejecting the envelope for
a future knob reverts every host that is behind.

## One rule shape

Every rule is the same keys. Nothing else at the rule level.

```json
{
  "name": "release-tags",
  "_comment": "optional",
  "match": { "refs": ["refs/tags/v*"] },
  "effect": { "protect": { "restricts": ["update", "delete"] } },
  "mode": "enforce"
}
```

- `name` — `^[a-z][a-z0-9-]{0,62}$`, unique in the file. Metric label and the
  word in `remote: rejected by rule 'release-tags'`.
- `match` — who / what the rule applies to.
- `effect` — a tagged object with **exactly one** key. That tag is the rule
  type.
- `mode` — optional. Only narrows a process umbrella (`enforce` → `audit` is
  allowed; a file must not promote `audit` to `enforce`). No umbrella is
  configured today, so `mode` is stored and ignored.

## Match

```json
"match": {
  "refs": ["refs/heads/**", "^refs/heads/tmp/**"],
  "principals": ["@okta:platform", "group:bots", "^intern@example.com"],
  "paths": ["vendor/**"]
}
```

Three laws:

1. **Keys AND, values OR.** `refs` and `principals` both set means “this ref
   **and** this actor.” Two entries in `refs` means either.
2. **Absent key matches everything.** Empty `match` is the catch-all.
   - `protect` / `history`: spell a whole-repo rule `["refs/**"]` when
     widening is the dangerous direction.
   - `size`: spell paths explicitly; absent `paths` matching everything would
     raise the ceiling for the whole repo.
3. **One glob dialect.** Doublestar. `*` and `?` stop at `/`. `**` crosses.
   `^` is an exclusion, not a second field. Same grammar for refs, paths, and
   principal names.

Actors are three spellings, nothing else:

| Spelling | Means |
|---|---|
| `alice@example.com` | Exact principal (case-insensitive). |
| `@okta:platform` | Tag the edge already bound. |
| `group:bots` | Roster in this file. |

No implicit admin. A write bit on the request is not a bypass unless a rule
lists that principal (or a group / tag that contains them).

`group:` is resolved at **eval**, not parse. Edit the roster, next push sees
it. A missing or unreadable roster is indeterminate, and indeterminate is not
“no”: an unresolvable **include** does not admit; an unresolvable **exclude**
still excludes.

Do not allow `^` exclusions on a rule family whose combination is **union**.
Under union, a carve-out in a narrow rule is defeated by any broader admitting
rule, so the `^` is a no-op that looks like a revoke. Refuse it at load.
`protect` is most-restrictive (AND) and may use `^`.

`paths` is reserved for `size`. On a `protect` / `history` rule it is ignored
until a quarantine path walk exists.

## Effect is a tagged union

The file does not say how rules combine. The effect type does. A file that can
change its own combining rule is a programming language.

```json
"effect": { "protect":  { "restricts": ["create", "update", "delete", "force-push"], "bypass": ["group:bots"] } }
"effect": { "history": { "allowed_forwards": 50000, "allow_unrelated": false } }
"effect": { "size":    { "blob_bytes": 10485760, "push_bytes": 104857600 } }
```

| Effect | Default if omitted | Combine | Status |
|---|---|---|---|
| `protect` | restrict all four ops; empty bypass | Every matching rule applies. Bypass a rule only if **that** rule’s bypass matches. Overlap is AND. | **Enforced.** |
| `history` | compiled floors | Per field, first rule that sets it wins. | Specified. Parsed. **Not enforced.** |
| `size` | compiled ceilings | First match. Exists to **raise** a ceiling. Most-restrictive-wins would delete the feature. | Specified. Parsed. **Not enforced.** |

`restricts` is a closed enum: `create` \| `update` \| `delete` \| `force-push`.
Whitespace is not trimmed. `null` and `[]` are parse errors, not “restrict
nothing.”

`force-push` is not an OID shape. Fast-forward and force have the same wire
triple. The server runs `merge-base --is-ancestor` after ingest. Tags are
never fast-forward in any useful sense: a tag retarget is `force-push`.

Do not put secrets, signatures, or “required PR” in this file.

## A repo people would actually ship

```json
{
  "version": 1,
  "groups": [
    { "name": "admins", "members": ["@okta:sre"] },
    { "name": "queue",  "members": ["svc:merge-queue"] }
  ],
  "rules": [
    {
      "name": "lock-main",
      "match": { "refs": ["refs/heads/main"] },
      "effect": {
        "protect": {
          "restricts": ["create", "delete", "update"],
          "bypass": ["group:admins", "group:queue"]
        }
      }
    },
    {
      "name": "tags-immutable",
      "match": { "refs": ["refs/tags/**", "^refs/tags/tmp/**"] },
      "effect": {
        "protect": {
          "restricts": ["update", "delete"],
          "bypass": ["group:admins"]
        }
      }
    },
    {
      "name": "reserve-queue-ns",
      "match": { "refs": ["refs/heads/mq/**"] },
      "effect": { "protect": { "bypass": ["group:queue", "group:admins"] } }
    }
  ]
}
```

That is enough for a real host: lock the trunk, reserve bot namespaces, keep
tags still. History / size rules can be added later without changing the
envelope; they will not change a verdict until this document says they do.

## Load rules

- Fail closed on a half-wired file. A document that does not parse is a
  `400` on `PUT` and a reject on the next push (not “skip policy”).
- Last-good backup is **not implemented**. A corrupt object currently fails
  the push. Do not pretend otherwise.
- Pin the shipped file in tests. Load real JSON, drive
  `(principal, ref, op)` through the real matcher, assert allow / deny.
- Explain the verdict. The `ng` line is `rejected by rule '<name>'`.
- Overlapping-bypass lockout: if two `protect` rules can match the same ref
  and the same op, and both have non-empty bypass lists whose intersection
  is empty, load fails. AND would make the intended bot unable to land.

## What does not go in the JSON

- Umbrella mode. Incident lever (`walgit.toml`).
- `admin_bypass: true`. Implicit privilege.
- `combine: "first-match"` on the document. The effect type already decided.
- Required reviews / status checks. Wrong layer.
- Per-rule timeouts.
- Principal email lists copied from Okta. That is what `group:` + `@tags`
  are for.

The file should be boring: named rules, one match grammar, a closed set of
effects, combination you can recite without opening the parser.


### Manifest v2 compatibility fence

The authoritative manifest now uses an incompatible wire envelope: a leading
invalid protobuf field tag, a magic/version prefix, then the v2 protobuf.
Legacy raw decoders cannot parse it; v2 readers reject raw v1 and unknown
envelopes. This is stronger than a version number that pre-fence readers ignore.
Normal serving, synchronization, import, checkpoint and publication paths do not
silently adopt raw v1. An old cached conditional writer using a pre-migration
object version cannot commit across the migration CAS.

**Not a substitute for storage access control.** An old process with direct
bucket credentials can still issue unconditional operations, including an
already-started delete. Before cutover, stop every old writer and maintainer,
revoke their write/delete credentials, verify a quiescent backup, and record the
exact object version. Use a new credential generation scoped to the migration
and new writers. Only then may an operator invoke
`walgit repo migrate-manifest OWNER/REPO --expected-version VERSION --confirm-writers-fenced`.
The command verifies identity, raw v1 format, and the expected version; it
publishes v2 with a conditional update, preserves policy/ref/WAL/checkpoint/pack
state, and increments the manifest revision. It never rewrites a v2 or changed
manifest. The confirmation is an operator assertion, not proof of IAM revocation.
Migrate all repositories before starting the v2 service; invalidate local caches
and verify cold reconstruction. Rollback requires a separately verified backup
and fenced credentials, not automatic downgrade. No production migration is
performed by acceptance fixtures.
