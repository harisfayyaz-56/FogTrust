# Security review of the API (crypto slice, Member 2)

Date: 2026-11-15. Scope: every route under `/api/v1/`, read against the code on `main` plus this branch. This is a review by the author of one slice, not an independent audit. The machine-to-machine part is re-checked automatically by `backend/heartbeats/tests/test_all_node_routes_signed.py`, which walks the real URL table, so a new `node-api` route is covered the moment it exists.

## 1. Route inventory

| Route | Methods | Caller | Authentication | Permission / role | Throttle |
|---|---|---|---|---|---|
| `health/` | GET | anyone | none (public by design) | - | default |
| `auth/csrf/` | GET | browser | none (public by design) | - | anonymous |
| `auth/login/` | POST | browser | none (credentials checked in the view) | - | 5/min per client, 20/hour per username |
| `auth/logout/`, `auth/me/` | POST, GET | browser | session | signed in | per user |
| `users/`, `users/{id}/` | GET, POST, PATCH | admin | session | `users.manage` | per user |
| `enrollment-tokens/`, `.../{id}/cancel/` | GET, POST | admin | session | `tokens.manage` | per user |
| `nodes/enroll/` | POST | new node | enrollment token + proof of possession (checked in the view) | - | 10/min |
| `nodes/`, `nodes/{id}/` | GET | staff | session | `nodes.view` | per user |
| `nodes/{id}/heartbeats/` | GET | staff | session | `nodes.view` | per user |
| `nodes/{id}/trust/` | GET | staff | session | `trust.view` | per user |
| `nodes/{id}/revoke/` | POST | admin | session | `nodes.revoke` | per user |
| `policy/` | GET, POST | staff, admin for POST | session | per-method permissions in the view | per user |
| `tasks/`, `tasks/list/`, `tasks/{id}/`, `tasks/{id}/cancel/` | GET, POST | staff | session | `tasks.submit` / `view` / `cancel` | per user |
| `tasks/{id}/result/` | GET | operator, admin | session | `results.view` | per user |
| `decisions/`, `audit/`, `audit/verify/` | GET, POST | staff | session | `decisions.view`, `audit.view`, `audit.verify` | per user |
| **`node-api/heartbeat/`** | POST | node | **signed request, verified in the view** | - | 120/min per node and address, 1200/min per address |
| **`node-api/tasks/{id}/result/`** | POST | node | **signed request, verified in the view** | - | 60/min per node and address, 600/min per address |
| **`node-api/tasks/next/`** | GET | node | **signed request, DRF authentication class** | enrolled node | per node |

Checked for every node route (automatically): no headers, only a node id, and garbage signature headers are all refused (401, 403, 413 or 429, never a 2xx or 5xx); and a signed-in administrator's browser session is not accepted either.

## 2. Findings

| # | Finding | Status | Evidence |
|---|---|---|---|
| 1 | The result endpoint answered **any** caller with `500` when the server key was not configured, revealing the misconfiguration to strangers | Fixed: authenticate first; only a genuine node gets the 500 | `test_an_unsigned_caller_cannot_tell_that_the_server_key_is_missing`, `test_no_node_route_answers_an_unsigned_caller` |
| 2 | Completing a task never freed the node's load slot (assignment adds 1, only the stall path subtracted). A node that kept finishing tasks would count as full after `capacity` tasks and stop receiving work | Fixed in the result endpoint | `test_a_node_that_keeps_finishing_tasks_is_never_full` |
| 3 | Counting signature failures, replays, stale or reordered requests against a node would let a stranger lower or revoke any node's trust using only its id (default weights: -20 per signature failure, auto-revoke below 10: four requests) | Rule adopted: only failures that need the node's own signature are scored | `TestAnAttackerCannotPoisonAVictimsTrust` (4 tests); threat model CR-20 |
| 4 | Verified results did not raise trust, and damaged ones did not lower it: the trust engine only heard about task failures | Fixed: +5 for a verified result, -25 for a damaged one | `TestVerifiedWorkEarnsTrust`, `TestIntegrityFailureCostsTrust` |
| 5 | **Open (Member 3):** the trust rule `missed_heartbeats` and the policy value `missed_heartbeat_limit` exist, but nothing calls `increment_missed_heartbeats`. A silent node is only noticed through a stalled task (`detect_stalled_tasks`), never on its own | Open | `grep increment_missed_heartbeats` finds no caller outside tests |
| 6 | Two copies of the replay store existed (Member 1's `nodes.replay_store` and one in the heartbeats app), with two nonce tables | Fixed in Week 4 (copy removed) | migration `heartbeats/0002_drop_used_nonce` |
| 7 | **Process:** a merge dropped the `trust` and `tasks` registration from `settings.py` and `urls.py` twice, making `main` fail to start its tests | Fixed; lesson: run `git diff --stat main` before every commit | PRs #9 and #11 |

## 3. What this review did not cover
Frontend code, Django's own configuration for production (HTTPS, host headers), dependency vulnerabilities beyond `pip-audit` (clean on 2026-11-07), and denial of service at scale. File upload handling does not exist in this system, so the brief's "unsafe file handling" criterion has nothing to test.