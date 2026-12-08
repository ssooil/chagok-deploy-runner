# Approved staging release runner

This repository contains a generic GitHub Actions runner for reviewed staging releases. Keep product source, release payloads, private profile data, and credentials in their private systems.

## Workflow

Use a locked default branch named runner-release. Pin RUNNER_APPROVED_SHA to the reviewed workflow revision and allow that branch in both GitHub Environments. Enable Required reviewers and disable administrator bypass in staging-migrate and staging-deploy. Keep credentials in their environment and keep all pull request and push triggers disabled here.

The dispatch form accepts a private build run ID, an artifact ID, a candidate commitment and a free-capacity attestation. Enter only those values. GitHub workflow metadata and the request job's validated commitment are visible in this public repository.

A candidate is an immutable ZIP with exactly manifest.json and staging-release.json. The private build supplies the compare-and-review data. The runner checks provenance and both digests each time it fetches the archive. The migration job reserves the candidate in a staging control database and applies its approved migration files. The deploy job uses the matching completion record and uploads Worker bytes without executing the module locally.

Use repository-scoped Actions Read for private artifact downloads. Each role needs a scoped Cloudflare read token and only its own write token. Supply RUNNER_PROFILE_B64 separately in each environment. Do not commit private profile data or enable job debugging, artifact uploads, cache writes, or job summaries in this repository.

## Verification

Run npm test for synthetic application-level tests. The protection rehearsal workflow tests GitHub's actual Environment boundaries using dummy environment secrets REHEARSAL_MIGRATE and REHEARSAL_DEPLOY. Run the rehearsal before configuring real credentials. Local tests cannot prove GitHub's deployed protection settings.

Treat a failed or canceled write as ambiguous. Inspect the state privately before making another release decision. A failed claim stays reserved and a workflow rerun cannot reuse the approval.
