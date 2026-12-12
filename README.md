# Approved staging release runner

This repository contains a generic GitHub Actions runner for reviewed staging releases. Keep product source, release payloads, private profile data, and credentials in their private systems.

## Workflow

Use a protected default branch named `runner-release`. Pin `RUNNER_APPROVED_SHA` to the reviewed workflow revision and restrict both Staging environments to that branch. In manual mode, enable required reviewers and disable administrator bypass for both environments. Keep credentials scoped to their environment. The workflow accepts manual dispatch by the repository owner and has a scheduled trigger that is idle until explicitly enabled.

The dispatch form accepts a private build run ID, an artifact ID, a candidate commitment and a free-capacity attestation. Enter only those values. GitHub workflow metadata and the request job's validated commitment are visible in this public repository.

A candidate is an immutable ZIP with exactly manifest.json and staging-release.json. The private build supplies the compare-and-review data. The runner checks provenance and both digests each time it fetches the archive. The migration job reserves the candidate in a staging control database and applies its approved migration files. The deploy job uses the matching completion record and uploads Worker bytes without executing the module locally.

Use repository-scoped Actions Read for private artifact downloads. Each role needs a scoped Cloudflare read token and only its own write token. Supply RUNNER_PROFILE_B64 separately in each environment. Do not commit private profile data or enable job debugging, artifact uploads, cache writes, or job summaries in this repository.

## Automatic Staging releases

The schedule checks the latest private Staging build every ten minutes. GitHub can delay scheduled runs. The private build must come from a repository-owner merge and upload a `staging-release-automatic` artifact after its checks pass. The runner checks that the release is current and eligible. It skips the active Worker SHA and digest and checks the Staging account's Cloudflare Free subscriptions, Worker requests and D1 row usage before any writes.

To activate the schedule, set both environments' runner pin and the private build's runner pin to the reviewed `runner-release` SHA. Add `CF_USAGE_TOKEN` to the migration environment with Billing Read and Account Analytics Read on the isolated Staging account. Remove required reviewers from the two Staging environments and retain their existing deployment branch restriction. Once the private build is enabled, set the runner repository variable `RUNNER_AUTO_DEPLOY` to `true`.

Set `RUNNER_AUTO_DEPLOY` to `false` before a manual rollback and wait for any active write to finish. Restore required reviewers in both environments to return to manual approval. The next scheduled run may resume deployment after a recorded migration for the exact same artifact. Inspect an interrupted migration with a pending claim before issuing a new release.

## Optional private meal photos

A Staging profile can include `target.mealPhotoBucket` with the name `<worker>-meal-photos`. The name becomes part of the reviewed fingerprint. The runner checks the bucket in the approved account, verifies that the managed public domain is disabled, and requires an empty custom domain list before writes. The existing read token needs permission for those R2 metadata endpoints. The Worker upload binds the bucket as `MEAL_PHOTOS`.

The current scheduled capacity check accepts only the existing Free subscriptions. Before an account with R2 activated is used for scheduled deploys, verify its subscription and usage data. Use the owner-reviewed manual release path for the first check and confirm capacity separately.

## Verification

Run npm test for synthetic application-level tests. The protection rehearsal workflow tests GitHub's actual Environment boundaries using dummy environment secrets REHEARSAL_MIGRATE and REHEARSAL_DEPLOY. Run the rehearsal before configuring real credentials. Local tests cannot prove GitHub's deployed protection settings.

Treat a failed or canceled write as ambiguous. Inspect the state privately before making another release decision. A pending claim stays reserved and a GitHub workflow rerun is rejected.
