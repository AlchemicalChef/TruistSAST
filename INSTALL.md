# INSTALL — quick start

Get the agentic SAST pipeline running in a GitLab repo. ~30 min. See `README.md` for the deep dive.

## Prerequisites
- **GitLab** (SaaS or self-managed) with merge-request pipelines enabled and a **Docker-executor runner**.
- **AWS** account with **Amazon Bedrock model access enabled** for Claude **Opus** and **Claude Sonnet**
  in your region (the pipeline uses both tiers).
- A **container registry** the runner can pull from (GitLab's built-in registry is fine).
- Runner **egress** to `bedrock-runtime.<region>.amazonaws.com` (allowlist it on locked-down networks).

---

## 1. Build & push the scanner image
```bash
docker build -t <registry>/sast-toolkit:latest -f ci/Dockerfile .
docker push     <registry>/sast-toolkit:latest
```
(Optional: uncomment the `pip install angr` line in `ci/Dockerfile` only if you'll enable the
symbolic-execution tier.)

## 2. Confirm your Bedrock model IDs
```bash
aws bedrock list-inference-profiles --region us-east-1
```
Put the exact inference-profile IDs into `sast/config.yml` → `models:` (`primary` = an Opus profile,
`prescreen`/`second_opinion` = a Sonnet profile), or override per-pipeline with the
`SAST_PRIMARY_MODEL` / `SAST_PRESCREEN_MODEL` / `SAST_SECOND_OPINION_MODEL` CI variables.

## 3. Keyless AWS auth (GitLab OIDC → IAM role)
No long-lived keys. The `sast:triage` job already mints an OIDC token (`aud: sts.amazonaws.com`).

a. **IAM → Identity providers → Add provider → OpenID Connect**
   - Provider URL: your GitLab base URL (e.g. `https://gitlab.com` or `https://gitlab.mycorp.com`)
   - Audience: `sts.amazonaws.com`

b. **Create an IAM role** with this trust policy (scope `sub` to your project — don't leave it open):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/<GITLAB_HOST>" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": { "<GITLAB_HOST>:aud": "sts.amazonaws.com" },
      "StringLike":   { "<GITLAB_HOST>:sub": "project_path:<GROUP>/<PROJECT>:*" }
    }
  }]
}
```
   and this permission policy (restrict the resource to the Claude model ARNs you use):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
    "Resource": "*"
  }]
}
```

## 4. GitLab CI/CD variables  (Settings → CI/CD → Variables)
| Variable | Required | Value |
|---|---|---|
| `SAST_IMAGE` | ✅ | `<registry>/sast-toolkit:latest` |
| `AWS_ROLE_ARN` | ✅ | the IAM role ARN from step 3 |
| `AWS_REGION` | – | defaults to `us-east-1` |
| `GITLAB_TOKEN` | – | project/group access token (lets the gate post the MR comment) |
| `SAST_FAIL_ON` | – | gate severity, default `high` |
| `SAST_BLOCK_ON` | – | `all` or `introduced` (only fail on new findings) |

## 5. Vendor the toolkit into the target repo
Copy `sast/`, `ci/`, and `.gitlab-ci.yml` into the repo root (or publish `.gitlab-ci.yml` as a CI
template and `include:` it, keeping `sast/` + `ci/` vendored). Commit.

## 6. Turn on enforcement & the deep scan
- **Settings → Merge requests** → require "Pipelines must succeed" so a failing `sast:gate` blocks merge.
- **Settings → CI/CD → Pipeline schedules** → add a nightly schedule (runs a full-repo scan;
  set `SAST_UPDATE_BASELINE=1` on that schedule once baseline write-back is wired — see Notes).

---

## Verify before you rely on it
```bash
pip install pytest jsonschema pyyaml "anthropic[bedrock]"
pytest sast/tests -q                       # 57 tests — engine self-check, no Bedrock needed

# offline smoke of the whole flow (no LLM calls; everything → deferred):
SAST_REPO_ROOT="$PWD" python3 sast/orchestrate.py --scope full
SAST_REPO_ROOT="$PWD" python3 sast/merge_sarif.py
SAST_OFFLINE=1 SAST_REPO_ROOT="$PWD" python3 sast/triage.py
SAST_REPO_ROOT="$PWD" python3 sast/gate.py
```
Then open a test MR with an obvious bug (see `sast/fixtures/`) and confirm the pipeline scans, the
gate comments, and a planted high-severity finding blocks the merge.

## Outputs (per run, in `reports/`)
`sast-report.sarif` (canonical) · `sast-summary.json` (downstream-agent contract) ·
`sast-report.md` (human) · `diagnostics.json` (what broke) · `improvements.json` (how to tune the agents).

## Tuning knobs (`sast/config.yml`)
Scanner toggles · `fail_on` / `block_on` · `prefilter` (cheap pre-score) · `verification` (panel) ·
`oracle` + `build.command` (sanitizer validation) · `symbolic` (opt-in angr) · `baseline` + `waivers` ·
`variant_analysis` · `bedrock` (retry + cache) · `gap_analysis` / `improvement_review`.

## Notes / not-yet-turnkey
- **Native GitLab Security dashboard** needs `gl-sast-report.json`; we emit SARIF + a summary as
  artifacts + the MR comment. A SARIF→gl-sast converter is the follow-up to light up the dashboard.
- **Baseline write-back**: `--update-baseline` produces the updated `sast/baseline.json` but a job to
  commit/push it back to the default branch isn't wired yet.
- **Build config**: set `build.command` in `config.yml` (with `-fsanitize=address,undefined`) for the
  oracle to validate C/C++ findings; otherwise it uses the single-file PoC fallback.
