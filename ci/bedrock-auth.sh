#!/usr/bin/env bash
# Configure AWS credentials for the Bedrock triage engine using GitLab OIDC.
#
# SOURCE this script (don't execute it) from the triage job so the exports persist:
#   source ci/bedrock-auth.sh
#
# It writes the GitLab-issued OIDC JWT to a file and sets AWS_ROLE_ARN +
# AWS_WEB_IDENTITY_TOKEN_FILE. boto3 / the anthropic Bedrock client (used by
# sast/triage.py) then performs assume-role-with-web-identity automatically via the
# web-identity credential provider — no long-lived AWS keys.
#
# Prerequisites (configured once, outside this repo):
#   * An IAM OIDC identity provider for your GitLab instance.
#   * An IAM role (ARN in the AWS_ROLE_ARN CI/CD variable) whose trust policy allows
#     that provider + audience, with a policy granting bedrock:InvokeModel
#     (and bedrock:InvokeModelWithResponseStream) on the Claude model ARNs.
#   * .gitlab-ci.yml issues the token via `id_tokens: { GITLAB_OIDC_TOKEN: { aud: ... } }`.
set -euo pipefail

: "${AWS_ROLE_ARN:?Set the AWS_ROLE_ARN CI/CD variable to the IAM role to assume}"
: "${GITLAB_OIDC_TOKEN:?GITLAB_OIDC_TOKEN missing — add an id_tokens block to the job}"
export AWS_REGION="${AWS_REGION:-us-east-1}"

token_file="$(mktemp)"
printf '%s' "$GITLAB_OIDC_TOKEN" > "$token_file"
export AWS_WEB_IDENTITY_TOKEN_FILE="$token_file"
# AWS_ROLE_ARN already exported via CI variable; re-export to be explicit.
export AWS_ROLE_ARN

echo "[bedrock-auth] region=$AWS_REGION role=$AWS_ROLE_ARN token_file=$AWS_WEB_IDENTITY_TOKEN_FILE"

# Sanity check (non-fatal): confirm the role assumes and the model is reachable.
if command -v aws >/dev/null 2>&1; then
  aws sts get-caller-identity >/dev/null 2>&1 \
    && echo "[bedrock-auth] assume-role OK" \
    || echo "[bedrock-auth] WARN: get-caller-identity failed — check the role trust policy" >&2
  echo "[bedrock-auth] verify the model id is enabled in this region with:"
  echo "                aws bedrock list-inference-profiles --region $AWS_REGION"
fi
