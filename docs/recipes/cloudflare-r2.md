# Cloudflare R2 keys

> **Summary:** for coding agents: create S3 keys for one R2 bucket with the `cf` CLI and store them, with no value in the agent's context.\
> **Key terms:** account API token, permission group, resource key, access key ID, secret access key, environment.\
> **Related:** [Store a credential from a CLI](cli-credentials.md) · [Verify a secret](verify.md) · [Coding agents](agents.md)

R2 has no separate S3 key command: an account API token with R2 permissions is the S3 key. The token's `id` is the
access key ID, and the SHA-256 of the token's `value`, in hex, is the secret access key. This recipe makes one token for
each bucket, so a key for one environment cannot read the bucket of another. It was tested with `cf` 1.0.0-rc.1.

## Before you start

- A person logs in to the `cf` CLI. Set the account: `export CLOUDFLARE_ACCOUNT_ID=<account_id>`.
- One bucket and one secretschad environment for each deployment target, for example `shop/staging` and `shop/prod`.
  Create a missing environment with `secrets-chad -p shop env create staging`.

## Find the permission groups

The token needs two permission groups, both with the scope `com.cloudflare.edge.r2.bucket`:

- `Workers R2 Storage Bucket Item Write`
- `Workers R2 Storage Bucket Item Read`

List their IDs:

```sh
cf accounts tokens permission-groups list | grep -v '^result_info' \
  | jq -r '.. | objects | select(.name? and .id?) | select(.name | test("R2")) | "\(.id) \(.name) \(.scopes)"' | sort -u
```

## Create and store the keys

The resource key names one bucket: `com.cloudflare.edge.r2.bucket.<account_id>_default_<bucket>`. Run the create
command with `--dry-run` first: it prints the request and makes no token.

```sh
set -eu -o pipefail
policies='[{"effect":"allow",
  "permission_groups":[{"id":"<item_write_id>"},{"id":"<item_read_id>"}],
  "resources":{"com.cloudflare.edge.r2.bucket.<account_id>_default_shop-staging":"*"}}]'
cf accounts tokens create --name "shop-staging r2" --policies "$policies" --dry-run
```

Then create the token and store both keys in one command. `cf` prints JSON by default; on some commands it prints a
`result_info` line before the JSON, and `grep -v` removes it.

```sh
set -eu -o pipefail
out=$(cf accounts tokens create --name "shop-staging r2" --policies "$policies" 2>&1 | grep -v '^result_info')
printf '%s' "$out" | jq -e '.id and .value' >/dev/null \
  || { printf '%s' "$out" | jq -c keys 2>/dev/null || echo "not JSON"; exit 1; }
printf '%s' "$out" | jq -j .id \
  | secrets-chad -e shop/staging set R2_ACCESS_KEY_ID
printf '%s' "$out" | jq -j .value | sha256sum | cut -d' ' -f1 | tr -d '\n' \
  | secrets-chad -e shop/staging set R2_SECRET_ACCESS_KEY
unset out
secrets-chad -e shop/staging ls
```

The token value is not stored: the program needs only the two S3 keys. Do the same for each other environment and
its bucket.

## Check the keys

The S3 endpoint is `https://<account_id>.r2.cloudflarestorage.com`, with the region `auto`. Check that the keys list
their own bucket (expect `200`) and that another environment's bucket refuses them (expect `403`). [Verify](verify.md)
explains the command.

```sh
check() {
  secrets-chad -e shop/staging run -- sh -c '
    printf "user = \"%s:%s\"\n" "$R2_ACCESS_KEY_ID" "$R2_SECRET_ACCESS_KEY" \
      | curl -sS -K - --aws-sigv4 "aws:amz:auto:s3" -o /dev/null -w "%{http_code}\n" "$0"' "$1"
}
check "https://<account_id>.r2.cloudflarestorage.com/shop-staging?list-type=2"   # 200
check "https://<account_id>.r2.cloudflarestorage.com/shop-prod?list-type=2"      # 403
```

## Revoke a key

Find the token by its name with `cf accounts tokens list`, and delete it with `cf accounts tokens delete`. Store and
verify the new keys before you delete the old token.
