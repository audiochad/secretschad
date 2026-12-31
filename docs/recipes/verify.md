# Verify a secret without reading it

> **Summary:** for coding agents: prove that a stored credential works, and that its access is limited, with no value in the agent's context or in a process argument list.\
> **Key terms:** run, curl config on stdin, HTTP status, negative check, process argument list.\
> **Related:** [Store a credential from a CLI](cli-credentials.md) · [Coding agents](agents.md) · [Fetch at run time](runtime.md)

A stored secret can be wrong: a field from the wrong part of a response, a trailing newline, a key for the wrong
environment. Check it with a request that uses it and prints only the result. `secrets-chad run` puts the secrets in
the environment of one command, and masks any value in its output. The command prints an HTTP status or an exit code,
and the agent reads that.

## Keep values out of argument lists

Every local user can read the argument list of a process (`ps`, `/proc/<pid>/cmdline`). So do not pass a value as an
argument, for example `curl -H "Authorization: Bearer $TOKEN"`. `printf` is a shell builtin and starts no process:
write the value with `printf` into a pipe, and let the program read it from stdin. `curl -K -` reads its options from
stdin.

The single quotes matter: the inner shell, which `run` starts, expands the variables. Your own shell does not.

## Bearer token

```sh
secrets-chad -e shop/staging run -- sh -c '
  printf "header = \"Authorization: Bearer %s\"\n" "$API_TOKEN" \
    | curl -sS -K - -o /dev/null -w "%{http_code}\n" https://api.example.com/v1/me'
```

## User and password, or S3 keys

```sh
secrets-chad -e shop/staging run -- sh -c '
  printf "user = \"%s:%s\"\n" "$ACCESS_KEY_ID" "$SECRET_ACCESS_KEY" \
    | curl -sS -K - --aws-sigv4 "aws:amz:<region>:s3" -o /dev/null -w "%{http_code}\n" \
      "https://s3.example.com/<bucket>?list-type=2"'
```

Remove `--aws-sigv4` for HTTP basic authentication. [Cloudflare R2 keys](cloudflare-r2.md) has a complete example.

## Programs with their own client

Many clients read their credentials from environment variables. Run a command that needs access and print only its
exit code:

```sh
secrets-chad -e shop/staging run -- sh -c 'psql "$DATABASE_URL" -c "select 1" >/dev/null; echo $?'
secrets-chad -e shop/staging run -- sh -c 'aws s3 ls s3://shop-staging >/dev/null; echo $?'
```

`psql "$DATABASE_URL"` puts the URL in the argument list of `psql`. Prefer `PGPASSWORD` and the other `PG*` variables
when other users share the machine.

## Read the result

| Result | Meaning |
|---|---|
| `200`, or exit code `0` | The credential works for this request |
| `401` | The credential is wrong: check the field, the derivation and trailing characters |
| `403` | The credential is valid and has no access to this resource |
| `000` | curl did not reach the server: read curl's message on stderr |

## Check the limits too

A credential with too much access also passes a positive check. Make a second request that must fail, for example a
bucket, a database or a project of another environment. Expect `403`. When it passes, the credential has too much
access: revoke it and create a narrower one.
