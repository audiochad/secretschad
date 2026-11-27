# Migrate from AWS Secrets Manager

> **Summary:** for coding agents: move a program's secrets from AWS Secrets Manager to secretschad, and switch the program to environment variables.\
> **Key terms:** import, dry run, mapping, machine device, SECRETS_DEVICE, waiting period.\
> **Related:** [Start](start.md) · [Machines](machines.md) · [Coding agents](agents.md) · [§11.4](../spec.md#114-secret-commands)

This recipe moves the secrets of one program from AWS Secrets Manager into one environment of a secretschad project. The
CLI reads AWS with the `aws` CLI and prints a mapping from AWS names to secret names, and never a value. The program then
reads environment variables that `secrets-chad run` or an `.env` file gives it. Both systems run side by side until the
person decides to delete the AWS secrets. Do every step with a dry run first, and show large plans to the person.

## Before you start

The person installs the `aws` CLI and logs it in with an account that can read the secrets. They also log in to a
secretschad host ([start](start.md)). Check both:

```sh
aws sts get-caller-identity          # an AWS account; prints no secret
secrets-chad whoami
secrets-chad -e myapp/prod init      # or: secrets-chad project create myapp/prod, then init
```

## Find where the program reads AWS

Search the code and the deploy files. There are two common patterns:

| Pattern | Signs in the repository |
|---|---|
| The program calls the SDK at run time | `GetSecretValue`, `get_secret_value`, `SecretsManagerClient`, `secretsmanager` in imports |
| The deploy fetches values and writes them into the environment or a file | `aws secretsmanager get-secret-value` in scripts, CI workflows, container entrypoints, task definitions with `secrets:` or `valueFrom` |

Write down each AWS secret name, the keys of its JSON value that the program uses, and the environment variable or
setting that receives each one. Do not print a value to find out its shape: the mapping of the next step shows the keys.

## Import with a dry run first

A JSON secret gives one secret per value; a plain string gives one secret named after the last part of the AWS name.
Names become upper case with `[A-Z0-9_]`. Two values with one name are refused. Rename one of them by its source, as the
mapping prints it: `--rename aws:myapp/prod/api/key=API_KEY`, or `--rename aws:myapp/prod/db.password=DB_PASSWORD` for a
JSON key.

```sh
secrets-chad --dry-run import --from 'aws:myapp/prod/*' --region eu-west-1
```

The output is the mapping, then the plan:

```text
aws:myapp/prod/db.password -> PASSWORD v1
aws:myapp/prod/db.username -> USERNAME v1
aws:myapp/prod/stripe -> STRIPE v1
create PASSWORD
create USERNAME
create STRIPE
```

Choose names that the program will read, and run the import:

```sh
secrets-chad import --from 'aws:myapp/prod/*' --region eu-west-1 \
  --rename PASSWORD=DATABASE_PASSWORD --rename USERNAME=DATABASE_USER --rename STRIPE=STRIPE_KEY
```

`--profile` chooses an AWS profile. Without `--overwrite`, names that exist are skipped and listed. A binary secret, a
`null`, an empty object, or an array that holds an object, an array or `null` stops the import before anything is
written; the error names its source. Add the names to `required` in `.secrets.toml`, and check them:

```sh
secrets-chad check
```

## Nested JSON secrets

A nested object unpacks. Its keys join with `__` in the name and with `.` in the source. A number or a boolean keeps its
JSON text. An array of strings, numbers and booleans becomes one secret with its compact JSON text. For example, the
secret `myapp/prod/app` holds:

```json
{"db": {"host": "db.example.com", "port": 5432}, "hosts": ["a.example.com", "b.example.com"],
 "gcp": {"type": "service_account", "project_id": "example"}}
```

The program reads the service-account key as one JSON value, so keep `gcp` whole:

```sh
secrets-chad --dry-run import --from aws:myapp/prod/app --whole aws:myapp/prod/app.gcp
```

```text
aws:myapp/prod/app.db.host -> DB__HOST v1
aws:myapp/prod/app.db.port -> DB__PORT v1
aws:myapp/prod/app.gcp -> GCP v1
aws:myapp/prod/app.hosts -> HOSTS v1
create DB__HOST
create DB__PORT
create GCP
create HOSTS
```

`GCP` holds `{"type":"service_account","project_id":"example"}`, and `HOSTS` holds
`["a.example.com","b.example.com"]`. `--separator _` gives `DB_HOST` and `DB_PORT`. A rename works at any depth:
`--rename aws:myapp/prod/app.db.host=DATABASE_HOST`. A key with a character outside `[A-Za-z0-9_-]` is a JSON string in
the source: `aws:myapp/prod/app."db.v2".host`. A path has at most 8 keys, and one import makes at most 1000 secrets.
An AWS name with a character outside `[A-Za-z0-9_/-]` is a JSON string too: `aws:"myapp.prod".db.host` is a key of the
secret `myapp.prod`, and `--from 'aws:"myapp.prod"'` reads it. `secrets-chad import config.json --format json` follows
the same rules, with sources such as `config.json:db.host`, but its keys keep their case: `db__host`. A file key that
does not give a valid name, such as `api-key`, is refused; rename it by its source: `--rename config.json:api-key=API_KEY`.

## Switch the program to environment variables

Replace each SDK call with a read of the environment variable, in the program's usual way. Remove the AWS SDK if nothing
else uses it. Then start the program with its secrets:

```sh
secrets-chad run -- ./server                          # values in this one process's environment
secrets-chad export --format env --out .env --merge   # for a program or a host that reads .env
```

In deploy scripts, replace `aws secretsmanager get-secret-value` with `secrets-chad run` or `secrets-chad export`.

## Replace IAM access with machine keys

Each server or CI job gets its own machine key with read access to one environment ([machines](machines.md),
[GitHub Actions](github-actions.md)). A person approves each one:

```sh
secrets-chad machine create web-1 -e myapp/prod --out machine.key
secrets-chad --yes machine create deploy -e myapp/prod --github
```

The machine reads the key from `SECRETS_DEVICE`. After the switch, remove the IAM permissions for `secretsmanager` from
the roles of the program; the person or their AWS administrator does this.

## Run both side by side

Keep the AWS secrets unchanged while the program runs on secretschad. Deploy to one environment first, then the next.
A value that changes in this period must change in both places, or the import runs again with `--overwrite`. To go
back, deploy the previous version of the program.

## Verify

```sh
secrets-chad check                   # exit 1 if a required name is missing
secrets-chad verify                  # the project log and every secret verify
secrets-chad audit --limit 20        # owners: the machines read the secrets
```

## Delete the AWS secrets

Delete nothing in AWS on your own. After a waiting period that the person chooses, and only when they say so, they
delete the secrets in AWS. AWS keeps a deleted secret for a recovery window of 7 to 30 days.

Spec: [§11.4](../spec.md#114-secret-commands).
