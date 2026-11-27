#!/usr/bin/env bash
# Downloads a release of secrets-chad, checks it against SHA256SUMS of that release, and adds it to the PATH of the job.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
version=${VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$here/Cargo.toml" | head -1)}
version=${version#v}

case "$RUNNER_OS-$RUNNER_ARCH" in
  Linux-X64) target=x86_64-unknown-linux-musl ;;
  Linux-ARM64) target=aarch64-unknown-linux-musl ;;
  macOS-ARM64) target=aarch64-apple-darwin ;;
  macOS-X64) target=x86_64-apple-darwin ;;
  *)
    echo "::error::no secrets-chad release for $RUNNER_OS $RUNNER_ARCH"
    exit 1
    ;;
esac

file=secrets-chad-$target.tar.gz
dir=$RUNNER_TEMP/secrets-chad-$version
mkdir -p "$dir/bin"
cd "$dir"
if ! gh release download "v$version" --repo "$REPOSITORY" --pattern "$file" --pattern SHA256SUMS --clobber; then
  echo "::error::cannot download $file of v$version from $REPOSITORY"
  exit 1
fi
want=$(awk -v f="$file" '$2 == f { print $1 }' SHA256SUMS)
if command -v sha256sum > /dev/null; then got=$(sha256sum "$file"); else got=$(shasum -a 256 "$file"); fi
if [ -z "$want" ] || [ "$want" != "${got%% *}" ]; then
  echo "::error::$file does not match SHA256SUMS"
  exit 1
fi
tar -xzf "$file" -C bin secrets-chad
echo "$dir/bin" >> "$GITHUB_PATH"
"$dir/bin/secrets-chad" --version
