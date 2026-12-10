# Quickstart and Installation

Install the prebuilt binary for macOS, Linux, or Windows, or build directly from crates.io.

## Platform installation

```sh
cargo install nightlatch
cargo binstall nightlatch
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.4.1/install.sh | sh
```

macOS and Linux Homebrew tap

```sh
brew install david-engelmann/tap/nightlatch
```

Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.4.1/install.ps1 | iex"
```

## Five-step vault workflow

Set a synthetic test passphrase and enroll a credential from a file on disk, then inspect health, mint a scoped token, explain the grant without decrypting the secret, inject it into one child process, and cut off the run.

```sh
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
STATE="$PWD/vault.json"
printf 'SYNTHETIC-TEST-VALUE-storage-key\n' > secret.txt

nightlatch --state "$STATE" --route passphrase enroll \
  --name storage-api --value-file secret.txt --scope artifacts:read
rm secret.txt

nightlatch doctor --state "$STATE"

TOKEN=$(nightlatch --state "$STATE" grant \
  --credential storage-api --scope artifacts:read --ttl 300 --run run-1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

nightlatch explain --state "$STATE" --token "$TOKEN" --scope artifacts:read --pretty

git clone https://github.com/david-engelmann/nightlatch.git && cd nightlatch
NIGHTLATCH_TOKEN="$TOKEN" python3 examples/redeem_wrapper.py \
  --state "$STATE" --scope artifacts:read --env-var STORAGE_TOKEN \
  -- /bin/sh -c 'test -n "$STORAGE_TOKEN"'

nightlatch --state "$STATE" cutoff --run run-1
```

Every inspection command keeps the credential secret, passphrase, and raw capability token out of stdout and audit files.
