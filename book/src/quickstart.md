# Quickstart and Installation

Install the prebuilt binary for macOS, Linux, or Windows, or build directly from crates.io.

## Platform installation

```sh
cargo install nightlatch
cargo binstall nightlatch
curl -fsSL https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.4.0/install.sh | sh
```

macOS and Linux Homebrew formula from this repository checkout

```sh
brew install --formula ./packaging/homebrew/nightlatch.rb
```

Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.4.0/install.ps1 | iex"
```

## Five-step vault workflow

Set a synthetic test passphrase and enroll a credential from a file on disk, then inspect health, mint a scoped token, explain the grant without decrypting the secret, inject it into one child process, and cut off the run.

```sh
export NIGHTLATCH_PASSPHRASE='SYNTHETIC-TEST-VALUE-passphrase'
printf 'SYNTHETIC-TEST-VALUE-storage-key\n' > secret.txt

nightlatch --state vault.json --route passphrase enroll \
  --name storage-api --value-file secret.txt --scope artifacts:read
rm secret.txt

nightlatch doctor --state vault.json

TOKEN=$(nightlatch --state vault.json grant \
  --credential storage-api --scope artifacts:read --ttl 300 --run run-1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

nightlatch explain --state vault.json --token "$TOKEN" --scope artifacts:read --pretty

curl -fsSLO https://raw.githubusercontent.com/david-engelmann/nightlatch/v0.4.0/examples/redeem_wrapper.py
NIGHTLATCH_TOKEN=$TOKEN python3 redeem_wrapper.py \
  --state vault.json --scope artifacts:read --env-var STORAGE_TOKEN \
  -- /bin/sh -c 'test -n "$STORAGE_TOKEN"'

nightlatch --state vault.json cutoff --run run-1
```

Every inspection command keeps the credential secret, passphrase, and raw capability token out of stdout and audit files.
