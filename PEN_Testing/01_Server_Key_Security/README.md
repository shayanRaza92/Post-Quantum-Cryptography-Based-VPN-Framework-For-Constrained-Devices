# Test 1: the gateway's private key and other secrets

**Question:** can someone who gets a copy of the repository, or of the gateway laptop, find the gateway's private key or a Wi-Fi password?

**Why it matters:** the gateway's ML-DSA-44 key is made from a 32-byte seed. Anyone with that seed can rebuild the private key and run a fake gateway that every ESP32 trusts.

**What we already know:** the seed is written directly in `PQC_VPN/laptop_server/config.py` (`SERVER_PRIVATE_SEED_HEX`). This is fine for a lab project, but a real system would have to load it from a file that is not in git, or from an environment variable. This test documents that finding with evidence.

## What the test does

No network and no device are needed. It only reads files.

1. `scripts/inspect_server_config.py` checks:
   * whether the seed is written in the code;
   * whether the `config.h` files hold real Wi-Fi passwords or placeholders;
   * whether `.gitignore` keeps the built libraries out of git.

   It never prints the private key.
2. `scripts/scan_secrets.py` runs [gitleaks](https://github.com/gitleaks/gitleaks) and [trufflehog](https://github.com/trufflesecurity/trufflehog) over the files and the whole git history, using the rules in `gitleaks.toml`. With `--dry-run` it only prints the commands.

```bash
cd PEN_Testing/01_Server_Key_Security
python scripts/inspect_server_config.py
python scripts/scan_secrets.py --dry-run
python scripts/scan_secrets.py --run          # writes the scanner reports to reports/
```

## Pass or fail

* **Pass:** no private seed and no real Wi-Fi password in any tracked file or in the git history.
* **Fail:** a seed or password is found, even in an old commit.

**Expected result:** fail on the gateway seed (known).

**Fix:** load the seed from an untracked file, make a new key, and remove the old one from the git history.
