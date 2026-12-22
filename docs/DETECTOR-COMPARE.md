# Detector comparison: ocluso and Gitleaks

A check of which kinds of key ocluso's detector finds, next to [Gitleaks](https://github.com/gitleaks/gitleaks),
on the same files. It is for us, to see what each misses and what each flags that is not a key.

## What the files are

`internal/detectcompare/corpus` holds about twenty files of the kind a project has: `.env` files, shell scripts and a
Makefile with passwords in commands (`PGPASSWORD=`, `sshpass -p`, `mysql -p`, `curl -H "Authorization: Bearer …"`),
GitHub Actions and GitLab CI settings, Kubernetes manifests and a kubeconfig, Terraform (`.tf`, `.tfvars`), Docker
Compose, a Jupyter notebook, JSON and YAML app settings, `.npmrc`. They also hold decoys: things that are not keys but
sit where keys do, such as placeholders, the example key from AWS's documentation, checksums, commit ids, UUIDs,
public keys and certificates, a Firebase web config and token endpoints like `OAUTH2_TOKEN_ENDPOINT`.

**Every key is made up.** The files in the repository have placeholders (`@@github-classic@@`); the test fills them in
when it runs, from a fixed seed, so the repository holds no realistic key and every run makes the same files. The keys
have the format of a real provider's (GitHub, GitLab, AWS, Stripe test mode, Slack, OpenAI, Anthropic, private key
blocks and more) and work nowhere. A manifest says which key is on which line and what it is, without values.

## What the results mean

The table says, for each planted key, whether ocluso and Gitleaks reported its line, and for each decoy, whether one of
them raised a false alarm. Counts are per kind.

These are not a measure of how either tool does on real repositories. The files and the mix of kinds were chosen by
us, so there is no total and no percentage, and none should be quoted. A kind that one tool misses here is worth
looking at; that is all.

- **ocluso**: the code `commit-check` runs, over a diff that adds every file, and the `.env` classifier that `ocluso
  report` and `ocluso dotenv` use, on the `.env` files report reads. Other parts of `report` (kubeconfig users, shell
  startup files, other config files) are not in it.
- **Gitleaks**: `gitleaks dir` with its default rules, at the version pinned in
  `.github/workflows/detector-compare.yml`.

## Running it

```bash
make detector-compare                              # ocluso only; the table is build/detector-compare.md
make detector-compare GITLEAKS=/path/to/gitleaks   # both
DETECTOR_CORPUS=/tmp/corpus make detector-compare  # keep the generated files to look at
```

`internal/detectcompare/baseline.txt` lists every planted key ocluso finds now, by file and kind. The test, which
`go test ./...` runs too, fails when ocluso stops finding one of them and says which. Finding more is fine. After a
change that finds more, write the list again: `make detector-baseline`.

In CI, the "Detector comparison" workflow runs once a week and on pull requests that change the detector. It downloads
Gitleaks from its GitHub release, checks the archive against the release's checksums file and the checksum pinned in
the workflow, and puts the table in the job summary and in an artifact. What Gitleaks finds or misses never fails it.

## Adding a case

Put a file under `internal/detectcompare/corpus`, or a line in one, with a placeholder where the value goes:

| Placeholder | |
|---|---|
| `@@kind@@` | a made-up value of that kind (the list is in `kinds.go`) |
| `@@kind:name@@` | the same, when the file has two of that kind |
| `@@kind:name=What it is@@` | with its own description in the table |
| `@@text:name=What it is\|value@@` | a decoy written out in the template |

A line holds one key at most, and never a key beside a decoy. Then run `make detector-baseline` if ocluso finds it.
