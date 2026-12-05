# GitHub Ruleset Enforcement Utility

Ensure a templated ruleset is applied to every active non-fork repository owned by a user or organisation. The script inspects each repository, determines the required workflow checks for the target branch, and then creates or updates the repository ruleset accordingly.

## Setup

Create a fine-grained personal access token (PAT) with the following permissions:

| Permission     | Level          |
| -------------- | -------------- |
| Actions        | Read-only      |
| Administration | Read and write |
| Contents       | Read-only      |
| Metadata       | Read-only      |

## Usage

For organisations:

```shell
uv run main.py --org my-org --token <token> --templates-dir templates --target-branch main
```

For individuals:

```shell
uv run main.py --user my-user --token <token> --templates-dir templates --target-branch main
```

You can also provide `--org`, `--user`, and `--token` via the `GITHUB_ORG`, `GITHUB_USER`, and `GITHUB_TOKEN` environment variables (and control verbosity with `LOG_LEVEL`).

Available options:

```shell
usage: main.py [-h] [--org ORG] [--user USER] [--token TOKEN] [--templates-dir TEMPLATES_DIR]
               [--target-branch TARGET_BRANCH] [--dry-run] [--debug]
               [--skip-repository SKIP_REPOSITORIES] [--exclude-required-check EXCLUDED_REQUIRED_CHECKS]

Ensure a GitHub ruleset is enforced across an owner account.

options:
  -h, --help            show this help message and exit
  --org ORG             GitHub organisation name
  --user USER           GitHub user name
  --token TOKEN         GitHub token with admin:org scope (or set GITHUB_TOKEN)
  --templates-dir TEMPLATES_DIR
                        Directory containing ruleset templates. The default template must have source
                        'MattKobayashi/github-ruleset-enforcement'. Repository-specific templates are
                        identified by a different source field in 'owner/repo' format.
  --target-branch TARGET_BRANCH
                        Branch to enforce pull request checks on
  --dry-run             Show proposed ruleset changes without applying them
  --debug               Show diff-style ruleset changes for each repository
  --skip-repository, --skip-repo SKIP_REPOSITORIES
                        Repository name to skip (can be specified multiple times)
  --exclude-required-check EXCLUDED_REQUIRED_CHECKS
                        Workflow job name to exclude from required status checks (can be specified multiple times)
```

### Dry Run

Pass `--dry-run` to see the proposed ruleset payloads for each repository without making any API changes (add `--debug` to print unified diffs). This is useful for validating the resulting configuration before enforcing it:

```shell
uv run main.py --user my-user --token <token> --dry-run --debug
```

### Skipping repositories

Pass `--skip-repository repo-name` (repeatable) to exclude specific repositories from enforcement:

```shell
uv run main.py --org my-org --token <token> --skip-repository legacy-repo --skip-repository sandbox
```

### Excluding jobs from required checks

Pass `--exclude-required-check` (repeatable) to exclude specific workflow job names from being added as required checks:

```shell
uv run main.py --org my-org --token <token> --exclude-required-check Analyze --exclude-required-check dependency-review
```

### Tests

```shell
uv run python -m unittest tests/test_main.py
```
