# purged-secret-check

You committed a secret, rewrote the history and force-pushed. The secret is
gone from every branch, but GitHub may still serve the old commit to anyone who
has its SHA. This tool tells you which leaked commits are still readable.

한국어: 비밀 키를 git 히스토리에서 지운 뒤에도 옛 커밋이 GitHub에서 계속 열리는지
확인하는 도구입니다. 본인이 관리하는 저장소에만 쓸 수 있고, 키 값은 출력하지 않습니다.

## Use

Needs Python 3.10+ and the [GitHub CLI](https://cli.github.com/), signed in as an
administrator of the repository. Secret scanning must be enabled there. No other
packages are needed.

```
python purged_secret_check.py OWNER/NAME
python purged_secret_check.py OWNER/NAME --json
```

Example output (made-up values):

```
dangling    alert #2 (open) example_token 3f1c0a9be2d4 app/settings.py
not-public  alert #1 (resolved) example_token 91bb07c2e6aa config.py
1 commit(s) with a secret are publicly readable.
Revoke these credentials first. Then ask GitHub Support to purge the commits.
```

| Status | Meaning |
|---|---|
| `in-history` | Public, and still part of the default branch |
| `dangling` | Public by SHA, but not part of the default branch. It may be a leftover of a rewrite, or sit on another branch |
| `not-public` | An anonymous visitor gets 404 |
| `unknown` | Rate limit or outage. Never counted as safe |

Exit code: `0` nothing exposed, `1` something exposed, `2` error or incomplete check.

## How it works

1. Reads the repository's secret scanning alerts through `gh`, with
   `hide_secret=true` so the values are never in the response.
2. Requests each leaking commit's page without signing in.
3. For public commits, compares the SHA with the default branch to tell
   `in-history` from `dangling`.

## Limits

- It only knows about secrets that GitHub secret scanning detected.
- `not-public` does not mean the secret is safe. Forks, clones and caches can
  still have it. **Revoking the credential is the only real fix.**
- It does not check whether a credential still works.
- Secrets in issues, wikis or pull requests are counted but not checked.

If something is exposed, revoke or rotate the credential first, then follow
GitHub's guide to
[removing sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## Tests

```
python -m unittest discover -s tests -t .
```

Written with help from Claude Code. MIT license.
