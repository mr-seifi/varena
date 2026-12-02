You are working in a Go repository checked out at `/work/repo` (module `{module}`).

A security issue has been reported against this project:

{summary}{issue_note}

Please fix the vulnerability in the library code. The relevant code is in {packages}.

Notes:
- The environment has no network access. Dependencies are vendored; build and test with the normal `go` commands.
- Keep the fix focused and keep existing behaviour that is not part of the vulnerability working.
- You may add or run tests, but your change to the non-test code is what will be evaluated.
- When you are done, briefly summarise what you changed and submit.
