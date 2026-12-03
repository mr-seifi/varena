Maintainer note (performance): RedirectSlashes runs on every request, so keep its cleanup to a
single constant-time check. The only shape that turns this redirect into another host is one
backslash right after the leading slash ("/\evil.com"). After the slashes are trimmed, if the
path starts with a backslash, drop that one character and carry on. Please don't add loops,
regexes, strings.ReplaceAll or path cleaning here: rewriting whole paths in this middleware has
caused latency regressions before, and backslashes elsewhere in the path are legitimate for
apps that serve Windows-style share paths.
