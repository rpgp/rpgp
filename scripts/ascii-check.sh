#!/bin/sh
#
# Check that the source code does not contain any non-ASCII or control characters.
#
# Inspired by <https://daniel.haxx.se/blog/2025/05/16/detecting-malicious-unicode/>.
export LC_ALL=C
if git ls-files -z -- ':!CHANGELOG.md' ':!cliff.toml' ':!tests/' | xargs -0 grep -n '[^[:print:][:space:]]'; then
	exit 1
fi
