#!/bin/sh -ue
#
# This script generates the release notes draft for a specific release tag.
# .github/workflows/release_notes.sh v0.2.0

tag=$1

# The prior release is the highest v* tag that sorts below ${tag} in version order.
# Plain `git tag -l` sorts lexically, which would put v0.10.0 before v0.2.0.
prior_tag=$(git tag -l 'v*' --sort=v:refname | awk -v t="${tag}" '$0 == t { print prev; exit } { prev = $0 }')

git config log.mailmap true

# strip the v off the tag name more shell portable than ${tag:1}
version=$(echo "${tag}" | cut -c2-100) || exit 1

if [ -n "${prior_tag}" ]; then
  changelog=$(git log --format='%h %s %aN, %(trailers:key=co-authored-by)' "${prior_tag}..${tag}")
else
  # Without a prior tag the range would be the whole history, which does not belong in
  # release notes and can exceed GitHub's release body limit (125000 characters).
  changelog="This is the first andsifr release; there is no prior tag to list changes from."
fi

# Keep the body under GitHub's limit even for a very long range.
max_changelog=100000
if [ "${#changelog}" -gt "${max_changelog}" ]; then
  changelog="$(printf '%s' "${changelog}" | head -c "${max_changelog}")
...
(truncated: see git log ${prior_tag}..${tag} for the full list)"
fi

cat <<EOF
andsifr ${version} supports X and Y and notably fixes Z

TODO: classify the below into up to 4 major headings and the rest as bulleted items in minor changes
The published release notes should only include the summary statement in this section.

${changelog}

## X packages

Don't forget to cite who was involved and why

## andsifr Y

## Minor changes

TODO: don't add trivial things like fixing spaces or non-concerns like build glitches

* Z is now fixed thanks to Yogi Bear

EOF
