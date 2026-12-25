#!/bin/sh -ue
#
# Prints the release notes draft for a release tag: the commits since the prior
# release, or a note that there is none. It prints only facts taken from git.
# .github/workflows/release_notes.sh v0.2.0

tag=$1

# The prior release is the highest v* tag that sorts below ${tag} in version order.
# Plain `git tag -l` sorts lexically, which would put v0.10.0 before v0.2.0.
prior_tag=$(git tag -l 'v*' --sort=v:refname | awk -v t="${tag}" '$0 == t { print prev; exit } { prev = $0 }')

if [ -z "${prior_tag}" ]; then
  echo "First release."
  exit 0
fi

printf '## Changes since %s\n\n' "${prior_tag}"
# Whole lines only, and stay under GitHub's release body limit (125000 characters).
git log --no-merges --format='- %s (%h)' "${prior_tag}..${tag}" | awk -v max=100000 -v range="${prior_tag}..${tag}" '
  { n += length($0) + 1 }
  n > max { print "- ... truncated; see git log " range; exit }
  { print }
'
