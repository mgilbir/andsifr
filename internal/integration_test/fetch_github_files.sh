#!/usr/bin/env bash
# Usage: fetch_github_files.sh [--merge] <owner/repo> <ref> <dest-dir> <path>...
#
# Copies the files matching each <path> (a glob relative to the repository
# root, e.g. 'test/core/*.wast') in github.com/<owner/repo> at <ref> flat into
# <dest-dir>. By default <dest-dir> is replaced; with --merge the files are
# added to it and nothing else in it is removed.
#
# The repository is fetched as a single archive rather than file by file, so a
# run makes one request instead of hundreds and does not depend on the GitHub
# REST API. Transient failures (timeouts, HTTP 429/5xx) are retried. Any other
# HTTP error, or a <path> that matches nothing, fails the script and leaves
# <dest-dir> untouched: an error page must never be written in place of a file.
set -euo pipefail

merge=0
if [ "${1:-}" = "--merge" ]; then
  merge=1
  shift
fi

if [ "$#" -lt 4 ]; then
  echo "usage: $0 [--merge] <owner/repo> <ref> <dest-dir> <path>..." >&2
  exit 2
fi

repo=$1
ref=$2
dest=$3
shift 3

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/src" "$tmp/out"
curl --fail --silent --show-error --location --retry 5 --retry-connrefused \
  "https://github.com/${repo}/archive/${ref}.tar.gz" -o "$tmp/src.tar.gz"
tar -xzf "$tmp/src.tar.gz" -C "$tmp/src" --strip-components 1

for pattern in "$@"; do
  matched=0
  for f in "$tmp/src/"$pattern; do
    [ -f "$f" ] || continue
    name=$(basename "$f")
    if [ -e "$tmp/out/$name" ]; then
      echo "$0: $name is matched more than once" >&2
      exit 1
    fi
    cp "$f" "$tmp/out/$name"
    matched=1
  done
  if [ "$matched" -eq 0 ]; then
    echo "$0: no files match $pattern in ${repo}@${ref}" >&2
    exit 1
  fi
done

if [ "$merge" -eq 0 ]; then
  rm -rf "$dest"
fi
mkdir -p "$dest"
cp "$tmp/out/"* "$dest/"
