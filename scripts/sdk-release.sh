#!/usr/bin/env bash
# Assemble and import the same unpublished release commit on independent runners.
set -euo pipefail

files=(libsyntra_go_linux_{amd64,arm64}.{a,json})
ref=refs/heads/sdk-release-candidate

check_tree() {
  local candidate=$1 base=$2 expected
  test "$(git show -s --format=%P "$candidate")" = "$base"
  expected=$(printf 'A\t%s\n' "${files[@]}" | LC_ALL=C sort)
  test "$(git diff --name-status --no-renames --ignore-submodules=none "$base" "$candidate" | LC_ALL=C sort)" = "$expected"
}

case "$1" in
  assemble)
    inputs=$2 bundle=$3 version=$4
    base=$(git rev-parse HEAD)
    for file in "${files[@]}"; do
      test -f "$inputs/$file" && test ! -L "$inputs/$file" && test ! -e "$file" && test ! -L "$file" || exit 1
      cp -- "$inputs/$file" "$file"
    done
    git add -- "${files[@]}"
    git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
      commit -m "chore(release): package Syntra Go $version"
    candidate=$(git rev-parse HEAD)
    check_tree "$candidate" "$base"
    git update-ref "$ref" "$candidate"
    git bundle create "$bundle" "$ref" "^$base"
    printf 'commit=%s\n' "$candidate" >> "$GITHUB_OUTPUT"
    # shellcheck disable=SC2016
    printf 'Candidate `%s` for `%s` from `%s`.\n' "$candidate" "$version" "$base" >> "$GITHUB_STEP_SUMMARY"
    ;;
  import)
    bundle=$2 candidate=$3 base=$4
    [[ "$candidate" =~ ^[0-9a-f]{40}$ && "$base" =~ ^[0-9a-f]{40}$ ]]
    test "$(git rev-parse HEAD)" = "$base"
    git bundle verify "$bundle"
    git fetch --no-tags "$bundle" "$ref"
    test "$(git rev-parse FETCH_HEAD)" = "$candidate"
    check_tree "$candidate" "$base"
    ;;
  *) exit 2 ;;
esac
