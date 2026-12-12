#!/usr/bin/env bash
# Land one pull request through this forge's gates, unattended:
#
#   scripts/land-pr.sh <pr-number>        run in the PR branch's checkout
#
# Forgejo has no merge queue, and since 2026-11-21 it refuses to merge a
# branch that is behind its base. So landing N pull requests is N rounds of
# "rebase, wait for CI, wait for the review, check nothing else merged
# meanwhile, merge, check it really landed". This script is one round, and it
# repeats the round for as long as other merges keep making the branch stale.
# Run it for one PR after another to drain a queue.
#
# It stops, without merging, when a human or an agent has to look:
#   exit 1  the review has blocking findings, or CI is red
#   exit 3  the rebase onto the base conflicts
#   exit 4  the forge said "merged" and the base does not have the commit
#   exit 2  usage, or a tool is missing
#
# Options:
#   --base <branch>   the PR's base (default: master)
#   --no-review       do not wait for review-bot (forges without one)
#   --merge-style <s> merge | rebase | squash (default: merge; an external
#                     contributor's PR must stay `merge`, so its commits keep
#                     their SHAs)
#   --dry-run         stop before the merge and say what would happen
#
# Needs `fj`, signed in. `pr-review-wait` is this fleet's review-bot client;
# its exit codes are 0 clean, 1 blocking, 2 no review.
set -euo pipefail

BASE=master
REVIEW=1
STYLE=merge
DRY_RUN=0
PR=""
while (( $# )); do
    case $1 in
        --base) BASE=$2; shift 2 ;;
        --no-review) REVIEW=0; shift ;;
        --merge-style) STYLE=$2; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        [0-9]*) PR=$1; shift ;;
        *) echo "land-pr: unknown argument $1" >&2; exit 2 ;;
    esac
done
[[ -n "$PR" ]] || { echo "usage: scripts/land-pr.sh <pr-number> [--base master] [--dry-run]" >&2; exit 2; }
command -v fj >/dev/null || { echo "land-pr: fj is not installed" >&2; exit 2; }
if (( REVIEW )) && ! command -v pr-review-wait >/dev/null; then
    echo "land-pr: pr-review-wait is not installed; pass --no-review on a forge without review-bot" >&2
    exit 2
fi

# owner/repo from the origin URL, whatever its scheme.
REPO=$(git remote get-url origin | sed -E 's#(\.git)?$##; s#^.*[:/]([^/]+/[^/]+)$#\1#')
BRANCH=$(git symbolic-ref --short HEAD)
[[ "$BRANCH" != "$BASE" ]] || { echo "land-pr: on $BASE; check out the PR's branch" >&2; exit 2; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "land-pr: the tree has uncommitted changes" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
# fj wraps values in Unicode isolates and a STYLE() marker; strip both.
clean() { sed -e 's/\xe2\x81\xa8//g' -e 's/\xe2\x81\xa9//g' -e 's/STYLE()//g'; }

up_to_date() {
    git fetch --quiet origin
    git merge-base --is-ancestor "origin/$BASE" HEAD
}

wait_for_ci() {
    # `fj pr status` cannot parse a job that is still queued ("unknown
    # variant"); that is not a failure, so ask again.
    # A head pushed a moment ago has no jobs yet; that is not green either.
    local out tries=0
    while :; do
        out=$(fj pr status "$REPO#$PR" --wait 2>&1 | clean) || true
        if grep -q 'unknown variant' <<<"$out" || ! grep -qE '^- ' <<<"$out"; then
            tries=$((tries + 1))
            if (( tries > 40 )); then
                echo "$out" | tail -n 5
                echo "land-pr: no CI result after 20 minutes of asking" >&2
                return 1
            fi
            sleep 30
            continue
        fi
        break
    done
    echo "$out" | tail -n 16
    # Every check line reads "- <State> — <job>"; anything but Success is red.
    if grep -E '^- ' <<<"$out" | grep -vqE '^- Success'; then
        return 1
    fi
    grep -qE '^- Success' <<<"$out"
}

round=0
while :; do
    round=$((round + 1))
    say "round $round: $REPO#$PR ($BRANCH -> $BASE)"

    if ! up_to_date; then
        say "behind origin/$BASE: rebasing"
        if ! git rebase "origin/$BASE"; then
            git rebase --abort || true
            echo "land-pr: the rebase conflicts; resolve it by hand, push, and run this again" >&2
            exit 3
        fi
        git push --force-with-lease --quiet origin "$BRANCH"
        # The forge needs a moment to see the new head before it reports on it.
        sleep 20
    fi
    head=$(git rev-parse HEAD)

    say "waiting for CI on ${head:0:10}"
    if ! wait_for_ci; then
        echo "land-pr: CI is not green. If review-bot's triage says infra, tell the owner; do not merge." >&2
        exit 1
    fi

    if (( REVIEW )); then
        say "waiting for the review"
        rc=0
        pr-review-wait "$REPO" "$PR" || rc=$?
        case $rc in
            0) ;;
            2) echo "land-pr: no review (budget, error or timeout); carrying on" ;;
            *) echo "land-pr: blocking findings. Fix them, or answer them on the PR, then run this again." >&2
               exit 1 ;;
        esac
    fi

    # Another merge may have landed while this one waited; CI on a stale
    # head proves nothing about what would land.
    if ! up_to_date; then
        echo "land-pr: $BASE moved while waiting; going round again"
        continue
    fi
    [[ "$(git rev-parse HEAD)" == "$head" ]] || continue

    if (( DRY_RUN )); then
        say "[dry-run] would run: fj pr merge $REPO#$PR -M $STYLE -d"
        exit 0
    fi
    say "merging"
    fj pr merge "$REPO#$PR" -M "$STYLE" -d 2>&1 | clean | tail -n 2

    # `fj pr merge` has printed "Merged" for pull requests that never landed.
    for _ in 1 2 3 4 5 6; do
        git fetch --quiet origin
        if [[ "$STYLE" == merge ]]; then
            git merge-base --is-ancestor "$head" "origin/$BASE" && { say "landed: origin/$BASE has ${head:0:10}"; exit 0; }
        else
            # Rebase and squash rewrite the commits; compare the trees.
            [[ "$(git rev-parse "origin/$BASE^{tree}")" == "$(git rev-parse "$head^{tree}")" ]] \
                && { say "landed: origin/$BASE has the tree of ${head:0:10}"; exit 0; }
        fi
        sleep 10
    done
    echo "land-pr: the forge reported a merge, but origin/$BASE does not have ${head:0:10}" >&2
    exit 4
done
