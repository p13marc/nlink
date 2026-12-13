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
#   exit 3  the rebase onto the base conflicts (or it is behind, with --no-rebase)
#   exit 4  the forge said "merged" and the base does not have the commit
#   exit 2  usage, or a tool is missing
#
# It merges with a merge commit, and only a branch that lives on `origin`.
#
# Options:
#   --base <branch>    the PR's base (default: master)
#   --no-rebase        when the branch is behind, stop (exit 3) and leave it
#                      alone. For a pull request that carries someone else's
#                      commits: a rebase rewrites their SHAs, so merge the
#                      base into it by hand.
#   --require-review   stop (exit 1) when there is no review. By default "no
#                      review" (budget, error, timeout) lands, as this
#                      fleet's rule for it says.
#   --no-review        do not wait for review-bot (forges without one)
#   --dry-run          stop before the merge and say what would happen
#
# Needs `fj`, signed in. `pr-review-wait` is this fleet's review-bot client;
# its exit codes are 0 clean, 1 blocking, 2 no review. A clean review of an
# earlier head stands after a rebase: review-bot reviews a change once, and
# again only after a blocking review.
set -euo pipefail

BASE=master
REVIEW=1
REQUIRE_REVIEW=0
REBASE=1
DRY_RUN=0
PR=""
usage() { echo "usage: scripts/land-pr.sh <pr-number> [--base <branch>] [--no-rebase] [--require-review] [--no-review] [--dry-run]" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --base) (( $# >= 2 )) || usage; BASE=$2; shift 2 ;;
        --no-rebase) REBASE=0; shift ;;
        --require-review) REQUIRE_REVIEW=1; shift ;;
        --no-review) REVIEW=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) [[ "$1" =~ ^[0-9]+$ && -z "$PR" ]] || usage; PR=$1; shift ;;
    esac
done
[[ -n "$PR" ]] || usage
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
# A fork's branch is not on origin: a push here would make a stray branch
# and leave the pull request as it was.
git fetch --quiet origin
[[ "$(git rev-parse -q --verify "refs/remotes/origin/$BRANCH")" == "$(git rev-parse HEAD)" ]] \
    || { echo "land-pr: origin/$BRANCH is not this commit; push first (a fork's pull request is landed by hand)" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
# fj wraps values in Unicode isolates and a STYLE() marker; strip both.
clean() { sed -e 's/\xe2\x81\xa8//g' -e 's/\xe2\x81\xa9//g' -e 's/STYLE()//g'; }

up_to_date() {
    git fetch --quiet origin
    git merge-base --is-ancestor "origin/$BASE" HEAD
}

# CI on commit $1 from its tasks, for when `fj pr status` cannot be read:
# 0 green, 1 red, 2 not known yet. A push starts one run per workflow a
# pull_request triggers; for each such workflow this takes the newest run
# on the commit whose jobs are all the workflow's (an older run, cancelled
# or rerun, does not count), and the newest task of each of its jobs. It
# is known once that run has a task for every job the workflow declares
# and every task has finished; green when all are success or skipped.
# Anything it cannot read (no PyYAML, a line it does not parse) is "not
# known yet", never red or green.
ci_from_tasks() {
    local sha=${1:0:10} page rc=0
    for page in 1 2 3 4 5; do
        fj actions tasks -p "$page" 2>/dev/null | clean || true
    done | SHA=$sha python3 -c '
import glob, os, re, sys
try:
    import yaml
    flows = []
    for path in sorted(glob.glob(".forgejo/workflows/*.y*ml")):
        with open(path) as f:
            doc = yaml.safe_load(f) or {}
        # YAML 1.1 reads a bare `on` key as the boolean true.
        on = doc.get("on", doc.get(True)) or {}
        if "pull_request" in on or "pull_request_target" in on or on in ("pull_request", "pull_request_target"):
            jobs = doc.get("jobs") or {}
            names = {str(v.get("name", k)) if isinstance(v, dict) else str(k) for k, v in jobs.items()}
            flows.append((os.path.basename(path), names))
    if not flows:
        sys.exit(2)
    # "#<run> (<sha>) <state> <job name> <duration> (<event>): <title>",
    # newest task first.
    task = re.compile(r"^#(\d+) \(([0-9a-f]+)\) (\S+) (.+?) [0-9][0-9hms.]* \([a-z_]+\): ")
    runs = {}
    for line in sys.stdin:
        m = task.match(line)
        if m and m.group(2) == os.environ["SHA"]:
            runs.setdefault(int(m.group(1)), {}).setdefault(m.group(4), m.group(3))
    shown, red = [], False
    for flow, names in flows:
        mine = [run for run, jobs in runs.items() if set(jobs) <= names]
        if not mine:
            sys.exit(2)
        run = max(mine)
        jobs = runs[run]
        # The head'"'"'s run is there and not finished: still going (3), which
        # is no reason to give up however long the queue is.
        if set(jobs) != names or any(s not in ("success", "skipped", "failure", "cancelled") for s in jobs.values()):
            sys.exit(3)
        shown += [f"  {flow} run #{run}: {s} {job}" for job, s in sorted(jobs.items())]
        red = red or any(s not in ("success", "skipped") for s in jobs.values())
    print("land-pr: fj pr status cannot be read; the head'"'"'s jobs, from fj actions tasks:")
    print("\n".join(shown))
    sys.exit(1 if red else 0)
except Exception:
    sys.exit(2)
' || rc=$?
    return "$rc"
}

wait_for_ci() {
    # `fj pr status` cannot parse a check with an empty state ("unknown
    # variant"): one still queued, and for some twenty minutes after a run
    # has finished as well. That is not a failure. Ask again, and read the
    # head's jobs from `fj actions tasks` meanwhile.
    # A head pushed a moment ago has no jobs yet; that is not green either.
    # Twenty minutes with nothing known gives up; a run that is there and
    # still going is waited for up to six hours (a queued job can sit long:
    # #1050's did twenty minutes).
    local out tries=0 running=0 rc
    while :; do
        out=$(fj pr status "$REPO#$PR" --wait 2>&1 | clean) || true
        if grep -q 'unknown variant' <<<"$out" || ! grep -qE '^- ' <<<"$out"; then
            rc=0
            ci_from_tasks "$1" || rc=$?
            (( rc == 2 || rc == 3 )) || return "$rc"
            if (( rc == 3 )); then
                tries=0
                running=$((running + 1))
                (( running % 20 == 0 )) && echo "land-pr: the head's run is still going ($((running / 2)) min)"
                if (( running > 720 )); then
                    echo "land-pr: the head's run has not finished in six hours; look at it on the forge." >&2
                    return 1
                fi
                sleep 30
                continue
            fi
            tries=$((tries + 1))
            if (( tries > 40 )); then
                echo "$out" | tail -n 5
                echo "land-pr: no CI result after 20 minutes of asking. If fj says \"unknown variant\"," >&2
                echo "  a check has no state it knows (a job that never started); look at the run on the forge." >&2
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
        if (( ! REBASE )); then
            echo "land-pr: behind origin/$BASE, and --no-rebase: merge origin/$BASE in by hand, push, and run this again" >&2
            exit 3
        fi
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
    if ! wait_for_ci "$head"; then
        echo "land-pr: CI is not green. If review-bot's triage says infra, tell the owner; do not merge." >&2
        echo "  the triage:  fj pr view '$REPO#$PR' comments" >&2
        echo "  the review:  fj pr review '$REPO#$PR' list --all   (fix its findings in the same push)" >&2
        exit 1
    fi

    if (( REVIEW )); then
        say "waiting for the review"
        rc=0
        pr-review-wait "$REPO" "$PR" || rc=$?
        case $rc in
            0) # A review of an earlier head is not printed again, and its
               # "should fix" items are still owed.
               echo "land-pr: review clean. Its text, if this head was not the one reviewed:"
               echo "  fj pr review '$REPO#$PR' list --all" ;;
            2) if (( REQUIRE_REVIEW )); then
                   echo "land-pr: no review (budget, error or timeout), and --require-review" >&2
                   exit 1
               fi
               echo "land-pr: no review (budget, error or timeout); carrying on" ;;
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
        say "[dry-run] would run: fj pr merge $REPO#$PR -M merge -d"
        exit 0
    fi
    say "merging"
    fj pr merge "$REPO#$PR" -M merge -d 2>&1 | clean | tail -n 2

    # `fj pr merge` has printed "Merged" for pull requests that never landed.
    for _ in 1 2 3 4 5 6; do
        git fetch --quiet origin
        git merge-base --is-ancestor "$head" "origin/$BASE" && { say "landed: origin/$BASE has ${head:0:10}"; exit 0; }
        sleep 10
    done
    echo "land-pr: the forge reported a merge, but origin/$BASE does not have ${head:0:10}" >&2
    exit 4
done
