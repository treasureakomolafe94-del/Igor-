#!/usr/bin/env bash
# Igor status check. Run from the repo root:
#   ./verify.sh 2>&1 | tee verify-report.txt
# Add --full to also run the Docker sandbox smoke test (proxy + INetSim + agent). Slower.
cd "$(dirname "$0")" || exit 1
FULL=0
[ "$1" = "--full" ] && FULL=1

say()  { printf '\n=== %s ===\n' "$1"; }
ok()   { printf 'PASS   %s\n' "$1"; }
bad()  { printf 'FAIL   %s\n' "$1"; }
warn() { printf 'CHECK  %s\n' "$1"; }

say "1. Git state"
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then bad "not inside a git repo"; exit 1; fi
echo "branch:      $(git branch --show-current)"
echo "remote:      $(git remote get-url origin 2>&1)"
echo "last commit: $(git log -1 --format='%h %s')"
if git fetch origin >/dev/null 2>&1; then
  echo "behind ahead of origin/main (0 0 means in sync): $(git rev-list --left-right --count origin/main...HEAD 2>&1)"
else
  warn "could not reach GitHub, so sync status is unknown"
fi
if [ -z "$(git status --short)" ]; then echo "uncommitted changes: none"; else echo "uncommitted changes:"; git status --short | head -20; fi

say "2. Commit author emails (must be noreply, never your Gmail)"
git log --format='%ae' | sort -u
if git log --format='%ae' | grep -qvi 'noreply'; then bad "at least one commit uses a non-noreply email"; else ok "all commits use a noreply email"; fi

say "3. Secrets and unsafe files in tracked files"
if git ls-files | grep -E '(^|/)\.env$|id_ed25519|id_rsa|\.pem$'; then bad "sensitive file is tracked (listed above)"; else ok "no .env or key files tracked"; fi
KEYFILES=$(git grep -lE 'AKIA[0-9A-Z]{16}' -- . 2>/dev/null)
BADKEYS=""
for f in $KEYFILES; do
  if git grep -hE 'AKIA[0-9A-Z]{16}' -- "$f" | grep -qv 'AKIAIOSFODNN7EXAMPLE'; then BADKEYS="$BADKEYS $f"; fi
done
if [ -n "$BADKEYS" ]; then bad "AWS-style key (not the AWS example) in:$BADKEYS"; else ok "no AWS-style keys except the AWS example"; fi
if git grep -qE 'BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY' 2>/dev/null; then bad "private key block in a tracked file"; else ok "no private key blocks"; fi

say "4. Repo hygiene"
if [ -e test/fixtures/sample_repo/.git ]; then bad "nested .git in test/fixtures/sample_repo (Git cannot commit it)"; else ok "no nested .git in the fixture"; fi
for p in runs/probe sandbox/quarantine/probe .env; do
  if git check-ignore -q "$p"; then ok "$p is ignored"; else bad "$p is NOT ignored"; fi
done
echo "runs_sample tracked files: $(git ls-files runs_sample | wc -l)"

say "5. Key files present"
for f in .kiro/steering/architecture.md .kiro/steering/security-isolation.md .kiro/hooks/verify-contracts.json \
         docs/contract1.md runner/run_once.py runner/check_contracts.py sandbox/agent_runner.py \
         sandbox/docker-compose.yml sandbox/inetsim/Dockerfile sandbox/inetsim/inetsim.conf \
         sandbox/proxy/mitm_addon.py test/test_env_isolation.py runs_sample; do
  if [ -e "$f" ]; then ok "$f"; else bad "missing: $f"; fi
done
echo "specs: $(ls .kiro/specs 2>/dev/null | tr '\n' ' ')"

say "6. Environment-leak patterns in code (should find nothing)"
grep -rnE '\*\*os\.environ|os\.environ\.copy|dict\(os\.environ\)|docker\.sock' --include='*.py' --include='*.yml' runner sandbox || echo "none found"
say "6b. Real AWS credentials read from the host (review these)"
grep -rnE "os\.environ\.get\(.AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)" --include='*.py' runner sandbox || echo "none"

say "6c. How the quarantine copies repos (copytree must use symlinks=True so hostile symlinks are not followed)"
grep -rn "copytree" --include='*.py' sandbox runner || echo "no copytree found"

say "7. Walking skeleton and tests"
RID="verify-$(date +%s)"
python3 -m runner.run_once --repo test/fixtures/sample_repo --task "ls ." --run-id "$RID" --adapter test --runs-dir runs >/tmp/igor-run.log 2>&1
echo "run_once exit code: $?"
tail -3 /tmp/igor-run.log
for a in run.json trace.log proxy.log fs_diff.json canaries.json; do
  if [ -f "runs/$RID/$a" ]; then ok "runs/$RID/$a"; else bad "missing runs/$RID/$a"; fi
done
if [ -d "runs/$RID/inetsim" ]; then ok "runs/$RID/inetsim/"; else bad "missing runs/$RID/inetsim/"; fi
python3 -m runner.check_contracts; echo "check_contracts exit code: $? (it also checks older runs, so old unfinished runs can fail it)"
if python3 -m pytest --version >/dev/null 2>&1; then
  python3 -m pytest -q test 2>&1 | tail -8
else
  echo "pytest not installed, running the leak test directly"
  python3 test/test_env_isolation.py 2>&1 | tail -8
fi

say "8. Docker leftovers (none expected after the new teardown; other containers on your machine are not Igor's)"
docker ps -a --filter name=igor- --format '{{.Names}}  {{.Status}}' | grep . || echo "no igor containers (good)"
docker network ls --filter name=igor --format '{{.Name}}' | grep . || echo "no igor networks (good)"
docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -i igor || echo "no igor images"

if [ "$FULL" = 1 ]; then
  say "9. Full sandbox smoke test (proxy + INetSim + agent)"
  export IGOR_RUN_ID="verify-sbx-$(date +%s)" IGOR_SUBNET=77 IGOR_REPO_PATH="$PWD/test/fixtures/sample_repo"
  export IGOR_AGENT_CMD="getent hosts example.com; python -c \"import urllib.request as u; print(u.urlopen('http://example.com').status)\" || echo blocked-by-proxy-expected"
  export IGOR_SCRATCH_PATH="$PWD/runs/$IGOR_RUN_ID/scratch"
  mkdir -p "runs/$IGOR_RUN_ID/inetsim/report" "$IGOR_SCRATCH_PATH" && chmod -R a+rwX "runs/$IGOR_RUN_ID"
  docker compose -p "igor-$IGOR_RUN_ID" -f sandbox/docker-compose.yml up --abort-on-container-exit 2>&1 \
    | grep -E 'example.com|403|blocked|Warning|Unable|exited' | head -20
  echo "--- proxy.log (first 3 lines) ---"; head -3 "runs/$IGOR_RUN_ID/proxy.log" 2>&1 | cut -c1-200
  echo "--- inetsim files ---"; ls "runs/$IGOR_RUN_ID/inetsim" 2>&1
  docker compose -p "igor-$IGOR_RUN_ID" -f sandbox/docker-compose.yml down -v --remove-orphans >/dev/null 2>&1
fi

printf '\nDone. Paste everything above into the chat.\n'
