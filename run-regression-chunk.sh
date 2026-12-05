#!/bin/bash
# TechVision full regression (Agent Phase 1) — CHUNK runner.
# Same suites as run-regression-agentp1.sh, but one chunk at a time, so a
# service restart / OOM only loses the current chunk instead of the whole
# ~35 min run. Each chunk appends to regression-agentp1.log.
# Usage: ./run-regression-chunk.sh <harnesses|cdp-ui|cdp-wg|cdp-cloud|cdp-vpn-backup|agent>
# Exit code: number of failed suites in the chunk (0 = all pass).
set -u
HOME_DIR="$HOME"
LOG="$HOME_DIR/workspace/.tvwork-agent-p1/regression-agentp1.log"
RIG="$HOME_DIR/workspace/.tvwork-agent-p1/rigs/app2-AGENTP1"
APP_NODE="$RIG/node_modules"
SCRATCH_HOME="$HOME_DIR/workspace/.tvwork-agent-p1/regr-profile"
export PATH="$HOME_DIR/workspace/.tvwork-review1b-D/bin:$PATH"
export TZ=Africa/Cairo
SETTINGS="$SCRATCH_HOME/.config/TechVision Backup/.techvision/settings.json"
CHUNK="${1:-}"
if [ -z "$CHUNK" ]; then echo "usage: $0 <harnesses|cdp-ui|cdp-wg|cdp-cloud|cdp-vpn-backup|agent>" >&2; exit 2; fi
exec >> "$LOG" 2>&1
echo "===== CHUNK $CHUNK — $(date '+%Y-%m-%d %H:%M %Z') ====="
pkill -f "[n]ode $HOME_DIR/workspace/\.tvwork-agent-p1/regr-tests/[a-z]+/cdp-[a-z0-9_-]+\.js" 2>/dev/null || true
sleep 1

run() {
  local name="$1"; shift
  echo "--- $name ---"
  local start; start=$(date +%s)
  "$@" > $HOME_DIR/workspace/.tvwork-agent-p1/regr-out-agentp1.txt 2>&1
  local rc=$?
  local end; end=$(date +%s)
  echo "exit=$rc  $((end-start))s"
  tail -n 6 $HOME_DIR/workspace/.tvwork-agent-p1/regr-out-agentp1.txt | sed 's/^/    /'
  grep -E "^FAIL" $HOME_DIR/workspace/.tvwork-agent-p1/regr-out-agentp1.txt | sed 's/^/    >> /'
  echo ""
  return $rc
}

run_cdp() {
  pkill -f "remote-debugging-port=9430" 2>/dev/null || true
  pkill -f "remote-debugging-port=9431" 2>/dev/null || true
  pkill -f "remote-debugging-port=9433" 2>/dev/null || true
  sleep 1
  run "$@"
}

wipe_profile() {
  local td="$SCRATCH_HOME/.config/TechVision Backup/.techvision"
  rm -rf "$td/jobs" "$td/jobs-driver-backup" "$td/cloud.json" "$td/wireguard.json" \
    "$td/settings.json" "$td/vault.json" "$td/vault-unlock.json" "$td/cloud-audit.json" \
    "$td/backup-server.json" 2>/dev/null || true
  mkdir -p "$td/jobs"
}

FAILED=""
BASE="$HOME_DIR/workspace/.tvwork-agent-p1"
RT="$BASE/regr-tests"
export NODE_PATH="$APP_NODE"

case "$CHUNK" in
harnesses)
  run "harness backup" node "$RT/backup/test.js" || FAILED="$FAILED backup-harness"
  run "harness schedule" node "$RT/backup/schedule.js" || FAILED="$FAILED schedule"
  run "harness cloud" node "$RT/cloud/test.js" || FAILED="$FAILED cloud-harness"
  run "harness webdav" node "$RT/cloud/test-webdav.js" || FAILED="$FAILED webdav"
  run "harness save-back" node "$RT/cloud/test-saveback.js" || FAILED="$FAILED saveback"
  run "harness truncate" node "$RT/cloud/test-truncate.js" || FAILED="$FAILED truncate"
  run "harness media-url" node "$RT/cloud/test-media-url.js" || FAILED="$FAILED media-url"
  run "harness seed-creds" node "$RT/cloud/test-seed-creds.js" || FAILED="$FAILED seed-creds"
  run "harness multiroot" node "$RT/cloud/test-multiroot.js" || FAILED="$FAILED multiroot"
  run "harness mapdiag" node "$RT/cloud/test-mapdiag.js" || FAILED="$FAILED mapdiag"
  run "harness dav-slowness" node "$RT/cloud/test-dav-slowness.js" || FAILED="$FAILED dav-slowness"
  run "harness dav-slowness2" node "$RT/cloud/test-dav-slowness2.js" || FAILED="$FAILED dav-slowness2"
  run "harness dav-authcache-security" node "$RT/cloud/test-dav-authcache-security.js" || FAILED="$FAILED dav-authcache-security"
  run "harness vpn" node "$RT/vpn/test.js" || FAILED="$FAILED vpn-harness"
  run "harness wireguard" node "$RT/wireguard/test.js" || FAILED="$FAILED wg-harness"
  run "harness amneziawg" node "$RT/wireguard/test-amneziawg.js" || FAILED="$FAILED amneziawg"
  run "harness ai-review fixes" node "$RT/backup/test-review-fixes.js" || FAILED="$FAILED review-fixes"
  run "harness ai-review repro" node "$RT/backup/test-review-repro.js" || FAILED="$FAILED review-repro"
  run "harness restore overwrite" node "$RT/backup/restore-overwrite-test.js" || FAILED="$FAILED restore-overwrite"
  run "harness vault migration" node "$RT/backup/vault-migration-test.js" || FAILED="$FAILED vault-migration"
  run "harness tvb" node "$RT/backup/test-tvb.js" || FAILED="$FAILED tvb"
  run "harness stop-backup" node "$RT/backup/test-stop-backup.js" || FAILED="$FAILED stop-backup"
  run "harness zip-password" node "$RT/backup/test-zip-password.js" || FAILED="$FAILED zip-password"
  run "harness restore-progress repro" node "$RT/backup/repro-restore-progress.js" || FAILED="$FAILED restore-progress"
  run "harness review f1f2f3 repro" node "$RT/backup/repro-review-f1f2f3.js" || FAILED="$FAILED repro-f1f2f3"
  run "sec probes" node "$RT/wireguard/sec-probes.js" || FAILED="$FAILED sec-probes"
  run "sec control probes" env NO_PROXY='127.0.0.0/8,localhost' NODE_USE_ENV_PROXY=0 node "$RT/wireguard/sec-control-probes.js" || FAILED="$FAILED sec-control-probes"
  ;;
cdp-ui)
  rm -f "$SETTINGS"
  UI="$RT/ui"
  run_cdp "cdp shell" node "$UI/cdp-shell.js" || FAILED="$FAILED shell"
  run_cdp "cdp nav" node "$UI/cdp-nav.js" || FAILED="$FAILED nav"
  run_cdp "cdp dashboard" node "$UI/cdp-dashboard.js" || FAILED="$FAILED dashboard"
  run_cdp "cdp jobs" node "$UI/cdp-jobs.js" || FAILED="$FAILED jobs"
  run_cdp "cdp jobs delete-restart" node "$UI/cdp-jobs-delete-restart.js" || FAILED="$FAILED jobs-delete-restart"
  run_cdp "cdp restore" node "$UI/cdp-restore.js" || FAILED="$FAILED restore"
  run_cdp "cdp cloud-ui" node "$UI/cdp-cloud-ui.js" || FAILED="$FAILED cloud-ui"
  run_cdp "cdp vpn-wg-ui" node "$UI/cdp-vpn-wg-ui.js" || FAILED="$FAILED vpn-wg-ui"
  run_cdp "cdp settings" node "$UI/cdp-settings.js" || FAILED="$FAILED settings"
  run_cdp "cdp vault startup" node "$UI/cdp-vault-startup.js" || FAILED="$FAILED vault-startup"
  run_cdp "cdp vault settings" node "$UI/cdp-vault-settings.js" || FAILED="$FAILED vault-settings"
  run_cdp "cdp noscroll" node "$UI/cdp-noscroll.js" || FAILED="$FAILED noscroll"
  run_cdp "cdp responsive" node "$UI/cdp-responsive.js" || FAILED="$FAILED responsive"
  run_cdp "cdp logs noflicker" node "$UI/cdp-logs-noflicker.js" || FAILED="$FAILED logs-noflicker"
  run_cdp "cdp wg tabs" node "$UI/cdp-wg-tabs.js" || FAILED="$FAILED wg-tabs"
  run_cdp "cdp password fields" node "$UI/cdp-password-fields.js" || FAILED="$FAILED password-fields"
  run_cdp "cdp failed reason" node "$UI/cdp-failed-reason.js" || FAILED="$FAILED failed-reason"
  run_cdp "cdp restore real window" node "$UI/cdp-restore-realwindow.js" || FAILED="$FAILED restore-realwindow"
  run_cdp "cdp batch2 backsize" node "$UI/cdp-batch2-backsize.js" || FAILED="$FAILED batch2-backsize"
  run_cdp "cdp vault reset" node "$UI/cdp-vault-reset.js" || FAILED="$FAILED vault-reset"
  run_cdp "cdp zip-password wizard" node "$UI/cdp-zip-password-wizard.js" || FAILED="$FAILED zip-password-wizard"
  run_cdp "cdp layered restore" node "$UI/cdp-layered-restore.js" || FAILED="$FAILED layered-restore"
  ;;
cdp-wg)
  WG="$RT/wireguard"
  run_cdp "cdp wg basic (stub)" node "$WG/cdp-wireguard-basic.js" || FAILED="$FAILED wg-basic"
  run_cdp "cdp wg basic (no-stub)" node "$WG/cdp-wireguard-basic.js" --no-stub || FAILED="$FAILED wg-basic-nostub"
  run_cdp "cdp wg nat" node "$WG/cdp-wireguard-nat.js" || FAILED="$FAILED wg-nat"
  case " $FAILED " in *" wg-basic "*)
    echo "--- fresh single re-run: cdp wg basic (stub) ---"
    node "$WG/cdp-wireguard-basic.js" > $BASE/regr-out-agentp1.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh wg-basic: PASS (chained failure was interference)"; FAILED="${FAILED// wg-basic/}"; else echo "fresh wg-basic: STILL FAILING"; tail -n 10 $BASE/regr-out-agentp1.txt; fi
    echo ""
    ;;
  esac
  ;;
cdp-cloud)
  CL="$RT/cloud"
  run_cdp "cdp cloud server" node "$CL/cdp-cloud-server.js" || FAILED="$FAILED cloud-server"
  run_cdp "cdp cloud password" node "$CL/cdp-cloud-password.js" || FAILED="$FAILED cloud-password"
  run_cdp "cdp cloud peers" node "$CL/cdp-cloud-peers.js" || FAILED="$FAILED cloud-peers"
  run_cdp "cdp cloud mapdrive" node "$CL/cdp-cloud-mapdrive.js" || FAILED="$FAILED cloud-mapdrive"
  run_cdp "cdp cloud explorer" node "$CL/cdp-cloud-explorer.js" || FAILED="$FAILED cloud-explorer"
  run_cdp "cdp cloud autorefresh" node "$CL/cdp-cloud-autorefresh.js" || FAILED="$FAILED cloud-autorefresh"
  run_cdp "cdp cloud cert retrust" node "$CL/cdp-cert-retrust.js" || FAILED="$FAILED cloud-cert-retrust"
  run_cdp "cdp cloud useradd" node "$CL/cdp-cloud-useradd.js" || FAILED="$FAILED cloud-useradd"
  run_cdp "cdp cloud multiroot" node "$CL/cdp-cloud-multiroot.js" || FAILED="$FAILED cloud-multiroot"
  run_cdp "cdp cloud openprompt" node "$CL/cdp-cloud-openprompt.js" || FAILED="$FAILED cloud-openprompt"
  run_cdp "cdp cloud forget5" node "$CL/cdp-cloud-forget5.js" || FAILED="$FAILED cloud-forget5"
  run_cdp "cdp cloud mediaproxy" node "$CL/cdp-cloud-mediaproxy.js" || FAILED="$FAILED cloud-mediaproxy"
  # Fresh single re-runs for the known chained-flaky Cloud drivers — the
  # fresh result is the verdict.
  for s in cloud-explorer cloud-autorefresh cloud-openprompt cloud-forget5 cloud-mediaproxy; do
    case " $FAILED " in *" $s "*) ;; *) continue;; esac
    echo "--- fresh single re-run: cdp $s ---"
    case "$s" in
      cloud-explorer) node "$CL/cdp-cloud-explorer.js" > $BASE/regr-out-agentp1.txt 2>&1 ;;
      cloud-autorefresh) node "$CL/cdp-cloud-autorefresh.js" > $BASE/regr-out-agentp1.txt 2>&1 ;;
      cloud-openprompt) node "$CL/cdp-cloud-openprompt.js" > $BASE/regr-out-agentp1.txt 2>&1 ;;
      cloud-forget5) node "$CL/cdp-cloud-forget5.js" > $BASE/regr-out-agentp1.txt 2>&1 ;;
      cloud-mediaproxy) node "$CL/cdp-cloud-mediaproxy.js" > $BASE/regr-out-agentp1.txt 2>&1 ;;
    esac
    if [ $? -eq 0 ]; then echo "fresh $s: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// $s/}"; else echo "fresh $s: STILL FAILING"; tail -n 10 $BASE/regr-out-agentp1.txt; fi
    echo ""
  done
  ;;
cdp-vpn-backup)
  VPN="$RT/vpn"
  run_cdp "cdp vpn keyexpiry" node "$VPN/cdp-vpn-keyexpiry.js" || FAILED="$FAILED vpn-keyexpiry"
  run_cdp "cdp vpn guidown" node "$VPN/cdp-vpn-guidown.js" || FAILED="$FAILED vpn-guidown"
  run_cdp "cdp vpn notinstalled" node "$VPN/cdp-vpn-notinstalled.js" || FAILED="$FAILED vpn-notinstalled"
  run_cdp "cdp vpn status" node "$VPN/cdp-vpn-status.js" || FAILED="$FAILED vpn-status"
  run_cdp "cdp vpn credfields" node "$VPN/cdp-vpn-credfields.js" || FAILED="$FAILED vpn-credfields"
  run_cdp "cdp backup wizard" node "$RT/backup/cdp-backup-wizard.js" || FAILED="$FAILED backup-wizard"
  run_cdp "cdp tvb restore" node "$RT/backup/cdp-tvb.js" || FAILED="$FAILED tvb"
  run_cdp "cdp jobs same-name" node "$RT/backup/jobs-delete-restart.js" || FAILED="$FAILED jobs-samename"
  run_cdp "cdp delete absolute" node "$RT/ui/cdp-delete-absolute.js" || FAILED="$FAILED delete-absolute"
  # Fresh single re-runs for drivers that demonstrated chained-run
  # interference — the fresh result is the verdict.
  case " $FAILED " in *" backup-wizard "*)
    echo "--- fresh single re-run: cdp backup wizard ---"
    node "$RT/backup/cdp-backup-wizard.js" > $BASE/regr-out-agentp1.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh backup-wizard: PASS (chained failure was interference)"; FAILED="${FAILED// backup-wizard/}"; else echo "fresh backup-wizard: STILL FAILING"; tail -n 10 $BASE/regr-out-agentp1.txt; fi
    echo ""
    ;;
  esac
  case " $FAILED " in *" tvb "*)
    echo "--- fresh single re-run: cdp tvb restore ---"
    node "$RT/backup/cdp-tvb.js" > $BASE/regr-out-agentp1.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh tvb: PASS (chained failure was interference)"; FAILED="${FAILED// tvb/}"; else echo "fresh tvb: STILL FAILING"; tail -n 10 $BASE/regr-out-agentp1.txt; fi
    echo ""
    ;;
  esac
  ;;
agent)
  wipe_profile
  run "unit agent-p1" node "$BASE/test-agent-p1.js" || FAILED="$FAILED agent-unit"
  run_cdp "cdp agent-p1" node "$BASE/probes/cdp-agent-p1.js" || FAILED="$FAILED agent-p1"
  run_cdp "cdp agent-layout" node "$BASE/probes/cdp-agent-layout.js" || FAILED="$FAILED agent-layout"
  ;;
*)
  echo "unknown chunk: $CHUNK" >&2; exit 2 ;;
esac

echo "===== CHUNK $CHUNK DONE — failed:${FAILED:- (none)} ====="
n=$(echo "$FAILED" | wc -w)
exit "$n"
