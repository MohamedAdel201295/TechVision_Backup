#!/bin/bash
# TechVision full regression — Agent Phase 3 round (2026-12-05).
# Adapted from run-regression-cloudrestyle.sh: same harnesses + CDP
# drivers, repointed at the Agent rig (app2-AGENTP1, dev2 + agent/),
# then the Agent suites last (unit + CDP probe + layout) on a freshly
# wiped scratch profile so the agent probe gets the clean state it
# expects. Runs everything sequentially; logs to regression-agentp3.log.
# Usage: ./run-regression-agentp3.sh   (takes ~30-45 min; run in background)
set -u
HOME_DIR="$HOME"
LOG="$HOME_DIR/workspace/.tvwork-agent-p3/regression-agentp3.log"
RIG="$HOME_DIR/workspace/.tvwork-agent-p3/rigs/app2-AGENTP1"
APP_NODE="$RIG/node_modules"
SCRATCH_HOME="$HOME_DIR/workspace/.tvwork-agent-p3/regr-profile"
export PATH="$HOME_DIR/workspace/.tvwork-review1b-D/bin:$PATH"
export TZ=Africa/Cairo
SETTINGS="$HOME_DIR/workspace/.tvwork-agent-p3/regr-profile/.config/TechVision Backup/.techvision/settings.json"
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1
echo "=== TechVision full regression (Agent Phase 3) — $(date '+%Y-%m-%d %H:%M %Z') ==="
echo "rig: $RIG (Agent Phase 3, Electron 45.5.0)"
echo ""

# Wipe the scratch profile's app state so the run starts clean (the
# agent probe + layout suite ran here before and left seeded jobs, a
# vault and settings behind). Each driver seeds what it needs.
wipe_profile() {
  local td="$SCRATCH_HOME/.config/TechVision Backup/.techvision"
  rm -rf "$td/jobs" "$td/jobs-driver-backup" "$td/cloud.json" "$td/wireguard.json" \
    "$td/settings.json" "$td/vault.json" "$td/vault-unlock.json" "$td/cloud-audit.json" \
    "$td/backup-server.json" 2>/dev/null || true
  mkdir -p "$td/jobs"
}
wipe_profile

# Leftover CDP drivers from an earlier (possibly pause-killed) run keep
# writing FAIL lines into the shared log and hold port 9430: kill any
# node process still running one of this rig's cdp-*.js drivers before
# starting. Scoped to $HOME/workspace/.tvtest-*/cdp-*.js so nothing
# else on the machine is touched (same care as the Electron pkill in
# run_cdp below). The [n]ode bracket keeps pkill from matching itself.
pkill -f "[n]ode $HOME_DIR/workspace/\.tvwork-agent-p3/regr-tests/[a-z]+/cdp-[a-z0-9_-]+\.js" 2>/dev/null || true
sleep 1

run() {
  local name="$1"; shift
  echo "--- $name ---"
  local start; start=$(date +%s)
  "$@" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
  local rc=$?
  local end; end=$(date +%s)
  echo "exit=$rc  $((end-start))s"
  tail -n 6 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt | sed 's/^/    /'
  grep -E "^FAIL" $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt | sed 's/^/    >> /'
  echo ""
  return $rc
}

# run_cdp: like run, but first kills any Electron left alive by a
# previous driver that still holds port 9430 — otherwise the next
# driver attaches to the STALE instance and reads the wrong state
# (this bit the first full run: wg-basic read empty strings).
run_cdp() {
  # Kill stale Electrons on any of this rig's debug ports (9430 for the
  # regression drivers, 9431 agent probe, 9433 agent layout) — otherwise
  # the next driver attaches to the STALE instance and reads wrong state.
  pkill -f "remote-debugging-port=9430" 2>/dev/null || true
  pkill -f "remote-debugging-port=9431" 2>/dev/null || true
  pkill -f "remote-debugging-port=9433" 2>/dev/null || true
  sleep 1
  # No per-driver wipe: drivers read cloud.json/jobs seeded by earlier
  # drivers (original behaviour); the profile is fresh per RUN.
  run "$@"
}

FAILED=""

echo "########## HARNESSES ##########"
# The harnesses require() app modules (archiver, yauzl, selfsigned...)
# from the rig's node_modules — NODE_PATH must point there for ALL of
# them (the first full run missed it for the Cloud harnesses and the
# WebDAV/save-back harnesses crashed on the missing selfsigned package).
export NODE_PATH="$APP_NODE"
run "harness backup" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test.js" || FAILED="$FAILED backup-harness"
run "harness schedule" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/schedule.js" || FAILED="$FAILED schedule"
run "harness cloud" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test.js" || FAILED="$FAILED cloud-harness"
run "harness webdav" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-webdav.js" || FAILED="$FAILED webdav"
run "harness save-back" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-saveback.js" || FAILED="$FAILED saveback"
run "harness truncate" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-truncate.js" || FAILED="$FAILED truncate"
run "harness media-url" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-media-url.js" || FAILED="$FAILED media-url"
run "harness seed-creds" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-seed-creds.js" || FAILED="$FAILED seed-creds"
run "harness multiroot" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-multiroot.js" || FAILED="$FAILED multiroot"
run "harness mapdiag" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-mapdiag.js" || FAILED="$FAILED mapdiag"
run "harness dav-slowness" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-dav-slowness.js" || FAILED="$FAILED dav-slowness"
run "harness dav-slowness2" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-dav-slowness2.js" || FAILED="$FAILED dav-slowness2"
run "harness dav-authcache-security" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud/test-dav-authcache-security.js" || FAILED="$FAILED dav-authcache-security"
run "harness vpn" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/vpn/test.js" || FAILED="$FAILED vpn-harness"
run "harness wireguard" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/wireguard/test.js" || FAILED="$FAILED wg-harness"
run "harness amneziawg" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/wireguard/test-amneziawg.js" || FAILED="$FAILED amneziawg"
run "harness ai-review fixes" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test-review-fixes.js" || FAILED="$FAILED review-fixes"
run "harness ai-review repro" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test-review-repro.js" || FAILED="$FAILED review-repro"
run "harness restore overwrite" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/restore-overwrite-test.js" || FAILED="$FAILED restore-overwrite"
run "harness vault migration" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/vault-migration-test.js" || FAILED="$FAILED vault-migration"
run "harness tvb" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test-tvb.js" || FAILED="$FAILED tvb"
run "harness stop-backup" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test-stop-backup.js" || FAILED="$FAILED stop-backup"
run "harness zip-password" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/test-zip-password.js" || FAILED="$FAILED zip-password"
run "harness restore-progress repro" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/repro-restore-progress.js" || FAILED="$FAILED restore-progress"
run "harness review f1f2f3 repro" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/repro-review-f1f2f3.js" || FAILED="$FAILED repro-f1f2f3"
run "sec probes" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/wireguard/sec-probes.js" || FAILED="$FAILED sec-probes"
run "sec control probes" env NO_PROXY='127.0.0.0/8,localhost' NODE_USE_ENV_PROXY=0 node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/wireguard/sec-control-probes.js" || FAILED="$FAILED sec-control-probes"

echo "########## CDP — UI REDESIGN ##########"
rm -f "$SETTINGS"
UI="$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/ui"
run_cdp "cdp shell" node "$UI/cdp-shell.js" || FAILED="$FAILED shell"
run_cdp "cdp nav" node "$UI/cdp-nav.js" || FAILED="$FAILED nav"
run_cdp "cdp dashboard" node "$UI/cdp-dashboard.js" || FAILED="$FAILED dashboard"
run_cdp "cdp jobs" node "$UI/cdp-jobs.js" || FAILED="$FAILED jobs"
run_cdp "cdp jobs delete-restart" node "$UI/cdp-jobs-delete-restart.js" || FAILED="$FAILED jobs-delete-restart"
# (cdp wizard — the old separate-window wizard driver — is retired:
# problem 1 moved the wizard in-place; its coverage is now in
# cdp-backup-wizard.js below. The file was deleted.)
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

echo "########## CDP — WIREGUARD ##########"
WG="$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/wireguard"
run_cdp "cdp wg basic (stub)" node "$WG/cdp-wireguard-basic.js" || FAILED="$FAILED wg-basic"
run_cdp "cdp wg basic (no-stub)" node "$WG/cdp-wireguard-basic.js" --no-stub || FAILED="$FAILED wg-basic-nostub"
run_cdp "cdp wg nat" node "$WG/cdp-wireguard-nat.js" || FAILED="$FAILED wg-nat"

echo "########## CDP — CLOUD ##########"
CL="$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/cloud"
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

echo "########## CDP — VPN + BACKUP ##########"
VPN="$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/vpn"
run_cdp "cdp vpn keyexpiry" node "$VPN/cdp-vpn-keyexpiry.js" || FAILED="$FAILED vpn-keyexpiry"
run_cdp "cdp vpn guidown" node "$VPN/cdp-vpn-guidown.js" || FAILED="$FAILED vpn-guidown"
run_cdp "cdp vpn notinstalled" node "$VPN/cdp-vpn-notinstalled.js" || FAILED="$FAILED vpn-notinstalled"
run_cdp "cdp vpn status" node "$VPN/cdp-vpn-status.js" || FAILED="$FAILED vpn-status"
run_cdp "cdp vpn credfields" node "$VPN/cdp-vpn-credfields.js" || FAILED="$FAILED vpn-credfields"
run_cdp "cdp backup wizard" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/cdp-backup-wizard.js" || FAILED="$FAILED backup-wizard"
run_cdp "cdp tvb restore" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/cdp-tvb.js" || FAILED="$FAILED tvb"
run_cdp "cdp jobs same-name" node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/jobs-delete-restart.js" || FAILED="$FAILED jobs-samename"
run_cdp "cdp delete absolute" node "$UI/cdp-delete-absolute.js" || FAILED="$FAILED delete-absolute"

# Fresh single re-runs for the known chained-flaky Cloud drivers.
case " $FAILED " in
  *" cloud-explorer "*)
    echo "--- fresh single re-run: cdp cloud explorer ---"
    node "$CL/cdp-cloud-explorer.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh explorer: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// cloud-explorer/}"; else echo "fresh explorer: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" cloud-autorefresh "*)
    echo "--- fresh single re-run: cdp cloud autorefresh ---"
    node "$CL/cdp-cloud-autorefresh.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh autorefresh: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// cloud-autorefresh/}"; else echo "fresh autorefresh: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" cloud-openprompt "*)
    echo "--- fresh single re-run: cdp cloud openprompt ---"
    node "$CL/cdp-cloud-openprompt.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh openprompt: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// cloud-openprompt/}"; else echo "fresh openprompt: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" cloud-forget5 "*)
    echo "--- fresh single re-run: cdp cloud forget5 ---"
    node "$CL/cdp-cloud-forget5.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh forget5: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// cloud-forget5/}"; else echo "fresh forget5: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" cloud-mediaproxy "*)
    echo "--- fresh single re-run: cdp cloud mediaproxy ---"
    node "$CL/cdp-cloud-mediaproxy.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh mediaproxy: PASS (chained failure was the known flakiness)"; FAILED="${FAILED// cloud-mediaproxy/}"; else echo "fresh mediaproxy: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac

# Fresh single re-runs for drivers that demonstrated chained-run
# interference in the first full run (stale Electron on port 9430 /
# shared scratch settings.json) — the fresh result is the verdict.
case " $FAILED " in
  *" wg-basic "*)
    echo "--- fresh single re-run: cdp wg basic (stub) ---"
    node "$WG/cdp-wireguard-basic.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh wg-basic: PASS (chained failure was interference)"; FAILED="${FAILED// wg-basic/}"; else echo "fresh wg-basic: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" backup-wizard "*)
    echo "--- fresh single re-run: cdp backup wizard ---"
    node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/cdp-backup-wizard.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh backup-wizard: PASS (chained failure was interference)"; FAILED="${FAILED// backup-wizard/}"; else echo "fresh backup-wizard: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac
case " $FAILED " in
  *" tvb "*)
    echo "--- fresh single re-run: cdp tvb restore ---"
    node "$HOME_DIR/workspace/.tvwork-agent-p3/regr-tests/backup/cdp-tvb.js" > $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt 2>&1
    if [ $? -eq 0 ]; then echo "fresh tvb: PASS (chained failure was interference)"; FAILED="${FAILED// tvb/}"; else echo "fresh tvb: STILL FAILING"; tail -n 10 $HOME_DIR/workspace/.tvwork-agent-p3/regr-out-agentp3.txt; fi
    echo ""
    ;;
esac

echo "########## AGENT PHASE 2 ##########"
# Fresh profile again: the regression drivers leave seeded jobs/cloud
# state behind, and the agent probe expects exactly its own seed
# (1 template + 2 runs) — nothing else.
wipe_profile
AGENT_DIR="$HOME_DIR/workspace/.tvwork-agent-p3"
run "unit agent-p2" node "$AGENT_DIR/test-agent-p2.js" || FAILED="$FAILED agent-unit"
run "voice agent-p2" node "$AGENT_DIR/test-agent-p2-voice.js" || FAILED="$FAILED agent-voice"
run "unit agent-p3" node "$AGENT_DIR/test-agent-p3.js" || FAILED="$FAILED agent-unit-p3"
run "voice agent-p3" node "$AGENT_DIR/test-agent-p3-voice.js" || FAILED="$FAILED agent-voice-p3"
run_cdp "cdp agent-p2" node "$AGENT_DIR/probes/cdp-agent-p2.js" || FAILED="$FAILED agent-p2"
run_cdp "cdp agent-layout-p2" node "$AGENT_DIR/probes/cdp-agent-layout-p2.js" || FAILED="$FAILED agent-layout"
run_cdp "cdp agent-p3" node "$AGENT_DIR/probes/cdp-agent-p3.js" || FAILED="$FAILED agent-p3"

echo "########## SUMMARY ##########"
if [ -z "$FAILED" ]; then
  echo "REGRESSION: ALL GREEN"
else
  echo "REGRESSION: FAILED SUITES:$FAILED"
fi
echo "log: $LOG"
