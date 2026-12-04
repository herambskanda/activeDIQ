# Sourced by a make recipe whose check boots this worktree's Samba lab (lab/lab.mk): when the recipe's shell ends, pass,
# fail or INT/TERM/HUP, what the run created is removed, by its compose project label.
#
#   set -e; . lab/bin/lab-for-run.sh; lab_for_run <compose project>; (boot the lab); checks...
#
# What was there before stays as it was: a running lab keeps running; a stopped one (`make lab-down`) is stopped again,
# its state volumes and credentials kept. `make lab-up` during the run claims the lab (it removes lab/.lab-run), and it
# stays. Of runs side by side in one worktree the last one takes it down. A run that is killed outright leaves
# lab/.lab-run behind, and the next run takes the lab down.
# shellcheck shell=sh

lfr_ids() { # containers|volumes|networks of this project
  case $1 in
    containers) docker ps -aq --filter "label=com.docker.compose.project=$LFR_PROJECT" ;;
    volumes) docker volume ls -q --filter "label=com.docker.compose.project=$LFR_PROJECT" ;;
    networks) docker network ls -q --filter "label=com.docker.compose.project=$LFR_PROJECT" ;;
  esac
}

# "keep", or "<destroy|down> <had credentials> <had image>": what to do with the lab when the last run ends.
lfr_plan() {
  lfr_up=$(docker ps -q --filter "label=com.docker.compose.project=$LFR_PROJECT" --filter label=com.docker.compose.oneoff=False 2>/dev/null) || { echo keep; return; }
  [ -z "$lfr_up" ] || { echo keep; return; }
  lfr_c=$(lfr_ids containers 2>/dev/null) || { echo keep; return; }
  lfr_v=$(lfr_ids volumes 2>/dev/null) || { echo keep; return; }
  lfr_env=0; [ ! -f "$LFR_DIR/.lab.env" ] || lfr_env=1
  lfr_img=0; ! docker image inspect "$LFR_PROJECT-dc" >/dev/null 2>&1 || lfr_img=1
  if [ -n "$lfr_c$lfr_v" ]; then echo "down $lfr_env $lfr_img"; else echo "destroy $lfr_env $lfr_img"; fi
}

lfr_remove() { # kind, docker command...
  lfr_list=$(lfr_ids "$1") || return 1
  shift
  [ -z "$lfr_list" ] && return 0
  # shellcheck disable=SC2086 # one argument per id
  docker "$@" $lfr_list >/dev/null
}

lfr_release() {
  lfr_code=$?
  trap '' INT TERM HUP # a second signal must not leave the lab half taken down
  trap - EXIT
  set +e
  rm -f "$LFR_USERS/$$"
  for lfr_u in "$LFR_USERS"/*; do
    [ -e "$lfr_u" ] || continue
    if kill -0 "${lfr_u##*/}" 2>/dev/null; then exit "$lfr_code"; fi # still in use: the last run takes it down
    rm -f "$lfr_u"
  done
  rmdir "$LFR_USERS" 2>/dev/null
  [ -f "$LFR_OWN" ] || exit "$lfr_code" # not ours: it was up before, or `make lab-up` claimed it
  read -r lfr_mode lfr_env lfr_img < "$LFR_OWN"
  lfr_ok=1
  lfr_remove containers rm -f -v || lfr_ok=0
  lfr_remove networks network rm || lfr_ok=0
  if [ "$lfr_mode" = destroy ]; then
    lfr_remove volumes volume rm -f || lfr_ok=0
    [ "$lfr_img" = 1 ] || docker rmi "$LFR_PROJECT-dc" >/dev/null 2>&1
    if [ $lfr_ok = 1 ] && [ "$lfr_env" = 0 ]; then rm -f "$LFR_DIR/.lab.env" "$LFR_DIR/.lab-ca.pem"; fi
  fi
  if [ $lfr_ok = 1 ]; then
    rm -f "$LFR_OWN"
    echo "lab-for-run: took down what this run started of $LFR_PROJECT ($lfr_mode)"
  else
    echo "lab-for-run: could not take down all of $LFR_PROJECT; the next such run or 'make lab-destroy' does" >&2
  fi
  exit "$lfr_code"
}

lab_for_run() { # compose project
  LFR_PROJECT=$1
  LFR_DIR=${LAB_DIR:-lab}
  LFR_OWN=$LFR_DIR/.lab-run
  LFR_USERS=$LFR_DIR/.lab-run.d
  mkdir -p "$LFR_USERS"
  : > "$LFR_USERS/$$"
  trap lfr_release EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  if [ ! -f "$LFR_OWN" ]; then
    lfr_what=$(lfr_plan)
    [ "$lfr_what" = keep ] || echo "$lfr_what" > "$LFR_OWN"
  fi
}
