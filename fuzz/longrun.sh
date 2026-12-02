#!/bin/bash
# 장시간 fuzz campaign driver (재개 가능) — dir/fuzz-campaign-bfv-2026-12.md §9 · dir/fuzz-campaign-2026-12.md §8.
#
# 4-core 머신 기준: phase 마다 target 4 개를 동시에, target 당 ≈ 1 h 53 m.
#   - chunk 형 target: `-max_total_time=1690` × 4 회 (같은 corpus 위에서 이어 감). 끝난 chunk 는
#     longrun-logs/<t>.c<i>.done 을 남기므로, 중간에 죽으면 같은 phase 를 다시 실행하면 남은 chunk 만 돈다.
#   - bfv_params_try_new: 끊지 않는 process 하나 (6780 s) + 1 분마다 RSS 기록 (<t>.rss).
#     RSS 증가는 ASan quarantine 이다 (§9) — 그래서 -rss_limit_mb=4096.
#   - crash / timeout / OOM 이면 longrun-logs/FINDINGS 에 한 줄, 입력은 artifacts/<t>/.
#
# 사용: cargo +nightly fuzz build -O && ./longrun.sh A && ./longrun.sh B
# (컨테이너 / CI 에서는 phase 하나가 2 h 안에 끝나므로 추적되는 job 하나에 phase 하나씩 넣을 것.)
set -u
F=$(cd "$(dirname "$0")" && pwd)
L=${LONGRUN_LOGS:-$F/longrun-logs}
BIN=$F/target/x86_64-unknown-linux-gnu/release
CHUNK_S=${CHUNK_S:-1690}
mkdir -p "$L"
cd "$F" || exit 1

prep() { mkdir -p corpus/$1 artifacts/$1; [ -d seeds/$1 ] && cp -n seeds/$1/* corpus/$1/ 2>/dev/null; return 0; }
stat_line() { echo "exit $1 end $(date -u +%FT%TZ) corpus $(ls corpus/$2 | wc -l) artifacts $(ls artifacts/$2 | wc -l)"; }

chunk() { # target max_len chunks
  local t=$1 ml=$2 n=$3 i rc
  prep $t
  for i in $(seq 1 $n); do
    [ -f $L/$t.c$i.done ] && continue
    echo "start $(date -u +%FT%TZ)" > $L/$t.c$i.meta
    $BIN/$t -artifact_prefix=$F/artifacts/$t/ -max_total_time=$CHUNK_S -timeout=30 -rss_limit_mb=2048 \
      -max_len=$ml -print_final_stats=1 $F/corpus/$t > $L/$t.c$i.log 2>&1
    rc=$?; stat_line $rc $t >> $L/$t.c$i.meta
    touch $L/$t.c$i.done
    [ $rc -ne 0 ] && echo "CRASH $t chunk $i rc=$rc" >> $L/FINDINGS
  done
}

longrun() { # target max_len seconds
  local t=$1 ml=$2 s=$3 pid rc
  [ -f $L/$t.long.done ] && return
  prep $t
  echo "start $(date -u +%FT%TZ)" > $L/$t.long.meta
  $BIN/$t -artifact_prefix=$F/artifacts/$t/ -max_total_time=$s -timeout=30 -rss_limit_mb=4096 \
    -max_len=$ml -print_final_stats=1 $F/corpus/$t > $L/$t.long.log 2>&1 &
  pid=$!
  while kill -0 $pid 2>/dev/null; do
    echo "$(date -u +%FT%TZ) $(ps -o rss= -p $pid 2>/dev/null)" >> $L/$t.rss; sleep 60
  done
  wait $pid; rc=$?
  stat_line $rc $t >> $L/$t.long.meta
  touch $L/$t.long.done
  [ $rc -ne 0 ] && echo "CRASH $t long rc=$rc" >> $L/FINDINGS
}

case "${1:-}" in
  A)
    chunk slh_verify_arbitrary 20000 4 &
    chunk bfv_ct_malformed 256 4 &
    longrun bfv_params_try_new 600 $((4 * CHUNK_S)) &
    chunk slh_keys_malformed 512 4 &
    wait; echo "phaseA $(date -u +%FT%TZ)" >> $L/PHASES ;;
  B)
    chunk bfv_enc_differential 640 4 &
    chunk slh_hash_batch_diff 2048 4 &
    chunk slh_wots_fors_diff 4096 4 &
    chunk slh_sign_verify 512 4 &
    wait; echo "phaseB $(date -u +%FT%TZ)" >> $L/PHASES ;;
  *) echo "usage: $0 A|B" >&2; exit 2 ;;
esac
