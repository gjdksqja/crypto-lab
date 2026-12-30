#!/bin/sh
# 5초마다 계정 상태를 읽어 파일을 통째로 바꾼다. 다 쓴 뒤에 이름을 바꾸므로 쓰다 만 파일은 보이지 않는다.
# 어느 DB 든 읽지 못하면 옛 파일을 그대로 둔다. 파일 안의 시각이 오래되므로 복원할 때 알아챌 수 있다.
export PGPASSWORD="$LAB_DB_PASSWORD" PGCONNECT_TIMEOUT=3
read_from() { host=$1 db=$2; shift 2; psql -h "$host" -U "$LAB_DB_USER" -d "$db" -v ON_ERROR_STOP=1 -qtA "$@"; }
trap 'exit 0' TERM
while true; do
    accounts=$(read_from eam-db eam -f /job/accounts.sql) \
        && read_from postgres cryptolab -v eam="$accounts" -f /job/merge.sql > /state/accounts.tmp \
        && [ -s /state/accounts.tmp ] && mv -f /state/accounts.tmp /state/accounts.json
    sleep 5 & wait $!
done
