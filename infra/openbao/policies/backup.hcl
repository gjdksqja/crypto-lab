# 백업 정책 — 스냅샷을 받는 것만 허용한다. 복원, 키 조회, 복호화는 정책에 없으므로 거부된다.
# 스냅샷에는 모든 회사의 KEK 가 (봉인된 채) 들어 있으므로 앱이나 키 관리자에게 주지 않는다.

path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
