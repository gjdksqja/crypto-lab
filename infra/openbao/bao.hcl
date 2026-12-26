# OpenBao 서버 설정 — 로컬 실습 전용 (단일 노드 Raft)
# 약한 설정 기록: TLS 끔. 호스트 포트는 compose.yaml에서 127.0.0.1에만 연다. (DESIGN.md 6절)

ui = false

storage "raft" {
  path    = "/openbao/file"
  node_id = "bao-node-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = "true"
}

api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"

# 감사 로그(Audit Device)는 4회차에 추가한다.
