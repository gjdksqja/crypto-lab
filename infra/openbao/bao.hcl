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

# 감사 기록 (DESIGN.md 16.3절). 켜 둔 장치 중 어디에도 쓰지 못하면 OpenBao 는 요청에 응답하지 않는다.
# 토큰과 키 값은 그대로 남지 않고 HMAC 으로 바뀐다
audit "file" "to-file" {
  description = "전용 볼륨의 파일. lab.py audit-match 가 읽는다"
  options {
    file_path = "/openbao/logs/audit.log"
  }
}

audit "file" "to-stdout" {
  description = "파일에 쓰지 못할 때를 위한 두 번째 기록"
  options {
    file_path = "stdout"
  }
}
