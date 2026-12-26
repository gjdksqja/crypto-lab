# 키 관리자 정책 — 업무 데이터 복호화 권한은 주지 않는다.
# 허용: Transit 키 생성·조회·설정·회전, wrapped DEK rewrap(2회차)
# 거부: export, backup/restore, 키 삭제(정책에 없음 = 거부, export/backup은 명시적으로 deny)

path "transit/keys" {
  capabilities = ["list"]
}

path "transit/keys/*" {
  capabilities = ["create", "read", "update", "list"]
}

path "transit/rewrap/*" {
  capabilities = ["update"]
}

path "transit/export/*" {
  capabilities = ["deny"]
}

path "transit/backup/*" {
  capabilities = ["deny"]
}

path "transit/restore*" {
  capabilities = ["deny"]
}
