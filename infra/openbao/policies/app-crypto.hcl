# 업무용 앱 정책 (App A/B 공용)
# 허용: 회사별 KEK로 데이터 키(DEK) 발급, wrapped DEK 풀기(unwrap = transit decrypt)
# 그 외(키 생성·회전·설정·export·backup, sys/*)는 명시하지 않았으므로 기본 거부된다.

path "transit/datakey/plaintext/tenant-*" {
  capabilities = ["update"]
}

path "transit/decrypt/tenant-*" {
  capabilities = ["update"]
}

# OTP 비밀 값은 업무 문서와 다른 키로 직접 잠근다. 잠그고 풀 수만 있다
path "transit/encrypt/auth-otp-kek" {
  capabilities = ["update"]
}

path "transit/decrypt/auth-otp-kek" {
  capabilities = ["update"]
}
