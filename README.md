# class10.manito

Cloudflare Workers + D1 기반 학급 마니또 서비스입니다.

## 배포 준비
1. Cloudflare 대시보드에서 D1 데이터베이스 `class10-manito-db`를 생성합니다.
2. 생성된 데이터베이스 ID를 `wrangler.jsonc`의 `database_id`에 입력합니다.
3. 로컬에서 `npm install` 후 `npx wrangler d1 migrations apply class10-manito-db --remote`를 실행합니다.
4. `npx wrangler deploy`로 배포합니다. GitHub 연동 자동 배포를 사용하려면 Cloudflare Workers의 Git 연동에서 이 저장소와 `main` 브랜치를 연결합니다.

## 보안 설계
- 비밀번호는 PBKDF2-SHA256으로 해시하고 세션은 HttpOnly 쿠키로 관리합니다.
- 추첨 결과 조회 API는 로그인한 참가자의 본인 배정만 반환합니다.
- 모임 생성자도 다른 참가자의 결과를 조회할 수 있는 API가 없습니다.
- 실제 운영 전 로그인 시도 제한, 개인정보 처리방침, 데이터 백업 및 보안 검토를 추가하세요.

## 참고
Cloudflare Workers와 D1의 실제 연결 및 데이터베이스 마이그레이션이 완료되어야 서비스가 작동합니다.
