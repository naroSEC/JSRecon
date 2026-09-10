# 민감정보 분석

`secrets` 명령은 `collect`가 만든 로컬 corpus만 읽으며 외부 요청을 발생시키지 않습니다. 분석 대상은 확인된 JavaScript variant, 저장된 HTML 문서, Source Map의 `sourcesContent`에서 복원한 원본입니다. Source Map JSON 자체는 복원 원본과 중복되므로 직접 검사하지 않습니다.

## 탐지 범위

- AWS Access Key ID
- GitHub, GitLab, Slack, Stripe, Google, npm, OpenAI, Anthropic 형식의 Token 또는 Key
- 구조가 유효한 JWT
- PEM 형식 RSA, EC, DSA, OpenSSH, PGP 개인 키
- 하드코딩된 Bearer 또는 Basic Authorization 값
- 사용자명과 비밀번호가 포함된 HTTP(S) URL
- Cloud connection string의 `AccountKey`
- `apiKey`, `accessToken`, `clientSecret`, `password` 등 자격 증명 변수·속성에 대입된 문자열

알려진 공급자 형식과 구조 검증 결과는 높은 신뢰도로 분류합니다. 일반 변수명 기반 탐지는 문맥, 최소 길이, 문자 엔트로피와 placeholder 제외 규칙을 적용하고 중간 신뢰도로 표시합니다. `your_api_key`, `process.env`, `same-origin`, Redux 액션 상수 및 압축 코드의 문자열 연결처럼 알려진 비밀값이 아닌 형태는 제외합니다.

## 실행

```powershell
.\.venv\Scripts\python.exe .\jsrecon.py secrets workspace\result --format json
.\.venv\Scripts\python.exe .\jsrecon.py secrets workspace\result --format text
.\.venv\Scripts\python.exe .\jsrecon.py secrets workspace\result --min-severity critical
.\.venv\Scripts\python.exe .\jsrecon.py secrets workspace\result --kind private-key --kind github-token
```

`--output`은 필터링된 표시 결과를 별도 파일에 기록합니다. 전체 분석 결과는 항상 workspace의 `metadata/secrets.json`에 캐시됩니다. 수집 corpus fingerprint와 analyzer version이 같으면 재사용하고 `--force`가 지정되면 다시 검사합니다.

## 결과 보호

탐지 과정에서는 값을 메모리에서 비교하지만 결과 JSON, 요약, 진행 로그와 텍스트 출력에는 원문을 기록하지 않습니다. 각 결과에는 다음 정보만 포함됩니다.

- `id`, `kind`, `severity`, `confidence`
- `[REDACTED:길이]` 형식의 표시와 문자열 길이·엔트로피
- 자격 증명 변수 이름
- 원본 URL, corpus 역할, 줄·열, 탐지 규칙
- 현재 값과 주변에서 함께 탐지된 비밀값을 가린 짧은 문맥

실제 값 확인과 폐기 여부 판단은 `evidence.source`, `line`, `column`이 가리키는 로컬 corpus에서 수행해야 합니다. 브라우저용 모니터링 client token이나 공개 API 식별자는 의도적으로 배포되는 경우도 있으므로 중간 신뢰도 결과는 서비스 설정과 권한을 확인해야 합니다.
