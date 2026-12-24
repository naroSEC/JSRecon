# JSRecon

JSRecon은 웹 애플리케이션이 브라우저에 전달하는 JavaScript를 수집하고, 그 안의 엔드포인트와 민감정보 노출 가능성을 점검하는 Python 도구입니다.

Developed by **naroSEC**.

초기 HTML에 연결된 번들뿐 아니라 동적 import, 프레임워크 manifest, 브라우저 실행 중 로드되는 청크와 Source Map까지 하나의 corpus로 정리합니다. 수집 결과는 로컬에 보존되며 엔드포인트 분석과 민감정보 검사는 네트워크 요청 없이 반복해서 실행할 수 있습니다.

## 주요 기능

- HTML의 `script`, module, preload, import map 탐색
- 정적·동적 import와 Worker, SharedWorker, Service Worker 의존성 분석
- Webpack, Vite, Next.js, Nuxt, React Router, Workbox, Module Federation 자산 탐색
- Chromium 관측을 통한 런타임 청크와 요청 기록
- `sourceMappingURL` 기반 외부·인라인 Source Map 수집
- `fetch`, Axios, XHR, GraphQL, WebSocket, SSE, form action 등의 엔드포인트 추출
- Access Key, Token, JWT, 개인 키, 하드코딩 자격 증명 후보 탐지
- 이메일 주소와 국내 휴대전화·국제 E.164 연락처 탐지
- URL·콘텐츠 해시 기반 중복 제거와 발견 경로 기록
- 도메인 포커스, 요청 시간 제한, 자산·경로 수 제한

JSRecon은 경로나 Source Map 이름을 임의로 추측하지 않습니다. HTML, JavaScript, 브라우저 요청 및 프레임워크 메타데이터에서 확인된 참조만 따라갑니다.

## 요구 사항

- Python 3.12 이상
- Windows, Linux 또는 macOS
- 온라인 수집 시 Playwright Chromium

## 설치

현재 Python 환경에 바로 설치하려면 다음 명령을 실행합니다.

```powershell
python -m pip install -r requirements.txt
python -m playwright install chromium
```

가상환경을 사용할 경우:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
```

## 빠른 시작

웹 애플리케이션의 JavaScript를 수집합니다.

```powershell
python .\jsrecon.py collect https://example.com/ --output workspace\example
```

수집한 corpus에서 엔드포인트를 분석합니다.

```powershell
python .\jsrecon.py endpoints workspace\example --format json
```

민감정보 노출 후보를 검사합니다.

```powershell
python .\jsrecon.py secrets workspace\example --format text
```

각 분석 결과는 workspace의 `metadata` 디렉터리에 캐시됩니다. 같은 corpus를 다시 분석하면 기존 결과를 사용하며, `--force`를 지정하면 처음부터 다시 검사합니다.

## 인증 쿠키로 수집

Burp Suite에서 요청의 `Cookie:` 헤더 한 줄을 복사해 `--cookie`에 한 번에 전달할 수 있습니다. `Cookie:` 접두사는 생략해도 됩니다. 세미콜론으로 구분된 쿠키가 모두 적용됩니다.

```powershell
python .\jsrecon.py collect https://app.example.com/ `
  --cookie 'Cookie: session=REPLACE_WITH_SESSION_VALUE; locale=ko-KR' `
  --output workspace\auth-header
```

헤더 값 전체를 텍스트 파일로 저장했다면 같은 내용을 `--cookies-file`로 읽을 수 있습니다. 파일에는 `Cookie:` 접두사가 있는 한 줄이나 `session=...; locale=...` 값만 넣으면 됩니다.

```text
Cookie: session=REPLACE_WITH_SESSION_VALUE; locale=ko-KR
```

```powershell
python .\jsrecon.py collect https://app.example.com/ `
  --cookies-file C:\private\jsrecon-cookies.txt `
  --output workspace\auth-text
```

Cookie-Editor의 JSON 내보내기 파일도 변환 없이 `--cookies-file`에 전달할 수 있습니다. 다음은 형식 예시이며, 실제 내보내기 파일에서는 쿠키별 `domain`, `path`, `hostOnly`, `secure`, `session`, `expirationDate`를 읽습니다.

```json
[
  {
    "domain": "app.example.com",
    "expirationDate": 1893456000,
    "hostOnly": true,
    "httpOnly": true,
    "name": "session",
    "path": "/",
    "sameSite": "lax",
    "secure": true,
    "session": false,
    "storeId": "0",
    "value": "REPLACE_WITH_SESSION_VALUE"
  }
]
```

```powershell
python .\jsrecon.py collect https://app.example.com/ `
  --cookies-file C:\private\cookie-editor-export.json `
  --output workspace\auth-json
```

기존 Playwright `storage_state`의 `cookies` 배열과 JSON 쿠키 배열도 계속 사용할 수 있습니다. `origins`와 localStorage 값은 적용하지 않습니다. 텍스트 헤더와 `--cookie`로 입력한 쿠키는 대상 URL의 호스트와 `/` 경로에만 적용되며, HTTPS 대상에서는 Secure로 설정됩니다.

쿠키 파일과 `--cookie`를 함께 지정하면 파일을 먼저 읽고, 이름과 적용 범위가 같은 쿠키는 명령줄 값으로 교체합니다. 쿠키는 첫 HTTP 요청과 첫 Chromium 방문부터 적용되며 `--no-browser` 수집에도 사용할 수 있습니다. 리다이렉트와 외부 자산 요청에는 각 쿠키의 도메인·경로·Secure 조건을 적용합니다. `--offline`에서는 쿠키 옵션을 사용할 수 없습니다.

입력 쿠키 값은 workspace의 요청 기록에 저장하지 않습니다. 쿠키 파일은 저장소 밖에 보관하세요. 명령줄에 값을 직접 입력하면 셸 기록과 실행 중인 프로세스 인자에 남을 수 있습니다.

## 수집 범위 설정

기본값은 문서에서 확인된 외부 CDN과 다른 origin의 JavaScript도 수집합니다. 대상 도메인과 그 하위 도메인으로 범위를 제한하려면 `--focus`를 사용합니다.

```powershell
python .\jsrecon.py collect https://www.example.com/ `
  --focus `
  --output workspace\example-focused
```

부모 도메인을 직접 지정할 수도 있습니다.

```powershell
python .\jsrecon.py collect https://shop.example.com/ `
  --focus example.com `
  --output workspace\example-focused
```

포커스 범위는 HTTP 요청, redirect, Chromium 요청, 정적 자산과 Source Map에 동일하게 적용됩니다. 제외된 후보는 `OUT_OF_FOCUS` 상태로 기록됩니다.

수집 한도는 다음 옵션으로 조절합니다.

```text
--timeout SECONDS            HTTP·브라우저 요청 제한시간
--analysis-timeout SECONDS   JavaScript 파일 하나의 분석 제한시간
--retries COUNT              실패한 HTTP 요청 재시도 횟수
--max-routes COUNT           방문할 경로의 최대 개수
--max-assets COUNT           수집 후보 JavaScript의 최대 개수
--settle-ms MILLISECONDS     브라우저 관측 안정화 간격
--cookie COOKIE_HEADER        전체 Cookie 헤더 또는 세미콜론으로 구분된 값
--cookies-file PATH          Cookie-Editor JSON, Playwright JSON 또는 헤더 텍스트 파일
--no-browser                 Chromium 관측 비활성화
--no-source-maps             Source Map 수집 비활성화
--quiet                      진행률 출력 비활성화
```

개별 JavaScript 분석이 제한시간을 넘으면 해당 worker를 종료하고 명시적인 dependency를 정규식으로 복구한 뒤 다음 파일로 진행합니다.

## HAR 및 오프라인 분석

기존 HAR 또는 manifest를 온라인 수집 결과와 합칠 수 있습니다.

```powershell
python .\jsrecon.py collect https://example.com/ `
  --har browser.har `
  --manifest known-assets.json `
  --output workspace\merged
```

네트워크에 접속하지 않고 입력 파일만 분석하려면 `--offline`을 지정합니다.

```powershell
python .\jsrecon.py collect https://example.com/ `
  --offline `
  --har browser.har `
  --output workspace\offline
```

## 엔드포인트 분석

Endpoint Analyzer는 JavaScript AST, HTML과 브라우저 요청 기록을 결합합니다.

- `fetch()` URL, method, header 이름
- Axios와 `XMLHttpRequest`
- GraphQL endpoint와 operation 이름
- WebSocket과 Server-Sent Events
- HTML form action과 iframe 문서
- API base URL, route, query parameter
- 문자열 결합과 template literal 기반 동적 URL pattern
- 브라우저에서 실제 관측한 API 요청

URL 목록만 출력하려면:

```powershell
python .\jsrecon.py endpoints workspace\example --format urls
```

API 계열 또는 브라우저에서 관측한 요청만 선택할 수 있습니다.

```powershell
python .\jsrecon.py endpoints workspace\example `
  --format json `
  --kind http-api `
  --kind graphql

python .\jsrecon.py endpoints workspace\example `
  --format json `
  --observed-only
```

자세한 결과 형식은 [Endpoint Analyzer 문서](docs/endpoints.md)에 정리되어 있습니다.

## 민감정보 검사

Secret Analyzer는 수집된 JavaScript, HTML과 Source Map의 내장 원본을 검사합니다.

- 주요 공급자의 Access Key와 API Token 형식
- JWT 구조
- PEM 형식의 RSA, EC, DSA, OpenSSH, PGP 개인 키
- 하드코딩된 Bearer·Basic Authorization
- URL에 포함된 사용자명과 비밀번호
- Cloud connection string의 `AccountKey`
- `apiKey`, `accessToken`, `clientSecret`, `password` 문맥의 문자열
- 이메일 주소
- `010`·`+82 10` 형식의 국내 휴대전화와 국제 E.164 연락처

결과에는 탐지된 원본 값과 주변 문맥을 함께 기록합니다. `value`, 파일 URL, 줄·열과 `snippet`을 확인해 실제 민감정보인지 직접 판단할 수 있습니다.

```powershell
python .\jsrecon.py secrets workspace\example --format json
python .\jsrecon.py secrets workspace\example --min-severity high
python .\jsrecon.py secrets workspace\example --kind private-key --kind github-token
```

자세한 탐지 범위와 결과 형식은 [Secret Analyzer 문서](docs/secrets.md)를 참고하세요.

## Source Map

수집한 JavaScript에 `sourceMappingURL`이 있으면 참조된 Map을 자동으로 가져옵니다. 상대 URL, 절대 URL과 인라인 `data:` 형식을 지원합니다.

유효한 Source Map만 저장하며 `sourcesContent`에 포함된 원본 코드는 엔드포인트·민감정보 분석 corpus에 추가합니다. `sources` 배열에 경로만 있고 본문이 없는 원본 파일은 추가로 요청하지 않습니다.

## 결과 구조

```text
workspace/example/
├─ assets/                  수집한 JavaScript와 inline script
├─ initial/                 HTML 문서
├─ sourcemaps/
│  ├─ maps/                 검증된 Source Map
│  └─ sources/              sourcesContent에서 복원한 원본
├─ metadata/
│  ├─ assets.json
│  ├─ discovery.json
│  ├─ endpoints.json
│  ├─ secrets.json
│  └─ summary.json
└─ runtime/                 HTTP·Chromium 관측 기록
```

수집 출력 디렉터리는 비어 있어야 합니다. 서로 다른 실행 결과를 같은 디렉터리에 섞거나 기존 결과를 덮어쓰지 않습니다.

## 기타 명령

확인된 JavaScript URL을 내보냅니다.

```powershell
python .\jsrecon.py export-assets workspace\example --format urls
python .\jsrecon.py export-assets workspace\example --format json
```

독립적으로 준비한 기대 URL 목록과 수집 결과를 비교할 수 있습니다.

```powershell
python .\jsrecon.py benchmark workspace\example `
  --expected expected.json `
  --baseline other-tool.json
```

전체 옵션은 각 명령의 도움말에서 확인할 수 있습니다.

```powershell
python .\jsrecon.py collect --help
python .\jsrecon.py endpoints --help
python .\jsrecon.py secrets --help
```
