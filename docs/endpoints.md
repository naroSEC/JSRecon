# Endpoint Analyzer

Endpoint Analyzer는 기존 JSRecon workspace에 저장된 corpus를 분석합니다. 사이트에 다시 접속하지 않으며 수집 결과를 변경하지 않습니다.

## 입력 근거

- 저장된 JavaScript 및 inline JavaScript
- 초기·렌더링 HTML의 form, anchor, iframe, meta refresh
- framework/HTML에서 발견한 route metadata
- Chromium에서 실제 관측한 Fetch/XHR/EventSource/WebSocket request

## 정적 JavaScript 지원

- `fetch()`와 method/headers
- Axios 기본 호출, method helper, `axios.create({baseURL})` instance
- `XMLHttpRequest.open()`
- jQuery `$.ajax`, `$.get`, `$.post`
- `navigator.sendBeacon()`
- `WebSocket`, `EventSource`
- ApolloClient, HttpLink, GraphQLClient URI
- API base URL 변수
- navigate/router/history/redirect route 호출과 route config의 `path`
- 문자열 연결과 template literal의 동적 URL pattern

각 결과에는 정규화 URL 또는 pattern, method, kind, query/path parameter, header 이름, GraphQL operation, source URL, line/column, 발견 방식, 정적/관측 여부 및 confidence가 기록됩니다.

## 명령

```powershell
python .\jsrecon.py endpoints workspace\result --format json
python .\jsrecon.py endpoints workspace\result --format urls
python .\jsrecon.py endpoints workspace\result --kind http-api --kind graphql --format urls
python .\jsrecon.py endpoints workspace\result --observed-only --format json
python .\jsrecon.py endpoints workspace\result --format json --output endpoints.json
python .\jsrecon.py endpoints workspace\result --force
```

Kind는 `http-api`, `graphql`, `websocket`, `sse`, `form`, `route`, `document`, `base-url`입니다.

## 캐시와 parser 격리

`metadata/endpoint-state.json`은 corpus fingerprint와 analyzer version을 기록합니다. 두 값이 같으면 저장된 결과를 반환합니다. 최초 분석에서는 각 JavaScript source를 별도 worker에서 처리하여 malformed 또는 대형 minified bundle의 native parser 문제가 전체 실행을 종료하지 못하게 합니다. 큰 파일이나 parser가 종료된 파일은 보수적인 regex fallback으로 일반 endpoint 호출을 복원하며 해당 내역은 `metadata/endpoint-errors.json`과 summary의 `parser_fallbacks`에 기록합니다.

복잡한 runtime decoder, 암호화된 URL, 실행 시에만 얻는 변수 값은 완전한 정적 URL로 복원할 수 없습니다. Template literal과 단순 문자열 연결은 `{parameter}` pattern으로 남기고 실제 브라우저에서 관측된 요청은 `confidence: observed`로 병합합니다.
