# CONTEXA 기여 안내서

[English](CONTRIBUTING.md)

CONTEXA 기여에 관심을 가져 주셔서 감사합니다.

이 저장소는 CONTEXA의 오픈소스 핵심 플랫폼을 관리합니다. 상용 및 엔터프라이즈 운영 기능은 별도로 개발될 수 있습니다.
실행 시점의 통제 엔진, 공통 규약, 스프링 연동, 공개 오픈소스의 사용성에 대한 기여는 이 저장소에서 받습니다.

## 기여 방법

### 버그 신고

보안 취약점은 공개 이슈로 등록하지 않습니다. [보안 정책](SECURITY.md)의 절차에 따라 신고합니다.

1. 같은 내용의 이슈가 이미 있는지 확인합니다.
2. 버그 신고 양식(Bug Report)을 사용합니다.
3. 재현 절차, 기대한 동작, 실제 동작을 작성합니다.
4. 필요하면 로그, 화면 캡처, 스택 트레이스를 첨부합니다.

### 기능 제안

1. 비슷한 요청이 이미 있는지 확인합니다.
2. 기능 제안 양식(Feature Request)을 사용합니다.
3. 사용 사례, 기대하는 동작, 장단점을 작성합니다.

### 풀 리퀘스트(PR) 제출

1. 저장소를 포크합니다.
2. `main`에서 브랜치를 만듭니다.
3. 변경은 한 가지 목적에 집중합니다.
4. 필요하면 테스트를 추가하거나 수정합니다.
5. 제출하기 전에 `./gradlew clean compileJava`와 `./gradlew check`를 실행합니다.
6. `main`을 대상으로 PR을 등록합니다.

## 개발 환경 설정

### 준비 사항

- Java 17 이상
- Gradle 9.1(저장소에 포함된 래퍼 사용)
- PostgreSQL 15 이상과 pgvector 확장(데이터베이스 테스트에 필요)
- Docker(선택 사항, 보조 서비스 실행에 사용)

### 빌드

```bash
git clone https://github.com/contexa-security/contexa.git
cd contexa
./gradlew clean compileJava
```

### 테스트

PR을 등록하기 전에 전체 검증을 실행합니다. 테스트, 스타터의 클래스패스 검사, 클래스패스 구성별 테스트가 포함됩니다.

```bash
./gradlew check
```

모듈 하나만 테스트하면 더 빠르게 확인할 수 있습니다.

```bash
./gradlew :contexa-iam:test
./gradlew :contexa-core:test
./gradlew :contexa-identity:test
```

테스트 클래스나 메서드 하나만 지정할 수도 있습니다.

```bash
./gradlew :contexa-iam:test --tests '*SeedPolicyGuardTest'
./gradlew :contexa-iam:test --tests '*SeedPolicyGuardTest.onlyTheSeedPoliciesAreKept'
```

`--tests`는 바로 앞에 있는 작업에만 적용됩니다. 두 모듈에서 각각 테스트를 지정하려면 모듈마다 `:module:test --tests ...`를
작성합니다. `./gradlew :contexa-iam:test :contexa-core:test --tests X`를 실행하면 `contexa-iam`의 테스트는 모두 실행됩니다.

### Redis 또는 PostgreSQL이 필요한 테스트

일부 테스트는 실제 Redis 또는 PostgreSQL을 사용합니다. 개발자의 Redis와 데이터베이스가 주로 사용하는 `localhost:6379`와
`localhost:5432`에는 자동으로 연결하지 않습니다. 아래의 환경 변수를 설정하지 않으면 연결하기 전에 테스트를 건너뛰고,
설정해야 할 변수를 메시지로 안내합니다. 환경 변수에는 테스트가 끝나면 삭제할 서버만 지정하고, 보존해야 하는 데이터가 있는
Redis나 데이터베이스는 절대 지정하지 않습니다.

```bash
docker run -d --rm --name contexa-test-redis -p 127.0.0.1:46379:6379 redis:7.2-alpine
docker run -d --rm --name contexa-test-postgres -p 127.0.0.1:45432:5432 \
  -e POSTGRES_USER=contexa_test -e POSTGRES_PASSWORD=contexa_test -e POSTGRES_DB=contexa_test pgvector/pgvector:pg16 \
  -c shared_preload_libraries=pg_stat_statements

export CONTEXA_TEST_REDIS_HOST=127.0.0.1
export CONTEXA_TEST_REDIS_PORT=46379
export CONTEXA_BACKLOG_REDIS_PORT=46379
export CONTEXA_TEST_DB_URL=jdbc:postgresql://127.0.0.1:45432/contexa_test
export CONTEXA_TEST_DB_USERNAME=contexa_test
export CONTEXA_TEST_DB_PASSWORD=contexa_test
```

- 일부 Redis 테스트는 사용하는 Redis의 데이터를 모두 삭제합니다(`FLUSHDB`). 이러한 테스트는 환경 변수에 6379 포트를 지정하더라도
  실행하지 않고 실패로 처리합니다.
- 데이터베이스 테스트는 전용 데이터베이스를 만들고 삭제하므로, 사용하는 계정에 데이터베이스 생성 권한이 필요합니다.
- SQL 실행 횟수를 확인하는 테스트에는 `pg_stat_statements`가 필요합니다. PostgreSQL은 시작할 때만 이 확장을 불러옵니다.
- 다음 환경 변수를 설정하면 해당 테스트가 추가로 실행됩니다.
  - 데이터베이스: `CONTEXA_TEST_UPGRADE_DB_URL`, `CONTEXA_TEST_PGVECTOR_URL`(`_USERNAME`, `_PASSWORD` 포함),
    `CONTEXA_TEST_RESTRICTED_DB_URL`
  - Kafka 포트: `CONTEXA_TEST_KAFKA_PORT`, `CONTEXA_TEST_KAFKA_LOGIN_PORT`, `CONTEXA_TEST_KAFKA_DECIDED_PORT`,
    `CONTEXA_TEST_KAFKA_REFUSING_PORT`
  - 메일: Mailpit 주소를 지정하는 `CONTEXA_TEST_MAILPIT_API`와 `CONTEXA_TEST_MAILPIT_SMTP_PORT`
- Gradle은 환경 변수를 테스트 작업의 입력으로 인식하지 않습니다. 환경 변수를 변경한 후에는 `--rerun`을 추가하여 다시 실행합니다
  (예: `./gradlew :contexa-core:test --rerun`).

CI에서는 PostgreSQL과 Redis를 실행하고, 테스트 단계에 이 환경 변수를 설정합니다.

## 코딩 규칙

- 기존 코드의 작성 방식과 패키지 구조를 따릅니다.
- 복잡한 추상화보다 명확하고 직접적인 이름을 사용합니다.
- 검토하기 쉽도록 변경을 작게 유지합니다.
- 동작이 크게 달라지는 변경에는 테스트를 작성하거나 수정합니다.
- 코드 주석, 커밋 메시지, 로그 메시지는 영어로 작성합니다.

## AI를 사용한 기여와 소프트웨어 관리 정책

CONTEXA는 개발 속도와 혁신을 위해 AI 기술을 적극적으로 사용하며, 핵심 개발 과정에도 AI를 활용합니다. 엔터프라이즈 수준의
보안 기반에 필요한 안정성과 보안을 유지하기 위해, 모든 기여에 다음과 같은 소프트웨어 품질 및 공급망 관리 정책을 적용합니다.

1. **검증과 책임의 원칙:** GitHub Copilot, ChatGPT와 같은 AI 코딩 도구로 코드 초안을 작성할 수 있습니다. 다만 제출한 코드의
   정확성, 설계, 보안에 대한 최종 책임은 기여자 본인에게 있습니다. 기여자는 제출한 변경의 동작 원리를 충분히 이해하고 설명할 수
   있어야 합니다.
2. **자동 품질 검사 기준:** PR 검토에 필요한 운영 부담을 관리하기 위해, 제출한 모든 변경은 자동 품질 검사를 통과해야 합니다.
   PR은 모든 정적 분석과 의존성 검사를 통과하고 단위 테스트와 통합 테스트의 범위를 유지해야 프로젝트 관리자의 검토 대상이 됩니다.
   검증하지 않았거나 AI가 생성한 그대로 제출하여 자동 테스트에 실패한 코드는 자동으로 반려됩니다.
3. **공급망 보안과 라이선스:** 기여자는 AI가 생성한 코드가 제3자의 지식재산권을 침해하거나, 저작권이 있는 코드를 출처 표시 없이
   복제하지 않았는지 확인해야 합니다. 모든 기여에는
   [Contexa 기여자 라이선스 계약(CLA)](https://gist.github.com/contexa73/a038b6d725006372253e3ca9c7cd046d) 서명이 필요합니다.
   코드의 출처를 명확하게 관리하여 상용, 엔터프라이즈, 오픈소스 배포에서 모두 안전하게 사용하기 위한 절차입니다.
   PR을 등록하면 CLA assistant가 서명 화면을 안내합니다. 계약은 영어로 제공됩니다.

## 프로젝트를 소개하는 기준

이 저장소의 공개 문서를 수정할 때는 다음 내용을 일관되게 유지합니다.

- CONTEXA는 로그인 이후의 요청을 실행 시점에 통제하는 AI 보안 오픈소스입니다(AI Native Post-Auth Runtime Control Plane).
- CONTEXA는 취약점 스캐너나 바이너리 분석 엔진이 아닙니다.
- CONTEXA는 앞 단계의 탐지를 실행 시점의 통제로 보완합니다.

## 행동 강령

이 프로젝트는 [기여자 행동 강령(Contributor Covenant)](CODE_OF_CONDUCT.md)을 따릅니다.

## 라이선스

CONTEXA에 기여하면 해당 기여에
[Contexa 기여자 라이선스 계약(CLA)](https://gist.github.com/contexa73/a038b6d725006372253e3ca9c7cd046d)이 적용되고,
[Apache License 2.0](LICENSE)으로 배포되는 데 동의한 것으로 간주합니다.
