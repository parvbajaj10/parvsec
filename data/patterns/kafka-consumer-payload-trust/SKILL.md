---
name: kafka-consumer-payload-trust
description: >-
  Detects Kafka (and SQS / RabbitMQ / EventBridge) consumers where the
  payload's transactionId, accountNumber, userId, or amount drives
  state-changing DB operations without producer authentication,
  envelope signature, state-machine validation, or idempotency.
  Grounded in the recurring failure mode across event-driven
  (AML completion), backend (AML→bank-verified, admin-console replay), and
  multiple event consumers. Each instance follows
  the same shape: `KafkaEventData` (just `eventName` + `payload` map),
  no signature, payload drives a `findById` + a `save` with mutated
  status.
version: "1.0.0"
status: "active"
cwe: ["CWE-345", "CWE-441", "CWE-841"]
reviewer_lane: "messaging-reviewer"
applicable_languages: ["kotlin", "java"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["spring-kafka", "spring-cloud-stream", "camel", "spring-cloud-aws"]
applicable_repos: ["all"]
provenance: "generic"
---

# Kafka consumer - payload trust without producer auth

## What This Checks

A message-queue consumer (Kafka, SQS, RabbitMQ, EventBridge) where:

1. The envelope deserialises to a DTO whose ONLY metadata is `eventName`
   + `payload` (or equivalent - no `signature`, no `producerId`, no
   `nonce`, no `issuedAt`), AND
2. A payload field - typically `transactionId`, `userId`,
   `accountNumber`, `accountId`, `amount`, or `currency` - is used to
   look up a domain object via `*Repository.findById(payload.xxx)`, AND
3. A subsequent line mutates that object's status / verification /
   completion state (`TransactionStatus.COMPLETED`, `VerificationStatus.VERIFIED`,
   `AmlStatus.PASSED`, etc.) without:
   - Producer-side authentication (broker ACLs limiting producers + envelope
     signature/HMAC the consumer verifies before dispatch)
   - State-machine validation (current status is a valid predecessor)
   - Cross-field consistency (payload amount matches transaction amount,
     payload account matches mandate account)
   - Idempotency (the same `eventId` consumed twice doesn't re-apply)

## Background

This shape recurs across
several services. They share the same shape:

**Compliance-completion consumer**
```kotlin
// ComplianceCheckProcessor.kt:33-53 - payload drives the transaction lookup,
// no auth, no state check, no amount cross-check
val transaction = transactionRepository.findById(
    creditNotificationDto.transactionId.removePrefix(REMITTANCE_PREFIX)
).get()
// ... amlProcessor.process(...) → transaction.status = COMPLETED
//   (FirstFundingAmlProcessor.kt:62-71)
```

**Backend Kafka AML → bank verified**
```kotlin
// KafkaEventsListener.kt:589-592 - payload's accountName / accountNumber
// drives bank-detail creation with amlVerified = true
val payload = objectMapper.convertValue(event.payload, BankVerifiedAfterAmlPayload::class.java)
bankDetailService.handleBankVerifiedAfterAml(payload)
// ... BankDetailService.kt:1181-1200 - creates / reactivates bank
//   detail with attacker-controlled accountName, amlVerified = true
```

**Backend admin-console Kafka replay**
```kotlin
// AdminConsoleController.kt:288-293 + 2900-2907 - replay endpoint forwards
// any topic / event / payload from request body directly to Kafka
messageService.send(request.topicName, request.eventName, request.payload)
// ... MessageService.kt:36-49 - no topic / event allowlist
```

**Wallet-sync consumer**

Same shape: payload drives cash-flow creation with no broker auth.

The KafkaEventData envelope (`common/.../dtos/KafkaDtos.kt:19-21`)
exposes only `eventName` + `payload` map. There is no signature
field, no producer ID, no time-bound nonce. The
BaseKafkaEventsListener (`common/.../listeners/BaseKafkaEventsListener.kt:14-18`)
just deserialises and dispatches. There is no pre-dispatch
verification layer.

## Detection Pattern

### Source

A Kafka topic, SQS queue, RabbitMQ exchange, or EventBridge bus that
the consumer subscribes to. The attacker's reach to this source depends
on broker ACLs:

- Broker SASL/mTLS with producer-restricted ACLs → attacker needs broker
  cred compromise OR a compromised internal producer service.
- Broker open within the cluster network → any pod that can reach the
  broker port is a viable producer.
- Broker exposed via misconfigured NetworkPolicy / Helm ingress → potentially
  internet-reachable.

### Sink

`transaction.status = TransactionStatus.COMPLETED`,
`bankDetail.amlVerified = true`,
`bankDetail.deleted = false`,
`account.status = ACTIVE`,
`mandate.status = ACTIVE`,
`cashFlow.status = SETTLED`, or
`*.save(...)` immediately following a payload-driven setter.

### Code Patterns to Search For

```bash
# 1. Find every Kafka / SQS / RabbitMQ / EventBridge consumer entry
grep -rEn '@KafkaListener|@SqsListener|@RabbitListener|@StreamListener' \
  src/main --include='*.kt' --include='*.java'
grep -rEn 'from\("kafka:' src/main --include='*.kt'   # Camel routes
grep -rEn 'ConsumerRecord<|MessageListener|KafkaConsumer' src/main --include='*.kt'

# 2. Find the envelope DTOs
grep -rEn 'data class .*EventData\|class .*Envelope\|class .*KafkaMessage' \
  src/main --include='*.kt'

# 3. Look for the payload-as-source-of-truth pattern: findById driven by
# a payload-derived field
grep -rEnB1 -A2 '\.findById\(' src/main --include='*.kt' \
  | grep -E '\b(payload|event|dto|notification|message|kafkaEvent)\.[a-zA-Z_]+'

# 4. Look for status mutations near a payload-driven lookup
grep -rEn '\.status\s*=\s*\w+Status\.(COMPLETED|PASSED|VERIFIED|ACTIVE|SETTLED)' \
  src/main --include='*.kt'

# 5. Look for the publish-from-payload pattern (downstream events using
# payload-controlled fields)
grep -rEn 'publishCashFlowCreation\(|publish.*(transaction|payload)\.' \
  src/main --include='*.kt'

# 6. Check for signature / HMAC / producer-id verification in the
# listener base class
grep -rEnA10 'class .*KafkaEventsListener\|class .*BaseEventsListener' \
  src/main --include='*.kt' \
  | grep -iE 'signature|hmac|verify|producer|nonce'
# Empty result → no envelope verification

# 7. Check for state-precondition checks before mutation
grep -rEnB10 'transaction\.status\s*=' src/main --include='*.kt' \
  | grep -E 'if.*transaction\.status|when.*transaction\.status'
# If preceded by no precondition, that's a finding

# 8. Check for idempotency table
grep -rEn 'processed_events|event_dedup|idempotency_key|deduplicated_events' \
  src/main src/main/resources

# 9. Check broker config - Helm values, application.yml
grep -rEn 'sasl|security\.protocol|ssl\.endpoint\.identification|topic.*acl' \
  values/ src/main/resources --include='*.yml' --include='*.yaml' --include='*.gotmpl'
```

### Example - Vulnerable Code (illustrative)

```kotlin
fun process(kafkaEventData: KafkaEventData) {
    try {
        logger.info { "Processing event: ${kafkaEventData.eventName}" }

        val creditNotificationDto = parsePayload(kafkaEventData)   // ← payload trusted

        val transaction = transactionRepository.findById(
            creditNotificationDto.transactionId.removePrefix(REMITTANCE_PREFIX)
        ).get()   // ← lookup driven by payload field; no state check, no auth

        val collection = paymentCollectionRepository.findByTransactionId(transaction.id)
            ?: throw IllegalStateException("...")

        val bankDetail = bankServiceImpl.getBankAccountDetails(
            creditNotificationDto.creditorAccountNumber!!,   // ← payload-controlled
            transaction.userId
        )
        val mandate = mandateService.findByUserIdAndBoRefId(transaction.userId, collection.mandateId)

        val processor = amlProcessorFactory.getProcessor(bankDetail)
        val amlResult = processor.process(creditNotificationDto, bankDetail, mandate, transaction)
        // ... amlProcessor sets transaction.status = COMPLETED on PASS

        transaction.aml = amlResult
        transactionRepository.save(transaction)
    } catch (ex: Exception) {
        logger.error(ex) { "Error processing event: ${kafkaEventData.eventName}" }
        throw ex
    }
}
```

### Example - Fixed Code

```kotlin
fun process(kafkaEventData: KafkaEventData) {
    try {
        logger.info { "Processing event: ${kafkaEventData.eventName}" }

        // 1. Envelope signature verification (added at BaseKafkaEventsListener level
        //    OR per-processor - at least one layer is required).
        kafkaEnvelopeVerifier.requireValid(kafkaEventData)

        val creditNotificationDto = parsePayload(kafkaEventData)

        // 2. Idempotency
        if (processedEventDao.isProcessed(kafkaEventData.eventId)) {
            logger.info { "Event ${kafkaEventData.eventId} already processed; skipping" }
            return
        }

        val transaction = transactionRepository.findById(
            creditNotificationDto.transactionId.removePrefix(REMITTANCE_PREFIX)
        ).get()

        // 3. State precondition
        validateEventData(transaction, creditNotificationDto, mandate)
        // throws if transaction.status != COLLECTED, or if payload amount /
        // currency / account doesn't match the transaction's own values
        //
        // (recommended fix)

        // ... rest of flow unchanged ...

        processedEventDao.markProcessed(kafkaEventData.eventId)
    } catch (ex: Exception) {
        logger.error(ex) { "Error processing event: ${kafkaEventData.eventName}" }
        throw ex
    }
}

private fun validateEventData(
    transaction: Transaction,
    dto: CollectionAcknowledgementDto,
    mandate: MandateResponse
) {
    if (transaction.status != TransactionStatus.COLLECTED) {
        throw IllegalStateException("Invalid transaction status ${transaction.status}")
    }
    if (dto.amount != transaction.amount || dto.currency != transaction.currency) {
        throw IllegalArgumentException("Amount or currency mismatch")
    }
    if (!dto.creditorAccountNumber.isNullOrBlank() &&
        mandate.bankAccountNumber != dto.creditorAccountNumber) {
        throw IllegalArgumentException("Creditor account mismatch")
    }
}
```

## Heuristics

1. **Payload-drives-lookup rule:** Any `*Repository.findById(payload.X)`
   /  `findByUserId(payload.Y)` / `findByAccountNumber(payload.Z)` is a
   trust point. The payload must be authenticated upstream OR the
   payload field must be cross-checked against an independently-trusted
   value before the lookup result drives a state change.

2. **Status-mutation rule:** Any line that sets a status enum to a
   terminal value (`COMPLETED`, `SETTLED`, `PASSED`, `VERIFIED`,
   `ACTIVE`) inside a Kafka consumer's flow is a candidate. Read 30
   lines around the mutation for state preconditions; absence is a
   finding.

3. **Envelope minimalism rule:** A `KafkaEventData` (or equivalent)
   DTO whose only fields are `eventName` + `payload` (no `signature`,
   no `producerId`, no `nonce`, no `issuedAt`) cannot support
   per-message authentication. Either the broker provides producer
   auth OR the consumer has no authenticity guarantees. There is no
   middle ground.

4. **Listener-base-class rule:** Always read the listener base class
   (`BaseKafkaEventsListener`, `KafkaConfig`, `KafkaTemplate config`
   bean). Many the projects have a uniform deserialise-and-dispatch
   pattern with no verification step. Confirming that base class is
   un-verified is enough to anchor the finding.

5. **Replay-endpoint rule:** A REST endpoint that accepts arbitrary
   `topicName` + `eventName` + `payload` and forwards to
   `messageService.send(...)` is a finding regardless of caller auth -
   the missing allow-list is the bug.

6. **Idempotency rule:** Search the project for `processed_events`,
   `event_dedup`, `idempotency_key`, `kafka_consumer_offsets` checked
   inside the consumer. Missing → re-processing the same event re-
   applies the mutation. Note this even when the primary finding is
   payload trust.

## False Positive Guidance

- **Internal-only events with strict broker ACLs** - if Helm/Terraform
  shows the Kafka cluster requires SASL/mTLS AND the topic is
  restricted to a single producer service account, severity drops from
  high to medium. The pattern is still a finding (defence-in-depth) but
  not high.
- **Per-message envelope signature already present** - if the base
  listener verifies a `signature` / `hmac` field before dispatch, the
  pattern is closed. Confirm by reading the base listener.
- **Read-only consumers** - consumers that ingest events into an
  analytics store (Clickhouse, BigQuery) without driving downstream
  workflows are lower severity (data integrity in analytics, not
  financial integrity).
- **State-machine library** - projects that use Spring Statemachine /
  Akka FSM enforce state preconditions structurally. Verify by reading
  the state-machine config and confirming the transition is gated by
  the predecessor state.

## Remediation Template

Layered remediation; apply ALL three layers for high-risk events
(AML completion, bank-detail verification, payment authorisation):

1. **Envelope-level**: Add a `signature` (HMAC-SHA256 over the canonical
   payload, keyed with a Vault-managed shared secret between producer
   and consumer) AND a `producerId`. Verify in the base listener BEFORE
   any deserialisation that touches the DB. Reject and DLQ on failure.

2. **Domain-level**: For every state mutation, add a precondition check
   that asserts the current status is a valid predecessor of the target
   status AND payload fields match the domain object's existing values
   (amount, currency, account number, mandate ID). Throw on mismatch.

3. **Operational**: Add an idempotency table (`processed_events` keyed
   by `eventId`) with a unique constraint. Consume inside a single
   transaction so re-processing is rejected at the DB layer.

4. **Replay endpoints (admin)**: Add an allow-list of topics + events
   that are replay-eligible. Reject anything outside the allow-list.
   Audit every replay with the operator's identity and the original
   eventId being replayed.

## Operational Priority

- `recurring_pattern` - treat repeat instances of this shape in one
  codebase as a systemic gap, not isolated bugs.
- Escalate to `recurring_fix_failure` if prior remediation on the same
  file or handler was marked resolved and the issue is present again.

## References

- CWE-345: Insufficient Verification of Data Authenticity
- CWE-807: Reliance on Untrusted Inputs in a Security Decision
