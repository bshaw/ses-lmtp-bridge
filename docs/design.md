# Design

This is the design that the implementation follows. [AGENTS.md](../AGENTS.md) holds the invariants and the rules
for changing the repository; where this document and AGENTS.md disagree, AGENTS.md wins and this document gets
fixed. The bridge described here is built and released; some of the checks around it aren't yet, and
[§10](#not-built-yet) lists them. Where code differs from "Outcome and ordering" or "Security", the code is wrong,
not this document. Every change to this file needs the owner's review (CODEOWNERS); agents may edit it, on its own
or together with the code and tests it describes (AGENTS.md).

Items marked **(open)** are not settled; see [Open questions](#14-open-questions).

## 1. What the bridge does

ses-lmtp-bridge is a small, long-running Go daemon. It moves inbound mail from **Amazon SES** to an **LMTP**
server (RFC 2033) such as Dovecot, without exposing anything to the internet.

```text
sender MTA ──SMTP──▶ SES inbound
                       receipt rule: S3 action (with an SNS topic)
                          ├─▶ S3 bucket   <prefix><messageId>   (raw RFC 5322 message)
                          └─▶ SNS topic ──▶ SQS standard queue ──(maxReceiveCount)──▶ SQS DLQ
                                                    ▲
   ses-lmtp-bridge (1 replica, egress only) ────────┘
      receive → parse notification → GET object → LMTP → tag → (DLQ remainder) → delete object → delete SQS message
                                                    │
                                                    ▼
                                    LMTP server (for example Dovecot), on a private network
```

It long-polls SQS, downloads the raw message from S3, delivers it over LMTP, and acknowledges the work only once
the LMTP server has given a final answer for every recipient. It must never lose mail, should never duplicate it,
must never log message content, and must be safe to run unattended for years.

**Out of scope:** outbound mail, the AWS resources themselves (they're documented, with examples, but any IaC tool
may create them), the LMTP server, and Kubernetes manifests beyond examples.

**Origins:** this started from `harrisonhjones/ses2lmtp` (MIT; see [NOTICE.md](../NOTICE.md)). The rewrite fixes
these defects in it: logging message content, all-or-nothing multi-recipient delivery, a silent catch-all for
unknown recipients, parsing MIME (and failing on malformed mail), reading whole messages into memory, silently
deleting unexpected notifications, no S3 object handling, assuming the SNS envelope format, no network timeouts,
and a file-based health endpoint.

## 2. Inputs

### 2.1 SQS message body

SNS-to-SQS delivery has two shapes, detected per message:

- **Raw message delivery off (the default):** the body is the SNS envelope
  (`{"Type":"Notification","Message":"<SES notification as a JSON string>",…}`). `SubscriptionConfirmation` and
  `UnsubscribeConfirmation` are counted, logged without content and deleted. `SubscribeURL` is never followed.
- **Raw message delivery on:** the body is the SES notification itself.

SNS signatures aren't verified in v1; the queue policy (only this topic may send) is the control. The body is read
through a limit of 1 MiB, the SQS maximum.

### 2.2 SES notification

- JSON is decoded strictly where it matters for safety and leniently elsewhere: member names match
  case-sensitively, and a duplicate member name or invalid UTF-8 anywhere in the body is `bad_notification`, so no
  second copy of a field can override the first. Unknown members are ignored. A missing or `null`
  `notificationType` is `bad_notification`.
- `notificationType` must be `Received` and `receipt.action.type` must be `S3`, with `bucketName`, `objectKey` and
  `topicArn`. Anything else is `unsupported_notification`. A malformed bucket name (outside `[A-Za-z0-9._-]`, 3 to
  255 characters, which allows legacy names) or a topic ARN that isn't visible ASCII (0x21 to 0x7E) or is over
  1,024 characters is `bad_notification`.
- **The object key** is `<prefix><mail.messageId>`. AWS documents `objectKey` as equal to `mail.messageId`, without
  the rule's prefix, but the first real deployment got `<prefix><id>` with a matching `objectKeyPrefix` (#89), so both
  forms are accepted: `objectKey` must end with `mail.messageId` (otherwise `bad_notification`), and what comes before
  it is the prefix. A prefix the notification states, in `objectKey` or in `objectKeyPrefix` (even empty; SES sends
  that field, though AWS doesn't document it), must equal `S3_KEY_PREFIX` when that is set (otherwise
  `unsupported_notification`), and a prefix in both must agree (otherwise `bad_notification`). **When the notification
  states no prefix, `S3_KEY_PREFIX` is an assumption, not a check:** the key becomes `S3_KEY_PREFIX` followed by the
  message ID, so a notification from a rule with another prefix resolves to this prefix's object. Every S3 action that
  publishes to the bridge's topic must therefore store under exactly `S3_KEY_PREFIX` (§3.4). Set `S3_KEY_PREFIX`
  whenever the rule has a prefix, and end the rule's prefix with `/`: AWS describes a prefix such as `Email` as a
  folder, and whether SES then adds the `/` itself is open (§14). With a wrong or missing `S3_KEY_PREFIX`, a bare
  `objectKey` names the wrong object; usually that object doesn't exist and the message goes to the DLQ as
  `object_missing` with its object kept. A key over 1,024 bytes, with invalid UTF-8, a control, format (bidi,
  zero-width) or line or paragraph separator character or a backslash, or with an empty, `.` or `..` path segment is
  `bad_notification`. `internal/config` checks `S3_KEY_PREFIX` against the same rules at start-up, so a bad prefix
  exits non-zero instead of failing every message.
- **`receipt.recipients` is the only recipient list.** It holds the envelope recipients the receipt rule matched,
  including Bcc, and excludes other domains. Recipients are never taken from `To:`, `Cc:` or `mail.destination`.
- **A bad recipient fails alone unless it looks forged.** A recipient that is empty, isn't valid UTF-8, or contains
  a character SES's SMTP endpoint isn't expected to accept in an address (§5.3: controls, DEL, `<`, `>`, non-ASCII
  space, format or line and paragraph separator characters; confirmed by a real send, §14) means the notification
  is forged or corrupt: the whole message is
  `bad_notification`, wherever that recipient sits and whatever its length. A recipient that only fails the
  recipient checks, meaning the RFC 5321 grammar, its length limits (`a..b@`, a local part over 64 octets, an
  address literal, a bare `postmaster`, an unquoted space) or the code-point rule (a private-use, unassigned or
  noncharacter code point, §5.3), is a permanent failure of its own index, DLQ reason `bad_recipient`; the others
  are delivered as usual (§3.2). One bad address in a message, a typo or a deliberate one, never holds up mail to
  valid recipients, and a redrive can't fix it, so it would otherwise block them for good.
- `mail.source` is the envelope sender, used for `MAIL FROM`. An empty source or exactly `<>` becomes
  `MAIL FROM:<>`, because SES's rendering of a null sender isn't documented; any other value containing `<` or `>`
  is `bad_notification`. Other senders get only the §5.3 character and length checks, not the recipient grammar
  (real senders include address literals and non-RFC dot-strings such as `a..b@`), and need a non-empty local part
  and domain around their last `@`; anything else is `bad_notification`. A missing or JSON `null` `mail.source` is
  also `bad_notification`: SES is expected always to send the field. A real SES send of a message with an empty
  sender confirms which form SES uses (§14).
- `mail.messageId` is the SES message ID, used as the correlation ID in logs. It's checked against `[a-z0-9]+` with
  a 128-character cap at parse time (SES IDs are about 40); anything else is `bad_notification`. The RFC 5322
  Message-ID (`mail.commonHeaders.messageId`) is never logged.
- **SES's setup notification is deleted, not dead-lettered.** Creating a receipt rule with an S3 action and a topic,
  or changing its recipients, makes SES write a test object, `<prefix>AMAZON_SES_SETUP_NOTIFICATION`, and publish a
  `Received` notification for it (seen in the first real deployment, #89). It carries no mail, so its SQS message is
  counted (outcome `setup`), logged and deleted like an SNS confirmation; the object is left to the lifecycle rule.
  It's recognised only when `mail.messageId` isn't a valid ID, the key is that exact name after an acceptable prefix,
  and the bucket, topic and prefix pass the checks above and the allowlists below; anything else keeps its DLQ reason.
  A real message can't match, because its key ends with its ID, which has no upper-case letters or underscores.
- `receipt.spamVerdict` and `receipt.virusVerdict` feed the verdict policy (§3.8). Their `status` is `PASS`,
  `FAIL`, `GRAY` or `PROCESSING_FAILED`; a missing verdict or an undocumented status is accepted and counted as
  `missing` or `other`, and only `FAIL` triggers a policy.
- `receipt.processingTimeMillis` is accepted as a string or a number (AWS documents a string; its examples show a
  number). The bridge doesn't use it.
- Optional allowlists, as defence in depth behind IAM: `S3_BUCKET` and the expected topic ARN are compared exactly;
  `S3_KEY_PREFIX` is checked only against a prefix the notification states, and is otherwise assumed (above). A
  notification that fails a check is `unsupported_notification`; under an SNS envelope its `TopicArn` must match
  too. An SNS confirmation is deleted whatever its topic.
- The raw message as SES received it, up to 40 MB including headers (the SES S3 action limit), treated as opaque
  bytes. A larger object (`MAX_MESSAGE_BYTES`) is `too_large`, judged from `ContentLength` before any LMTP traffic.
- Bucket default encryption (SSE-S3 or SSE-KMS) is transparent; SSE-KMS needs `kms:Decrypt`.
- **SES client-side encryption is not supported.** SES encrypts with the S3 Encryption Client, which stores its
  envelope as user metadata named `x-amz-*` (`x-amz-meta-x-amz-key-v2`, `x-amz-meta-x-amz-cek-alg` and so on, or
  short names such as `x-amz-meta-x-amz-c` in v3 and later). Any user metadata key starting `x-amz-` marks the
  object as encrypted, so a future format is caught too, and so does user metadata S3 reports it couldn't return
  (`x-amz-missing-meta`), which might hold the envelope: a false positive keeps the object and sends the message
  to the DLQ, where a miss would deliver ciphertext. Such a message goes to the DLQ as
  `encrypted_object_unsupported`; `objstore` withholds the body, so ciphertext is never delivered.
- A zero-byte object is `bad_object`.

## 3. Behaviour

### 3.1 Poll loop

- `ReceiveMessage` with a long poll of 20 s, or V/3 in whole seconds when that's shorter (V is the visibility
  timeout, below), the `ApproximateReceiveCount` and `SentTimestamp` system attributes and the `bridge_redrive_by`
  message attribute (§3.9). The heartbeat counts from the start of the call, so a message that arrives late in a
  longer poll could leave its first extension no time to retry, and abort a healthy delivery. For the same reason the
  SDK doesn't retry a failed receive; the loop backs off instead. The SDK checks each body against its MD5; a
  mismatch fails the whole receive. A message without a receipt handle is skipped and reported once per receive; a
  receive with no usable message at all counts as a failed one and backs off.
- Messages are processed by a bounded worker pool, `CONCURRENCY` workers (default 1). The loop receives only when
  a worker is free. `MAX_MESSAGES` defaults to `CONCURRENCY`; a larger batch is allowed only because every held
  receipt handle is heartbeated, including those of messages still waiting for a worker.
- **Visibility heartbeat:** from its receipt until its handler returns, or until it's deleted or released,
  `ChangeMessageVisibility` keeps a message hidden, regardless of shutdown, so recording results after the `.` (§3.6
  step 2) is never cut short. Releasing a message stops its heartbeat first and waits for the answer to any extension in
  flight (one attempt, at most 30 s), so none can land afterwards and replace the release's backoff. Deleting it stops
  the heartbeat without waiting: SQS refuses an extension on a deleted message. The queue's visibility timeout V is read
  with `GetQueueAttributes`, not configured; start-up fails if it's below 10 s. Every V/3 or 30 s, whichever is shorter,
  the message is hidden for another V; the 30 s cap keeps heartbeats well inside `LIVENESS_WINDOW` (§7) whatever V is. A
  failed extension is retried with the equal-jitter backoff below, capped at that interval, and no attempt runs past the
  point where V/3 of the current timeout is left. When a retry can't start before then, or at once if SQS rejects the
  receipt handle (`ReceiptHandleIsInvalid`, `MessageNotInflight` or `InvalidParameterValue`), the handler's context is
  cancelled, and the bridge aborts before the `.` (§9 case 36) with V/3 to spare.
- **12-hour limit:** AWS documents the visibility limit as "12 hours from when the message is first received", and
  extending the timeout doesn't reset it. Whether a later receive of the same message starts a fresh 12 hours
  isn't documented (§14). The bridge assumes it does, and counts from the start of the `ReceiveMessage` call that
  returned the receipt handle, which can't be later than SQS's receive, less a 1-minute margin for clock
  difference: counting from the message's first receive ever would leave a message retried for more than 12 hours
  (§9 case 4) no time at all. No extension or release asks for time past the limit, which SQS would refuse; once
  less than V/3 is left, the heartbeat stops and cancels the handler like a failed one, and the bridge releases
  the message with the backoff below.
- **AWS errors** on `ReceiveMessage` back off exponentially with equal jitter (between half and all of
  min(`AWS_BACKOFF_CAP`, 1 s × 2^(k−1)) after the kth consecutive failure), so they never hot-loop. Credential,
  permission, clock and TLS policy errors wait the whole `AWS_BACKOFF_CAP`, log loudly and eventually fail
  liveness, so the pod restarts and re-reads its credentials. Clock skew (`RequestExpired`,
  `RequestTimeTooSkewed`) gets a specific log hinting at NTP. Its first failure in a row waits only the usual
  backoff: the receive made one attempt, and the SDK has already corrected the client's clock offset for the next.
- **Temporary failures** set the message's visibility to a backoff computed from `ApproximateReceiveCount` n:
  exponential with full jitter, a whole number of seconds between 0 and min(`BACKOFF_CAP`, 1 s × 2^(n−1))
  (`BACKOFF_CAP` defaults to 15 min). A missing or unusable count gets the whole range up to `BACKOFF_CAP`, so it
  can't make a message retry fast. The queue's redrive policy moves the message to the DLQ after
  `maxReceiveCount`.
- A per-object (bucket, key) lock serialises SNS duplicates and any two notifications for one object.

### 3.2 Per-message pipeline

1. Parse the body (§2). An SNS confirmation or SES's setup notification is deleted and nothing else happens.
   Unparseable → DLQ `bad_notification`; wrong type or action → `unsupported_notification`;
   empty `receipt.recipients` → `bad_notification`; more than 1,232 recipients → `too_many_recipients`; a
   forged-looking recipient → `bad_notification`. A recipient that only fails the recipient checks (§2.2) is marked
   `bad_recipient` and goes no further: it's never looked up, deduped or sent, and it's a `perm_failed` index in
   §3.6 whatever the unknown-recipient policy. An index the tag already marks delivered stays delivered whatever
   this parse says (invariant 3): "unassigned" follows the build's Unicode tables (§5.3), so a rollback to an older
   build can reject a recipient a newer one delivered to. A verdict `dlq` or `drop` (step 2, §3.8) still applies to
   the whole message, `bad_recipient` indices included.
2. Apply the verdict policy (§3.8).
3. Read the progress tag (§3.4) and skip recipients already delivered. If every recipient the tag doesn't mark
   delivered failed the recipient checks in step 1, nothing is sent and the message goes to the DLQ as a remainder
   with reason `bad_recipient`.
4. Resolve each pending recipient (neither delivered nor `bad_recipient`) through the mailbox map (§3.3) and the
   unknown-recipient policy. Recipients already delivered are never resolved, so a later map change can't make
   them unknown or merge them by dedupe.
5. Check that the tag set will have room for our tag; otherwise DLQ `tag_capacity`.
6. `GetObject`, streamed. `NoSuchKey` is handled as in §3.4.
7. Deliver over LMTP to the remaining recipients (§3.5).
8. Record the outcome strictly in the order of §3.6.

### 3.3 Mailbox map

An explicit map from envelope recipient (or, under `domains`, a whole domain) to the LMTP `RCPT TO` address:

```yaml
mailboxes:
  "alice@example.com": "alice@example.com"
  "postmaster@example.com": "alice@example.com"
domains:              # optional per-domain catch-all, off by default
  # "example.net": "alice@example.com"
```

The file (`CONFIG_FILE`) holds only these two mappings, in order; the policies below are environment variables
(`UNKNOWN_RECIPIENT_POLICY`, `deliver_known` | `dlq` | `drop`).

- **Normalisation:** the domain is compared case-insensitively. The local part is compared case-insensitively by
  default (configurable). Only ASCII letters are folded: Unicode lowercasing maps some non-ASCII letters onto ASCII
  ones (KELVIN SIGN onto `k`), which would let a different address match. Non-ASCII characters compare exactly,
  with no Unicode normalisation, and domains aren't converted to IDNA A-labels, so a U-label matches only the
  identical U-label (§14).
- **Lookup:** an exact `mailboxes` entry first, then the recipient's domain under `domains`; anything else is
  unknown.
- **Subaddressing:** the lookup strips `+detail` (delimiter configurable, default `+`, `none` turns it off; the local
  part is cut at the first delimiter, a local part that starts with a delimiter has no detail, and nor has a quoted
  one). Delimiters must be distinct characters from the non-alphanumeric atext characters ``!#$%&'*+-/=?^_`{|}~``:
  letters and digits would cut ordinary local parts. `RCPT TO` is the mapped target with the original detail
  re-attached when `PRESERVE_DETAIL=true` (the default), or the bare target when it's false, so the server's own
  delimiter handling and Sieve `:detail` keep working. A recipient whose target would exceed the RFC 5321 length
  limits with its detail re-attached is a `perm_failed` index with reason `bad_recipient`: delivering to the bare
  target would quietly drop the detail.
- **Server delimiters must cover the bridge's.** With `PRESERVE_DETAIL=true`, the LMTP server decides which user a
  `RCPT TO` reaches by cutting the local part at its own delimiters (Dovecot `recipient_delimiter`). Every bridge
  delimiter must also be a server delimiter. Otherwise the detail becomes part of the user name: with bridge
  delimiters `+-` and a server cutting only at `+`, `bob-admin@` resolves to `bob@` here but reaches a server
  user `bob-admin` that the map never lists. If the server can't be configured to match, set
  `PRESERVE_DETAIL=false`. The default `+` matches Dovecot's default. SES exact-address rules already accept
  `+label` variants, so other delimiters matter mostly with domain rules.
- **A target may carry its own detail** (`alice+lists@`). With `PRESERVE_DETAIL=true` the recipient's detail is
  appended after it, so `bob+x@` becomes `alice+lists+x@` and Sieve `:detail` sees `lists+x`.
- **Dedupe:** recipients that resolve to the same `RCPT TO` address, apart from the ASCII case of the domain
  (RFC 5321 §2.4), are delivered once (configurable, on by default); the first form is sent. The local part, detail
  included, must match exactly, so `alice+a@` and `alice+b@` are delivered separately to one mailbox: merging them
  would break Sieve `:detail`. Many detail variants in one message therefore mean many copies, at most one per
  recipient (1,232, §3.2); the server's quota is the control. Once that address is delivered, every index in the
  attempt that maps to it is persisted as delivered in the bitmap, in the same tag write, so a later config change
  (dedupe off, or a different map) never delivers those indices again. Whether a pending index also dedupes against
  an address delivered in an earlier attempt is **(open)**.
- **Unknown recipients** (not in the map; an LMTP `550 5.1.1` is a different case, `rcpt_rejected`):
  - `deliver_known` (default): known recipients are delivered; unknown ones are permanent failures and go to the
    DLQ as a remainder with reason `unknown_recipient`. After the map is fixed, a redrive delivers them without
    duplicating anyone else.
  - `dlq`: if any pending recipient is unknown, nothing is delivered and the whole message goes to the DLQ with
    reason `unknown_recipient`.
  - `drop` (discouraged): unknown recipients are dropped, with a metric and a log.
  - Every recipient unknown → DLQ `unknown_recipient` under every policy except `drop`.
- Operators should list exact recipient addresses in the SES receipt rule, so SES rejects unknown addresses during
  the SMTP session. An unknown recipient at the bridge then means the rule and the map disagree, which deserves an
  alert.
- The map is validated at start-up; an invalid map exits non-zero. It must have at least one entry. Sources and
  targets must pass the recipient checks (§2.2), and a `domains` source the domain part of them. A `mailboxes`
  source can't carry a detail (no recipient could match it), and no source may repeat an earlier one in its
  section once normalised. With subaddressing on and `PRESERVE_DETAIL=true`, a target can't have a quoted local
  part, which can't take a detail. Config errors cite an entry by line or index, never by value. There's no hot
  reload: a config change means a restart.

### 3.4 Progress tags and idempotency

SQS standard queues and SNS both deliver at least once, and the process can die between "LMTP accepted" and "SQS
deleted". Per-recipient progress therefore lives on the S3 object itself.

- **One SES S3 action per bucket and prefix is a hard requirement** (a Stop action, or distinct prefixes), so each
  object has exactly one recipient list. Distinct prefixes need distinct topics, queues and bridges: one bridge
  serves one prefix, because a bare `objectKey` gets its prefix from `S3_KEY_PREFIX` (§2.2).
- **Tag** `seslmtp-v1` = `<h8>.<base32 bitmap>`.
  - The bitmap indexes the raw `receipt.recipients` array in notification order, with no normalisation, so a
    config change or a library upgrade can never move an index. A tag value is at most 256 characters; after the
    9-character `<h8>.` prefix, 247 unpadded base32 characters hold 154 bytes, so 1,232 indices. The bitmap is
    RFC 4648 base32 (upper case, no padding) over ceil(n/8) bytes for n recipients; index i is bit 7 − (i mod 8)
    of byte ⌊i/8⌋, so each character covers five indices in order. Only the canonical form is readable: a
    value that doesn't re-encode to itself is unreadable. A value with this h8 whose bitmap has the wrong length
    or sets a bit at or beyond n was written for another recipient count, which only a digest collision can
    cause, so it's a `config_conflict`, as is a value whose h8 differs even when its bitmap is malformed.
  - `<h8>` is the first 8 hex characters of SHA-256 over the raw recipient strings joined by NUL, including
    recipients that failed the recipient checks. It's not a
    secret; it detects a broken hard requirement. If the existing tag's h8 differs from this notification's, the
    message goes to the DLQ as `config_conflict`, the object is kept, and nothing is delivered.
  - `PutObjectTagging` replaces the whole set, so writes are read-merge-write and preserve foreign tags. The
    written bitmap is the union of the indices delivered and those the freshly read tag marks, so a write never
    clears a bit; if the fresh read shows another h8, nothing is written and the result is `config_conflict`. A
    tag-read error is temporary, never "no tag". `NoSuchKey` from `GetObject`, `GetObjectTagging`, `PutObjectTagging` or
    `HeadObject` always follows the `NoSuchKey` rule below, never the generic temporary path.
- **Only "delivered" is persisted.** Indices covered by dedupe of a delivered address count as delivered (§3.3).
  Every other state is recomputed on each attempt from the current config and the LMTP replies:
  - `dropped_by_policy`: unknown recipients under `drop`, and verdict `drop`;
  - `perm_failed`: a 5xx reply, an unknown recipient under `deliver_known`, a target too long for the
    recipient's detail (`bad_recipient`, §3.3), or a `bad_recipient` index the tag doesn't already mark delivered
    (§2.2, §3.2);
  - `temp_failed`: a 4xx, an EOF before the reply, or a connection error.
- A recipient whose tag says delivered is never delivered again, even when LMTP is reachable.
- **Unreadable tags:** a `seslmtp-v1` the bridge can't decode, a key starting `seslmtp-v` other than `seslmtp-v1`
  (an unknown version), a `seslmtp-state` other than `delivered`, or any `seslmtp-v*`, `seslmtp-state` or
  `seslmtp-hold` key twice blocks deletion, with a metric and a loud log. Every index a readable `seslmtp-v1` with
  this h8 doesn't mark delivered counts as pending (duplicate rather than loss); the indices it does mark stay
  delivered (invariant 3), even next to an unknown version. The next tag write replaces an undecodable `seslmtp-v1`
  with the indices delivered since, and keeps unknown versions as they are. `seslmtp-hold` counts whatever its
  value.
- **Per-object memory:** an in-memory LRU keyed by (bucket, key), valid for the process lifetime, holds
  `{h8, completed, dlqSent, exactSize}`. It holds at most 10,000 entries by default (configurable, but at least 100
  and at least `CONCURRENCY` × `MAX_MESSAGES`, or start-up fails); the floor only protects entries for messages
  in progress, not across a retry's backoff. Evictions are counted in a metric by what was lost: a `completed` entry
  (same effect as a restart), an `exactSize` (the next attempt measures again) or a `dlqSent` (the remainder can be
  sent to the DLQ again).
  - `NoSuchKey` counts as already done **only** if the entry has `completed` and the same h8. A different h8 is
    `config_conflict`. `completed` is set once the object is deleted (or kept, when it's retained or held), and
    also when a delete fails with anything but "changed" (§3.7), because a delete whose answer was lost may have
    taken effect. After "changed", the key may hold another object, so its loss is still reported. No entry, or no
    `completed`, is `object_missing` (possible data loss: high-severity metric, DLQ). After a restart this can be
    a false alarm for an object that was in fact delivered and deleted; the alert text says to check the mailbox.
  - `dlqSent` records the source SQS `MessageId` after a successful remainder send, so if `DeleteMessage` keeps
    failing, redeliveries of that same SQS message don't flood the DLQ. A redriven message has a new `MessageId`,
    so its remainder is always sent again.
  - `exactSize` is the measured size from §3.5. It never implies completion.
- **`config_conflict` holds the object:** before its DLQ send, the bridge writes `seslmtp-hold=1` (removing a
  `seslmtp-state=delivered`, §3.7), which blocks deletion by any notification while still honouring the bitmap. If the
  hold can't be written, the DLQ send still happens, with a `hold_failed` metric, and the message isn't retried for the
  hold. Under the `delete` policy the usual conflict is only detected after the first notification has already deleted
  the object; the result is a loud `config_conflict`, not silent loss, but the object is gone. The one-action-per-prefix
  rule is the real protection. **Release procedure** (documented and covered by an e2e test): fix the SES actions; wait
  until the first notification is in neither the source queue nor the DLQ (match `bridge_ses_message_id`); remove
  `seslmtp-hold` and `seslmtp-v1` together in one `PutObjectTagging`; then redrive the conflicting notification, which
  starts fresh.
- **Capacity:** before any LMTP connection, the tag set after our write must fit in S3's 10 tags (our existing
  `seslmtp-v1` reuses its slot; `retain` needs one more). Otherwise DLQ `tag_capacity`, object kept. It's checked
  only when a tag will be written (a delivery, or the `retain` state tag on completion), so a `bad_recipient`
  remainder or a verdict `drop` that writes nothing keeps its own outcome. `seslmtp-hold`
  isn't counted, because it's only written on a conflict: on an object that already has no room for it, a conflict
  always ends in `hold_failed`.
- A tag write can fail after a successful delivery, or the server's reply can come too late (§3.5), so a duplicate
  remains possible. That's documented; Sieve's `duplicate` extension (RFC 7352) on the LMTP server is the recommended second line of
  defence. An external dedupe store was rejected: more infrastructure, and the process is stateless by design.

### 3.5 LMTP client

Written in the repository on the standard library (`bufio`, `crypto/tls`), so per-recipient semantics stay
explicit and dependencies stay minimal.

- **Transport:** TCP only, always TLS (§5). `LMTP_TLS_MODE=tls` (implicit TLS, the default) or `starttls`. In
  `starttls` mode a server that doesn't advertise STARTTLS is a hard failure. After the `220` to STARTTLS, any
  buffered bytes are an error; the client builds a fresh reader on the TLS connection, sends LHLO again and
  discards the pre-TLS capabilities. There's no plaintext mode and no Unix socket. There's no session cache, so
  every connection runs a full ML-KEM exchange. A received `handshake_failure`, `protocol_version` or
  `insufficient_security` alert, a negotiated version or group outside the policy, or a server that doesn't speak
  TLS at all, is `tls_policy` (§5.1); a certificate that fails verification is `tls_verify`. The client closes the
  TCP connection without `close_notify`, which LMTP doesn't need and which could block on a server that has stopped
  reading.
- Connect, command, DATA and post-`.` timeouts are configurable; the DATA deadline is a base plus the declared size
  over a minimum rate.
- **Conversation:**
  1. Expect `220`; send `LHLO`; parse multiline capabilities. Any other greeting or LHLO reply is temporary
     (§9 case 30).
  2. `MAIL FROM:<sender>`, adding `BODY=8BITMIME` when advertised, `SMTPUTF8` when needed, and `SIZE=<bytes>`
     whenever SIZE is advertised. A reply other than `2xx` applies to every recipient.
  3. One `RCPT TO` per pending recipient, recording each reply. If none is accepted, skip DATA and `RSET`. A `421`
     applies to every recipient still pending, accepted ones included. A reply of the wrong class (such as `354`)
     ends the transaction as temporary for all of them: the server may have counted that recipient, and the
     replies after the `.` could no longer be matched.
  4. `DATA`, expect `354` (any other reply applies to every accepted recipient), stream the object with CRLF
     normalisation and dot-stuffing, then `.`. The last buffered part of the payload and the `.` go out in one
     write, with a deadline no later than the context's (§3.6 step 1).
  5. Read **exactly one reply per accepted RCPT, in order**. An EOF before all replies leaves the rest unknown,
     which is temporary.
  6. `QUIT`. One connection per message.
- **SIZE is mandatory and never under-declared** (RFC 1870). Some LMTP servers misbehave on an undeclared or
  under-declared size with several recipients, so:
  - declared size = `ContentLength` plus the bytes of any added header; if it exceeds the advertised limit, every
    recipient fails as `too_large` before DATA;
  - the DATA writer counts the bytes it sends after CRLF conversion (dot-stuffing excluded, per RFC 1870) and
    **never sends byte declared+1**: it stops writing before that byte (and before `.`), reads the S3 stream to EOF
    to measure the exact size (the bytes it would send after CRLF normalisation and the added final CRLF, excluding
    dot-stuffing), drops the connection (temporary) and records the size in the LRU. The next attempt
    declares that size, or fails as `too_large`.
- **Message bytes are opaque.** No MIME parsing and no header rewriting. Bare LF and bare CR become CRLF; NUL bytes,
  long lines and 8-bit content pass through; a missing final CRLF is added before `.`.
- **Trace header:** `X-SES-Bridge-Id: <sesMessageId>` (value checked against `[a-z0-9]+`), **off by default**
  (`TRACE_HEADER`), because SES's own `Received:` header already carries the SES message ID. Added headers never
  contain addresses.
- **Internationalised addresses:** any non-ASCII byte in an address (local part or domain) needs `SMTPUTF8`; if
  the server doesn't advertise it, that recipient fails permanently (`smtputf8_unsupported`), and a non-ASCII
  sender fails every recipient that way.
- **Body reads:** the client checks the context between reads of the S3 stream, including the reads that measure
  an over-declared size, but can't interrupt a read, so `objstore` bounds them: when S3 sends nothing for 1
  minute, before the headers (the SDK's retries included) or during one read of the body, the request ends and the
  message is retried. It shows as an AWS `network` error before the headers, and as an LMTP failure with reason
  `body_read` after them. Otherwise a connection that goes silent would hold a worker and the object's lock until
  the 12-hour limit (§3.1), with heartbeats keeping `/healthz` passing. The time between reads doesn't count, so a
  slow LMTP server never causes it. The SDK's own read timeout doesn't help: by default it's off, and it exempts
  S3. Setting one this short on the shared HTTP client isn't an option either, because it also runs while a pooled
  connection is idle, so it could cut off a later long poll.
- **Post-`.` timeout:** the client's own reply timeout is part of `POST_DOT_TIMEOUT` (§3.6 step 2), which must
  also leave time to record the results. It covers all the replies together. When it runs out, the recipients still
  waiting are temporary although the server may have delivered to them, so every retry can add a copy: the usage
  guide says how to raise it for a slow server. The shutdown bound reaches the client as its context ending: the
  `.` isn't sent once the context has ended, and the context ending (or reaching a deadline) during the write that
  carries the `.` cuts that write short, so it can't outlast the bound. A cut write counts as committed, with a temporary
  result: the server may have the `.`. The bridge's handler contexts exist before SIGTERM, so the bound arrives as
  a cancellation, not a deadline (§3.11).
- **Error text:** results and errors carry codes and fixed messages only. Certificate failures don't quote the
  certificate's names, and a body-read failure doesn't repeat the reader's error text.
- **Reply classification**, by enhanced status code when `ENHANCEDSTATUSCODES` is advertised:

  | Reply | Outcome |
  |---|---|
  | Connection error, timeout, EOF, `421`, any other `4xx` (whatever its enhanced code; `x.2.2` is labelled `quota`) | temporary |
  | `5.2.2` (quota; Dovecot uses `552 5.2.2` by default, `452 4.2.2` with `quota_full_tempfail`) | quota policy, temporary by default; `quota` |
  | `5.2.3` (size) | permanent, `too_large` |
  | `5.1.1` (unknown user) | permanent, `rcpt_rejected` |
  | any other `5xx` | permanent, `lmtp_rejected` |
  | a malformed reply, or one of the wrong class (for example `354` to `RCPT`) | temporary |

  A `4xx` is never permanent (invariant 4): the quota policy applies only to a `5xx`. An enhanced code counts only
  when ENHANCEDSTATUSCODES was advertised and its class matches the basic code. Without one, the basic-code table
  applies: `552` to `MAIL` is `too_large` (RFC 1870), any other `552` follows the quota policy (RFC 5321's
  "exceeded storage allocation"), `550`, `551` and `553` to `RCPT` are `rcpt_rejected`, and any other `5xx` is
  `lmtp_rejected`. Reply **text** is discarded by the parser: Dovecot echoes addresses in it. Reply lines are capped
  in length (1,024 octets) and count (64 lines).
- **Dovecot's size limit** (`quota_mail_size`, advertised as `SIZE`) applies to the stored message, which includes
  the headers Dovecot adds on delivery. A message over the advertised size is refused locally (`too_large`), but one
  that fits on the wire and grows past the limit when stored gets `451 4.2.0` after the `.`, a temporary failure
  (reason `temp_reply`), so it is retried until `maxReceiveCount` moves it to the DLQ. Leave headroom between
  `quota_mail_size` and the largest message SES delivers. The contract tests (§10) pin this behaviour.

### 3.6 Outcome and ordering

The ordering here is invariant 2 in AGENTS.md, and it lives only in `internal/bridge`.

1. **Commit point:** the final `.` is sent only after the S3 body returned `io.EOF` with a nil error, including any
   checksum validation the SDK performs, and only if the shutdown deadline hasn't passed. `objstore` requests
   validation on every `GetObject` (`ChecksumMode: ENABLED`) instead of relying on the client's default, so the SDK
   checks the body whenever S3 returns a full-object checksum the SDK supports (CRC32, CRC32C, CRC64NVME, SHA-1,
   SHA-256 or SHA-512). S3 adds a full-object CRC64NVME to new objects uploaded without a checksum, so SES objects are
   expected to carry one; in the first real deployment (#89) they did (`CRC64NVME`, `FULL_OBJECT`), and the metric
   below stayed at 0. A body without a checksum the SDK validates (none, a multipart object's composite one, or MD5 or
   an XXHASH, which the SDK doesn't compute) isn't validated and is counted in a metric (integration tests assert
   which kind SES writes).
2. After `.`, the replies are always read and the results recorded (tags, DLQ remainder) on a detached context
   bounded by `POST_DOT_TIMEOUT` (default 20 s), regardless of SIGTERM or a heartbeat failure. Only
   `DeleteMessage` may be skipped.
3. Then, for the attempt as a whole ("the delivered indices" include those covered by dedupe, §3.3):
   - **any `temp_failed` index:** tag the delivered indices; no DLQ send; no `DeleteMessage`; back off. Permanent
     failures are simply retried next time, which keeps the DLQ to one entry per message;
   - **otherwise any `perm_failed` index** (including `bad_recipient` indices, which are never attempted): tag the
     delivered indices → `SendMessage` the remainder to the DLQ → `DeleteMessage`. The object is kept so a
     redrive can deliver it;
   - **otherwise (all delivered or dropped by policy):** complete: tag → apply the completion policy (§3.7) →
     `DeleteMessage`.

A crash at any point can duplicate a delivery or a DLQ entry, never lose one.

### 3.7 Completion policy

- **`delete` (default):** once complete, delete the object with `If-Match: <etag>` (the ETag from our `GetObject`,
  or from `HeadObject` when nothing needed fetching; an ETag that isn't a quoted entity tag, `*` included, is never
  sent). `NoSuchKey` counts as success. A `412` is checked with `HeadObject`, because S3 also answers `412` when a
  versioned bucket's current version is a delete marker: an object that's gone counts as success, otherwise the
  `412`, like a `409` from a concurrent write, is temporary. The ETag must come from a read made before the tag
  read that the completion decision rests on, so an object rewritten at the same key in between fails `If-Match`
  instead of being deleted with its mail undelivered. For the same reason, the completing write checks that its
  fresh read still marks delivered every index the first read did; if not, the object was replaced, so nothing
  is written and the message is retried (a possible duplicate, never a loss). `PutObjectTagging` has no
  condition, so a tag write can still land on an object replaced between the fresh read and the write; only
  the one-action-per-prefix requirement (§3.4) rules that out. An object
  with any `perm_failed` index, an unreadable tag or `seslmtp-hold` is never deleted; the bucket lifecycle rule is
  the backstop. There is no state tag under `delete`; the LRU is the only marker afterwards.
- **`retain`:** once complete, add `seslmtp-state=delivered` and leave expiry to the lifecycle rule. Like
  deletion, the state tag is never added to an object that is held or has an unreadable tag, and a
  `seslmtp-state` the bridge can't read is kept as it is, so a lifecycle rule filtered on the state tag never
  expires such an object early. Only the write that completes the message adds it.

### 3.8 Verdicts

Default: deliver everything and let the mailbox's own rules (Sieve) sort spam using SES's headers. Options: virus
`FAIL` → `dlq` (default), `deliver` or `drop`; spam `FAIL` → `deliver` (default) or `dlq`. Verdict `dlq` sends the
whole message with reason `virus` or `spam` and keeps the object; verdict `drop` marks every index dropped by
policy. A verdict applies to the whole message, `bad_recipient` indices (§2.2) included: under `dlq` the reason is
the verdict's, and under `drop` they're dropped too. The virus verdict is applied first: a virus `FAIL` under `dlq` or
`drop` decides the message whatever the spam verdict. Verdict counts are metrics (status only).

### 3.9 Dead-letter queue

- **Automatic:** the source queue's redrive policy after `maxReceiveCount` temporary failures.
- **Explicit:** for permanent failures the bridge sends the original body to the DLQ with message attributes
  `bridge_reason`, `bridge_ses_message_id`, `bridge_failed_indices` (indices, never addresses, in ascending order
  and comma-separated) and `bridge_redrive_by` (RFC 3339, UTC), then deletes it from the source queue. All are
  `String` attributes; one with no value (no message ID because the body didn't parse, no indices, no redrive
  deadline) is left out, because SQS refuses empty values. For a remainder, `bridge_reason` is the reason of the
  first failure. Needs `sqs:SendMessage` on the DLQ. SQS limits a message's body and attributes together to
  1 MiB, so a body within a few hundred bytes of that can't be sent; it fails like any temporary error and SQS's
  own redrive moves it after `maxReceiveCount`.
- A redriven message carrying `bridge_*` attributes is processed normally. Only `bridge_redrive_by` is read, for a
  warning metric once it has passed.
- **Recovery:** fix the cause, then redrive with `StartMessageMoveTask` before `bridge_redrive_by`, always with
  `DestinationArn` set to the source queue's ARN. A redrive to the original source fails with
  `CouldNotDetermineMessageSource` for messages sent to the DLQ with `SendMessage`, which is how the bridge sends
  them. The tags make a redrive safe: nobody is delivered twice. A redrive resets `ApproximateReceiveCount` on real
  SQS (checked in #89), so a redriven message gets all its attempts again and its backoff starts over. The AWS
  Emulator carries the count over instead (`TestIntegrationRedrive` pins this).

**Reason codes:** `bad_notification`, `unsupported_notification`, `bad_object`, `object_missing`,
`encrypted_object_unsupported`, `too_large`, `too_many_recipients`, `tag_capacity`, `config_conflict`,
`unknown_recipient`, `bad_recipient`, `rcpt_rejected`, `lmtp_rejected` (any other permanent LMTP reply),
`smtputf8_unsupported`, `quota` (only when the quota policy is permanent), `virus`, `spam`. `tls_policy` and
`tls_verify` are error classes, not DLQ reasons, as are the LMTP client's temporary reasons (`connection`,
`session`, `protocol`, `temp_reply`, `size_overflow`, `body_read`, `aborted`), which appear only in metrics and
logs.

### 3.10 Retention

The object must outlive every retry and one redrive cycle.

- **Retry horizon** H = the sum over `maxReceiveCount` attempts of max(backoff for that attempt, visibility timeout),
  using the configured `BACKOFF_CAP`; roughly `maxReceiveCount × max(cap, visibility)`. H leaves out time spent
  processing: a heartbeated attempt can hold a message for up to 12 hours, so H underestimates when attempts run
  long. Normal attempts take seconds, which is why it's left out.
- **Invariant:** S3 lifecycle ≥ source retention + DLQ retention + H + 2 days. An explicit DLQ send starts a fresh
  retention clock, and AWS treats a redriven message as new, so one redrive cycle is the most this can cover.
- **Source retention ≥ H**, so SQS moves a failing message to the DLQ before it can expire. Otherwise a message can
  expire unnoticed and the lifecycle rule later deletes its object: silent loss. Since SQS retention is at most 14
  days and DLQ retention − H must be at least 2 days (below), H must be at most 12 days; for example, visibility 30
  min × `maxReceiveCount` 1000 gives H ≈ 21 days, which can't work.
- On a standard queue, a message SQS moves to the DLQ automatically keeps its original enqueue time, so its DLQ
  expiry counts from then, and the move can happen up to H after enqueue. **DLQ retention − H must be at least 2
  days**, so an automatically moved message always leaves at least 2 days to notice and redrive it.
- The operator declares the lifecycle as `S3_LIFECYCLE_DAYS` (the bridge can't read it). It's always
  required. Start-up and `--check-config` read both queues' attributes, compute H and the minimum, log them, and
  **fail** if the source queue has no redrive policy (or one without a whole `maxReceiveCount` of at least 1), its
  redrive target (`deadLetterTargetArn`) isn't the `DLQ_URL` queue (its `QueueArn`), its visibility timeout is
  outside 10 s to 12 hours (§3.1), source retention is below H, DLQ retention − H is below 2 days, or
  `S3_LIFECYCLE_DAYS` is below DLQ retention + 2 days, so an object always outlives its automatically moved message
  (this also implies the lifecycle exceeds H + 2 days). They warn, with the `seslmtp_retention_warning` gauge
  (labelled by check), if `S3_LIFECYCLE_DAYS` is below the full minimum above or DLQ retention is below the 14-day
  maximum. Each failed or warned check is logged under a fixed check name, never with a queue's URL or ARN. So
  `--check-config` needs AWS credentials and network access, like start-up; it receives nothing.
- `bridge_redrive_by` = `mail.timestamp` + lifecycle − H − 2 days, on every message the bridge sends to the DLQ,
  a rejected notification's included when it decoded. A redrive that starts by then leaves the object H + 2 days,
  enough for every retry. `mail.timestamp` only sets this deadline, so it's read leniently: a missing value, or
  one that isn't an RFC 3339 string or falls before year 1, leaves the attribute out rather than failing the
  message, and one later than the bridge's clock counts as the clock, so a skewed or forged value can't push the
  deadline past the object's expiry. Messages moved automatically by SQS carry no such attribute; their deadline
  is the DLQ's own expiry, which the start-up checks keep before the object's expiry.
- **Worked example:** visibility 5 min, `BACKOFF_CAP` 5 min, `maxReceiveCount` 1000 → H ≈ 3.5 days; with 14-day
  source and DLQ retention the minimum is ≈ 33.5 days, so 45 days is a sensible lifecycle. With the default 15-min
  cap, H ≈ 10.4 days and the minimum ≈ 40.4 days.

### 3.11 Shutdown

On SIGTERM the bridge stops receiving and finishes the message in flight within `SHUTDOWN_TIMEOUT` (default 25 s), then
exits 0. Messages received in a batch but not yet started are made visible again at once; a `ReceiveMessage` in flight
is abandoned, so any messages it would have returned stay hidden for one visibility timeout (finishing the long poll
could take 20 s, longer than a short `SHUTDOWN_TIMEOUT`). Both still count as receives in `ApproximateReceiveCount`, so
frequent restarts use up `maxReceiveCount` (§3.10). If the deadline hits before `.`, it drops the LMTP connection so
nothing is committed, and doesn't delete the SQS message. After `.`, §3.6 step 2 applies. SIGINT is handled the same
way. A second signal ends the process at once, which is no worse than a crash (§3.6). A signal while start-up is still
connecting to AWS exits 0, since nothing has been received. `terminationGracePeriodSeconds` must be greater than
`SHUTDOWN_TIMEOUT` + `POST_DOT_TIMEOUT` + 5 s; the examples set 60 s (Kubernetes' default of 30 s is too short).

## 4. Configuration and deployment contract

- Environment variables, plus a YAML file (`CONFIG_FILE`) for the mailbox map (§3.3). Every optional setting has a
  documented default; `--help` prints them and `--check-config` validates them and the queues (§3.10), then exits.
  `internal/config` is the single source of truth: `docs/configuration.md` is generated from it, and a unit test
  fails when the file is stale. Start-up reports every invalid setting at once, by name, never quoting a value; the
  map file is cited by line (§9 case 32).
- An empty variable is the same as an unset one, for every setting. So an empty `S3_KEY_PREFIX` means no prefix
  check, which is available only for a rule with a prefix. Booleans are exactly `true` or `false`; durations are Go
  durations (`30s`, `15m`).
- **Required:** `SQS_QUEUE_URL`, `DLQ_URL`, `LMTP_ADDR`, `CONFIG_FILE` and `S3_LIFECYCLE_DAYS` (1 to 36,500).
  Every permanent failure goes to the DLQ, so there's no mode without one. Both queue URLs must be `https`, of the
  form `https://<host>/<12-digit account>/<name>`, for standard queues (no `.fifo`), in one account and region, and
  distinct. A DLQ is always in its queue's account and region, so the same name there is the same queue however
  the URLs spell the host.
- **AWS:** `AWS_REGION` is never defaulted: unset, it comes from the queue URLs' hosts (`sqs.<region>.amazonaws.com`,
  `.amazonaws.com.cn`, or `<region>.queue.amazonaws.com`; host case and an explicit port don't matter), and it's
  required when neither names one (a VPC endpoint or an emulator). Every region named must agree. S3 uses the same
  region, so the bucket must be in the queues' region, although SES allows a bucket elsewhere. `S3_BUCKET`,
  `S3_KEY_PREFIX` and `SNS_TOPIC_ARN` are the optional allowlists of §2.2.
- **Polling and limits:** `CONCURRENCY` (default 1, at most 100), `MAX_MESSAGES` (1 to 10; default `CONCURRENCY`, at
  most 10), `MAX_MESSAGE_BYTES` (default 48 MiB: SES's 40 MB plus headroom for its added headers; at most 2⁴⁰),
  `LRU_SIZE` (default 10,000; 100 to 10,000,000 and at least `CONCURRENCY` × `MAX_MESSAGES`), `BACKOFF_CAP` (default
  15 min, 1 s to 12 h), `AWS_BACKOFF_CAP` (the AWS-error backoff cap, default 1 min, 1 s to 15 min), `LIVENESS_WINDOW`
  (default 10 min, 1 min to 24 h, and more than `AWS_BACKOFF_CAP` plus one 20 s long poll, so ordinary AWS backoff
  never fails liveness), `SHUTDOWN_TIMEOUT` (default 25 s, 1 s to 1 h), `POST_DOT_TIMEOUT` (default 20 s, 2 s to 1 h).
- **Policies** (the first value listed is the default): `COMPLETION_POLICY` (`delete` | `retain`),
  `UNKNOWN_RECIPIENT_POLICY` (`deliver_known` | `dlq` | `drop`), `VIRUS_VERDICT_POLICY` (`dlq` | `deliver` | `drop`),
  `SPAM_VERDICT_POLICY` (`deliver` | `dlq`), `QUOTA_POLICY` (`temporary` | `permanent`), `TRACE_HEADER` (default
  `false`).
- **Mailbox map:** `SUBADDRESS_DELIMITER` (default `+`; `none` turns subaddressing off), `PRESERVE_DETAIL` (default
  `true`), `LOCAL_PART_CASE_SENSITIVE` (default `false`), `DEDUPE` (default `true`).
- **LMTP:** `LMTP_TLS_MODE` (`tls` | `starttls`, default `tls`), `LMTP_TLS_CA_FILE` (default: the system roots),
  `LMTP_TLS_SERVER_NAME` (a hostname or IP address; default: the `LMTP_ADDR` host), `LMTP_TLS_GROUPS`
  (comma-separated, §5.1), `LMTP_TLS_CERT_FILE` and `LMTP_TLS_KEY_FILE` (together or not at all), `LMTP_HELO_NAME`
  (default `localhost`), `LMTP_CONNECT_TIMEOUT` (10 s), `LMTP_COMMAND_TIMEOUT` (30 s), `LMTP_DATA_TIMEOUT` (60 s) and
  `LMTP_MIN_DATA_RATE` (65,536 bytes per second, at most 2⁴⁰) for the DATA deadline (§3.5), each timeout 1 s to 1 h;
  and `LMTP_POST_DOT_TIMEOUT` (10 s), the client's own reply timeout after the `.`, at most half of `POST_DOT_TIMEOUT`
  so the other half is left to record the results (§3.6 step 2).
- **Endpoints:** `METRICS_ADDR` (default `:9090`), `DEBUG_PPROF` (a loopback IP address and port; off when
  unset), `LOG_LEVEL` (`debug` | `info` | `warn` | `error`, default `info`).
- **Files** (`CONFIG_FILE` and the TLS files) are read once at start-up, at most 1 MiB each, through an `os.Root`
  on the file's directory: a symbolic link may point only within that directory, which Kubernetes ConfigMap and
  Secret mounts (links into `..data`) satisfy. The map file is YAML with no anchors, aliases, merge keys or
  explicit tags; every key and value is a string.
- **Credentials:** the AWS SDK default chain only. Recommended: SDK-native web identity (a projected
  service-account token and a public OIDC issuer), which runs over the bridge's PQ transport, or a static
  least-privilege key with documented rotation. Start-up refuses credentials that come from `credential_process`
  (for example the IAM Roles Anywhere helper: its own network traffic isn't PQ-only, invariant 6) or from SSO
  and `aws login` sessions (they rewrite token caches under `~/.aws`, invariant 7), directly or as the source
  of an assumed role. `AWS_CA_BUNDLE` is unsupported (§5.1). An AWS configuration that the SDK can't load is a
  start-up error with a fixed message: the SDK's own error can quote environment and file values.
- **Minimum IAM:**
  - source queue: `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`,
    `sqs:GetQueueAttributes`;
  - DLQ: `sqs:SendMessage`, `sqs:GetQueueAttributes`;
  - `arn:aws:s3:::<bucket>`: `s3:ListBucket`, without an `s3:prefix` condition. Without it, S3 answers a missing
    object with `403 AccessDenied` instead of `404 NoSuchKey`, so `object_missing` (§3.4, §9 row 17) would look
    like a permission error. Whether a prefix condition still allows the 404 is unverified (a `GetObject` has no
    `prefix` parameter to match), so the grant is unconditioned; it lets the bridge list keys, which are SES
    message IDs, in a bucket it can already read;
  - `arn:aws:s3:::<bucket>/<prefix>*`: `s3:GetObject` (covers `HeadObject`), `s3:GetObjectTagging`,
    `s3:PutObjectTagging`, and `s3:DeleteObject` under the `delete` policy only. Recommended with it: two `Deny`
    statements for `s3:DeleteObject` on the same resource, one with `"Null": {"s3:if-match": "true"}` and one with
    `"StringEquals": {"s3:if-match": "*"}`, so S3 itself refuses a delete without an ETag condition (invariant 2
    then doesn't rest on the client alone);
  - `kms:Decrypt` on the bucket's key only (with a `kms:ViaService` condition) for SSE-KMS, plus the KMS
    permissions SQS needs if the queues are KMS-encrypted;
  - the source queue's policy allows `sqs:SendMessage` only from `sns.amazonaws.com` with `aws:SourceArn` equal to
    the topic ARN. This is the control that stands in for SNS signature verification.
- **Deployment contract** (what a deployment can rely on and must provide):
  - image `ghcr.io/bshaw/ses-lmtp-bridge:vX.Y.Z`, pinned by digest; no `latest` tag;
  - metrics on `:9090/metrics`, liveness on `/healthz`;
  - one SQS standard queue with a DLQ and redrive policy, an S3 bucket and prefix, an LMTP endpoint at `LMTP_ADDR`;
  - one SES S3 action per bucket and prefix;
  - S3 lifecycle ≥ the §3.10 minimum, declared as `S3_LIFECYCLE_DAYS`;
  - `terminationGracePeriodSeconds` as in §3.11;
  - **exactly one replica** (`strategy: Recreate`). Multiple replicas are unsupported, because tag writes aren't
    conditional;
  - the SES receipt rule lists exact recipient addresses (recommended).

## 5. Security

### 5.1 Post-quantum TLS (invariant 6)

- Every connection the bridge makes, to AWS and to LMTP, is **TLS 1.3 with ML-KEM hybrid key exchange only**, with
  no opt-out. Allowed groups: `X25519MLKEM768` (default), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Any other
  value in `LMTP_TLS_GROUPS` is a config error.
- AWS clients (SQS, S3, STS and the SDK credential providers) use one custom HTTP transport configuration (the SDK may
  use copies of it, which keep it), built so the SDK keeps its retries (except on `ReceiveMessage`, §3.1) and timeouts.
  It offers only `X25519MLKEM768`: a probe on 2026-12-10 with Go 1.27 `crypto/tls` offering only that group completed
  handshakes with SQS, S3 and STS endpoints in two regions, each negotiating it. Container credentials (ECS, EKS Pod
  Identity) are given the same client explicitly, because the SDK would otherwise build its own. The transport refuses
  plain HTTP before connecting, except to the link-local credential endpoints named by IP address (`169.254.169.254`,
  `fd00:ec2::254`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::23`), so an `http://` endpoint override or IMDS
  endpoint is a `tls_policy` error. Those plain-HTTP credential requests never go through a proxy, so the credentials
  never leave the link. `AWS_CA_BUNDLE` and the shared-config `ca_bundle` are rejected at start-up: the SDK would apply
  them to some clients and not others. A private CA goes in `SSL_CERT_FILE`, which every client honours.
- The negotiated group is exported as a metric label, and the bridge **fails closed** if a non-PQ group is ever
  negotiated. A server or proxy without ML-KEM gets a `tls_policy` error. On the SQS or credential
  path this stops polling, so `/healthz` eventually fails. On S3 and on the LMTP side it doesn't, because polling
  continues and a restart can't fix the endpoint: it's counted in a metric with a recommended alert, and mail waits
  safely in SQS and S3.
- LMTP server verification is always on (`LMTP_TLS_CA_FILE`, `LMTP_TLS_SERVER_NAME`), with no skip-verify option,
  even in tests; AWS certificate verification is always on too. Certificates stay classical; only the key exchange must
  be PQ to defeat harvest-now-decrypt-later. An optional client certificate is supported, but Dovecot doesn't enforce
  client certificates for LMTP, so network policy is the access control.
- `HTTPS_PROXY` CONNECT tunnels work (TLS stays end to end); TLS-intercepting proxies are unsupported. An
  `https://` proxy is held to the same TLS policy as AWS. With an `http://` proxy, the CONNECT request (the AWS
  host name) and any proxy credentials cross the network in clear; AWS traffic stays inside TLS. Whether to
  refuse `http://` proxies is **(open)**.
- A peer that doesn't speak TLS at all, or sends a `handshake_failure`, `protocol_version` or
  `insufficient_security` alert (directly, or from an `https://` proxy), is `tls_policy`. A legacy peer that
  answers with a TLS 1.2 ServerHello, or picks a group that wasn't offered, still fails closed, but crypto/tls
  reports it only in error text, so it's classed as a network error.
- **Exceptions** (also stated in the README): the link-local AWS credential endpoints (instance metadata and
  container credentials, plain HTTP by design), the bridge's own `/metrics` and `/healthz`, and build and
  distribution infrastructure (GitHub and GHCR don't offer ML-KEM). Image signatures (Sigstore) and commit
  signatures are classical until PQ options exist. **These are the only exceptions**; adding one changes
  invariant 6 and needs the owner.

### 5.2 Privacy (invariant 1)

- **Logged:** SES and SQS message IDs, receive count, sizes, recipient counts and indices, reason codes, durations,
  SMTP basic and enhanced codes, error classes. h8 (§3.4) lives only in the S3 tag: it's a hash of the addresses and
  is never logged, exported as a metric or put in DLQ attributes. It hides nothing from anyone who can read the tags:
  addresses are easy to guess, so a 32-bit hash can confirm a guessed recipient list. That's acceptable because
  anyone who can read the tags can also read the message.
- **Never logged:** message bytes, headers, envelope sender or recipients, the SES `mail` object, S3 object
  contents, or LMTP reply text.
- By construction: `address.Address` keeps its value unexported, and `String`, `GoString`, `Format` and `LogValue`
  all return a redacted form such as `[address]`; only `lmtp` sees the raw value (through `Wire()`). `mailbox` matches
  through opaque lookup keys and a same-address check, and `progress` gets h8 from `sesnotify`, which computes it
  over the raw strings with a digest function in `address` and exposes only the hash, behind a func so `fmt` can't
  print it. There is no other raw accessor. AWS SDK errors can carry request URLs (bucket and object key),
  server message text that names ARNs, and response snippets, so callers log only the error class, AWS error
  code, HTTP status and request ID, never the error itself; the SDK's own logger is switched off. The
  reply parser drops text. A lint rule bans `fmt.Print*`, the `log` package and direct `slog` calls outside
  `internal/obs`.
- `obs`'s logger takes no strings it hasn't checked, no errors and no arbitrary values: attributes are integers,
  durations, times, flags and tokens (ASCII letters, digits, `.`, `_` and `-`, at most 128 bytes; anything else is
  logged as `[invalid]`, so a value with `@`, a space, a slash or a colon can't get through). Parts of an address (a
  local part, a domain, a mailbox name) still pass, so callers pass only IDs, codes and classes, and the canary test
  below is what catches a token-shaped leak. Messages and keys are string literals: a test fails any non-test direct
  conversion of something else to `obs.Msg` or `obs.Key`, and any alias, redefinition, explicit type argument or pointer
  type that would hide one. Reviewers must reject what it can't see: an inferred generic type argument, decoding or
  reflection into either type, and `unsafe`. A message with characters outside a small set is logged as `[invalid]`, but
  that's only a backstop (reply text such as `550 5.1.1 ...` passes it). `net/http`'s own error log, which can quote a
  request or a panic value, becomes one fixed line, at most once a minute. Metric label values are tokens declared when
  the metric is registered; an update with any other value is dropped and counted.
- The **canary test** runs the whole pipeline with distinctive addresses, subject and body, on every error path and
  at debug level, and asserts they appear nowhere in stdout, stderr, metrics, health output, DLQ attributes or
  tags, including in encoded forms. A positive control proves the canary would be caught.

### 5.3 Runtime surface

- **Egress:** AWS endpoints and the LMTP server. **Ingress:** one HTTP port with `/metrics`, `/healthz` and `/readyz`,
  GET (and HEAD) only (405; `OPTIONS *` gets 400), with read, write and idle timeouts, an 8 KiB header limit (net/http
  allows 4 KiB more, then answers 431), at most 64 open connections and no request bodies (413). The port must be
  reachable only by the probes and the metrics scraper (a NetworkPolicy in Kubernetes): anyone who can reach it can hold
  all 64 connections and so fail the liveness probe. No pprof unless `DEBUG_PPROF` is set, and then only on a loopback
  listener, never the metrics port, and only CPU and runtime profiles in pprof's binary format (no index page or text
  dumps). The pprof server answers only a `Host` of `localhost` or a loopback IP (403 otherwise), against DNS rebinding.
- **Input validation:** an address that is empty, isn't valid UTF-8, or contains CR, LF, NUL or any other C0 or C1
  control character, DEL, `<`, `>`, non-ASCII space, or format (bidi, zero-width) or line and paragraph separator
  characters makes the whole notification `bad_notification`, whatever its length, and no bytes reach LMTP.
  Recipients must also match the RFC 5321 Mailbox grammar with RFC 6531 UTF-8, no unquoted spaces, no address
  literals, the 254-octet path limit, and the 64-octet local-part and 63-octet ASCII label limits, and must hold
  no private-use (Co) or unassigned (Cn) code point, noncharacters (U+FDD0 to U+FDEF, U+nFFFE, U+nFFFF)
  included. Those can't inject commands, but they can make one address look like another. "Unassigned" follows
  the Unicode tables of the Go toolchain the binary was built with (Unicode 17.0 for Go 1.27), so a newly
  assigned character is accepted only after a toolchain update. A recipient that fails only these is
  `bad_recipient` for its own index (§2.2). Senders get only the character checks and the 254-octet limit, each
  making the message `bad_notification` (§2.2): bounce senders (SRS, VERP) often have longer local parts. They
  may hold private-use, unassigned and noncharacter code points: a sender never selects a mailbox, and rejecting
  one would send deliverable mail to the DLQ. The one exception is an empty `mail.source` or one of exactly `<>`,
  which is the null sender (§2.2).
  The trace-header value is charset-checked.
- The image has no shell or package manager, runs as UID 65532 with a read-only root filesystem, no capabilities
  and the `RuntimeDefault` seccomp profile. The binary writes nothing to disk (invariant 7); the only state is the
  in-memory LRU.

## 6. Code layout

```text
cmd/ses-lmtp-bridge/   main: flags (--help, --check-config, --version) and wiring only
internal/config/       environment and file config, defaults, validation
internal/address/      Address type: parsing, normalisation, injection checks, redaction
internal/sesnotify/    SNS envelope and raw detection, SES notification types, classification
internal/mailbox/      map and domain resolution, unknown-recipient policy, dedupe
internal/lmtp/         LMTP client, capabilities, streaming CRLF and dot-stuffing writer, reply parser
internal/progress/     tag codec (bitmap, h8, state, hold) and merge-preserving writes
internal/objstore/     S3 get (streamed), tagging, conditional delete, encryption detection, error classes
internal/queue/        SQS poll loop, visibility heartbeat, backoff, DLQ sender
internal/awsclient/    SDK config, PQ-only transport, error classification (the region comes from config)
internal/pqtls/        the PQ TLS policy: groups, client TLS config, handshake check, policy-alert detection
internal/bridge/       the per-message state machine; the only place ack ordering lives
internal/obs/          JSON slog handler, metrics registry, HTTP endpoints
internal/testutil/lmtpfake/   scripted in-process LMTP server (tests only)
internal/testutil/container/  runs test containers through the podman or docker CLI (no dependencies)
internal/testutil/dovecot/    runs Dovecot with the test profiles (§10)
internal/testutil/emulator/   the AWS emulator behind a PQ-only TLS proxy
internal/testutil/testcert/   a throwaway CA and server certificate for TLS test servers
test/e2e/              end-to-end tests of the built image
test/images/           test-only container images (the AWS emulator)
```

- `internal/bridge`, `internal/progress` and `internal/mailbox` are owner-reviewed (CODEOWNERS).
- The main module lists only runtime dependencies, with one exception: the SDK's `service/sns`, which only `test/e2e`
  imports. The binary doesn't contain it, so the released SBOMs don't list it, but vulnerability scans and dependency
  review of the module do. Linter test code (`scripts/lint-canary`) has its own module, and tools are pinned in
  scripts and workflows.
- **Runtime dependencies (target):** `aws-sdk-go-v2` (`config`, `credentials`, `service/sqs`, `service/s3` and their
  internal modules) and `smithy-go` (owner-approved 2026-12-14, imported only by `awsclient`, `objstore` and
  `queue`), `go.yaml.in/yaml/v4` (owner-approved 2026-12-14), and `golang.org/x/net/idna` only if needed
  **(open)**. Anything else needs the owner's approval. `obs` writes the Prometheus text format itself, without
  `prometheus/client_golang` (owner decision 2026-12-14).
- AWS errors are classified with `smithy.APIError.ErrorCode()` plus the HTTP status, never typed errors alone
  (`GetObjectTagging` returns an untyped `NoSuchKey`).

## 7. Observability

- Structured JSON logs through `log/slog` on standard error; level configurable. An invalid configuration is
  reported before the logger exists, as plain lines on standard error that name each setting (§4).
- `/healthz` (liveness) fails when neither a `ReceiveMessage` call (even an empty one) nor a heartbeat extension
  has succeeded for `LIVENESS_WINDOW` (default 10 min), including on persistent auth errors. Heartbeats count
  because the loop doesn't receive while every worker is busy: one slow 48 MiB delivery takes up to 13.8 min at
  the default DATA deadline (§3.5), longer than the default window. A handler stuck for good still fails it,
  since its heartbeat stops at the 12-hour limit (§3.1). LMTP errors, `tls_policy` included, never fail it (§5.1).
  `/readyz` reports that the process started with a valid config. Both answer `ok` or `503 unavailable`, never
  detail. A last success more than `LIVENESS_WINDOW` in the future (the wall clock stepped back) also fails
  `/healthz`, so a clock step can't hide a dead poller.
- Metrics, prefix `seslmtp_`: messages received and completed; per-recipient deliveries by result (`delivered`,
  `temp_failed`, `perm_failed`, `dropped_by_policy`, and `deduped`, a subset of `delivered`: the indices covered by
  dedupe, which had no LMTP delivery of their own); DLQ sends by reason; SQS, S3 and LMTP errors by operation or
  stage; AWS auth errors; TLS
  errors and the negotiated group; message size and delivery duration histograms; SQS message age and receive
  count; verdicts by type and status; last successful poll and delivery timestamps; `config_conflict`,
  `hold_failed`, unreadable-tag, `object_missing` and LRU eviction counters (by what was lost); bodies read
  without checksum validation (§3.6 step 1); retention warnings from start-up (§3.10); build info. Labels
  never carry addresses: every label value is declared when its metric is registered, every combination is
  exported from the start at zero, and an undeclared value is dropped and counted in
  `seslmtp_obs_invalid_label_values_total`. `obs` writes the text format version 0.0.4.
- The usage guide's [Metrics](usage.md#metrics) section lists the recommended alerts: DLQ depth, oldest message age,
  `object_missing`, `config_conflict`, LMTP failures after the `.`, TLS policy (AWS and LMTP) and auth errors.

## 8. Build and release

- `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=true`, version stamped via ldflags, `-mod=readonly`.
- Image built with **ko** onto `gcr.io/distroless/static-debian13:nonroot`, pinned by digest. One multi-arch
  manifest for `linux/amd64` (`GOAMD64=v1`) and `linux/arm64` (`GOARM64=v8.0`). No UPX. `scripts/ko build`
  annotates the index and each platform image with `org.opencontainers.image.source` (this repository, replacing
  the distroless source the platform images inherit), `org.opencontainers.image.revision` (the commit) and, when
  `VERSION` is set, `org.opencontainers.image.version`.
- Binary size will be measured: CI will fail on growth of more than 5% over the recorded budget unless the budget
  file (owner-reviewed) is raised.
- Releases: release-please maintains the release PR; publishing (draft release, ko build and push by digest,
  cosign keyless signature, SBOM and provenance attestations, checksums, publish as an immutable release) runs on
  `main` and waits for the owner's approval. Image tags `vX.Y.Z`, `vX.Y`, `vX`; the Git tag is `vX.Y.Z` only.
  - `.github/workflows/release.yml` runs on every push to `main`. Its `release-pr` job runs release-please with an
    agent App token limited to contents and pull requests, so CI runs on the release PR. The first release is
    `0.1.0` (`initial-version`); before 1.0.0 a breaking change bumps the minor version. Every 0.x release is a
    GitHub pre-release.
  - The other jobs start only when the push's message starts with `chore(main): release `, the release PR's
    squash merge. `build` and `reproduce` build the image with no write token, from clean caches, on amd64 and
    arm64 runners, and check that the binary's `--version` is `vX.Y.Z`. ko stamps it from `VERSION`, which must
    be set (`make image` passes the exact tag or nothing). `build` also checks the index holds exactly
    linux/amd64 and linux/arm64/v8 and that ko wrote an SPDX 2.3 SBOM for each and for the index, and passes
    publish the SBOMs' hash, since any job in the run could replace the artifact.
  - The tag can never be moved or deleted, so the tag job waits until both builds pass and a `compare` job,
    which fails the run if they differ, finds the same index digest; then it waits for the owner's approval.
  - `publish` has no checkout and builds nothing. It pushes the build job's OCI layout as `vX.Y.Z` with
    `skopeo --preserve-digests` and checks the registry digest, signs the index and every platform image with
    cosign, attests provenance for the index and an SBOM for the index and for each platform image (ko's SPDX
    documents), and publishes the release with the SBOMs, `image.txt` (the image reference with its digest) and
    `SHA256SUMS`. It downloads the draft's assets and compares them and the notes with what it uploaded before
    and after publishing, since anything holding `contents: write` can edit a draft. Only then does it move the
    `vX.Y` and `vX` image tags, and label the release PR `autorelease: tagged`, without which release-please
    opens no further release PR; it fails unless that is the PR's only `autorelease:` label. Registry
    credentials live in `~/.docker/config.json`, the only place `actions/attest` reads them, and are deleted
    when the job ends. A rerun reuses the tag and image when they match, replaces a draft release, and accepts
    an already published release only if it passes the same comparison. The comparison also requires the
    release to be authored by `github-actions[bot]` with the expected name, pre-release flag and draft state.
  - Every release is signed by the same workflow identity, so a signature alone can't tell one release's image
    from another's, and anything holding `contents: write` could publish a lookalike release on a new tag before
    `publish` does. Verification therefore pins the image to the tag's commit, which `tags-locked` makes
    permanent: the README resolves it from the tag and passes it to `cosign verify
    --certificate-github-workflow-sha` and `gh attestation verify --source-digest`.
- Release tags: GitHub doesn't accept the GitHub Actions integration as a tag-ruleset bypass actor on a
  personal-account repository, so a third GitHub App, `ses-lmtp-bridge-release`, creates them. It is the only
  bypass actor on the `tags-create` ruleset. No actor bypasses `tags-locked`, so moving or deleting a tag needs an
  admin to change that ruleset first. The App holds only `contents: write` and `metadata: read` and is installed on
  this repository alone. Its key lives in the `release` environment, which is limited to `main` and needs the
  owner's approval.
  - The rulesets can't limit which commit the App tags, and `tags-v-only` (which no actor bypasses) limits its
    names only to `v*`: anyone holding its token can create such a tag on any object in the repository, a fork
    PR's commit included. The workflow enforces the rest: it mints the token and
    creates the tag in a job of its own with no checkout or build steps; it creates only a tag matching
    `^v[0-9]+\.[0-9]+\.[0-9]+$`, only on the release-please merge commit, and only after the compare API shows
    that commit is on `main`; and it refuses a commit whose change touches `.github/workflows/`, so the App is
    never given the `workflows` permission.
  - Order: release-please opens and updates the release PR but creates no tag or GitHub release. The tag job runs
    before anything is pushed. The publish job then works against the existing tag with `GITHUB_TOKEN` and never
    gets the release token.
  - The tag job checks, with `GITHUB_TOKEN` and before minting the App token, that the commit is on `main`, has
    one parent, is the merge commit of exactly one merged PR from `release-please--branches--main` by the agent
    App, still labelled `autorelease: pending` and titled `chore(main): release X.Y.Z`, and only adds or
    modifies `CHANGELOG.md` and `.release-please-manifest.json` (no rename onto them), whose version gives the
    tag name. The App token is used for the one call that creates the tag.
- Reproducibility: CI builds the image twice from clean caches and compares digests.

## 9. Edge cases

Every case maps to a named test; `docs/test-matrix.md` will be generated from test names and CI will fail on a
case without one. Numbers are stable: new cases are appended.

| # | Case | Expected behaviour |
|---|---|---|
| 1 | Same SQS message delivered twice | Second run sees every recipient tagged, delivers nothing, deletes the message |
| 2 | Killed after LMTP accept, before tagging | Duplicate possible (documented); Sieve `duplicate` catches it |
| 3 | Killed after tagging, before SQS delete | Redelivery skips delivered recipients and completes |
| 4 | LMTP server down for 3 days | Messages cycle with backoff; nothing lost; DLQ only after `maxReceiveCount` |
| 5 | 4xx for one recipient, 250 for another | Tag the 250; retry only the 4xx |
| 6 | 5xx for one recipient | Tag the others; DLQ remainder `rcpt_rejected` |
| 7 | Every recipient unknown to the map | DLQ `unknown_recipient` |
| 8 | Mixed known and unknown recipients | Per `UNKNOWN_RECIPIENT_POLICY` |
| 9 | Recipient with `+detail` | Lookup strips it; `RCPT TO` keeps it (configurable) |
| 10 | Mixed-case recipient or domain | Case-insensitive match |
| 11 | Non-ASCII address (local part or domain), server without SMTPUTF8 | That recipient permanent (a non-ASCII sender: every recipient) → DLQ `smtputf8_unsupported` |
| 12 | Null sender (bounce or DSN): empty or exactly `<>` (missing or `null` is `bad_notification`) | `MAIL FROM:<>` |
| 13 | 40 MB message | Streams; heartbeat extends visibility; delivered |
| 14 | Larger than the server's advertised SIZE | DLQ `too_large` |
| 15 | Malformed MIME, binary garbage, NULs | Delivered byte for byte after CRLF and dot handling |
| 16 | Bare LF, a line starting with `.`, no trailing newline | Correct CRLF, dot-stuffing and terminator |
| 17 | `NoSuchKey` without a completion marker | DLQ `object_missing` and a high-severity metric |
| 18 | S3 `AccessDenied` or KMS denied | Temporary, loud log, auth metric and alert; `/healthz` unaffected, even if persistent |
| 19 | SES client-side-encrypted object | DLQ `encrypted_object_unsupported` |
| 20 | SNS envelope and raw delivery | Both parsed |
| 21 | SNS `SubscriptionConfirmation` | Counted, deleted, never followed |
| 22 | `notificationType` not `Received`, or action not `S3` | DLQ `unsupported_notification` |
| 23 | Invalid JSON body | DLQ `bad_notification` |
| 24 | AWS throttling or 5xx | Backoff with jitter; no SQS delete |
| 25 | Expired or invalid credentials | Backoff, alerting metric, liveness eventually fails |
| 26 | Clock skew | Specific error log hinting at NTP |
| 27 | More than 1,232 recipients | DLQ `too_many_recipients` |
| 28 | Empty `receipt.recipients` | DLQ `bad_notification` |
| 29 | SIGTERM mid-DATA | Transaction aborted before `.`; no SQS delete; clean exit |
| 30 | Greeting not 220, or LHLO rejected | Temporary; connection error metric |
| 31 | Connection dropped after DATA, before every reply | Unreplied recipients are temporary |
| 32 | Config error at start-up | Exit non-zero with a clear message that cites entries by line or index, never by value |
| 33 | CR, LF, `<` or `>` in any recipient or `mail.source` (except a whole `mail.source` of exactly `<>`, see §2.2) | Whole message to the DLQ as `bad_notification`, even with valid recipients; no bytes sent to LMTP |
| 34 | Same recipient twice, or two aliases with one target | Delivered once; every covered index tagged delivered (§3.3) |
| 35 | Two workers receive SNS duplicates of one message | The per-object lock serialises them; the second finds the tags |
| 36 | Heartbeat fails with an invalid receipt handle | Abort before `.`; no tag, no delete |
| 37 | S3 body stream errors mid-DATA | Drop the connection before `.`; temporary; fresh GET on retry |
| 38 | Zero-byte object | DLQ `bad_object` |
| 39 | Object over `MAX_MESSAGE_BYTES` | `too_large`, from `ContentLength`, before DATA |
| 40 | Unexpected bucket or topic, or a stated prefix (`objectKey` or `objectKeyPrefix`) other than `S3_KEY_PREFIX` | `unsupported_notification` |
| 41 | Redriven message with our `bridge_*` attributes | Processed normally; only `bridge_redrive_by` is read |
| 42 | No room for our tag | DLQ `tag_capacity`, object kept |
| 43 | AWS endpoint, proxy or LMTP server without PQ (or without TLS) | Handshake fails as `tls_policy`; SQS or credential path: `/healthz` eventually fails; S3 or LMTP: metric and alert, `/healthz` unaffected |
| 44 | Negative message age from clock skew | Clamped to 0, debug-level skew hint |
| 45 | Fixtures with bare LF, CR or NUL | `.gitattributes` keeps them byte-exact; CI checks fixture hashes |
| 46 | SQS body over 1 MiB | DLQ `bad_notification` |
| 47 | Duplicate JSON member name, or invalid UTF-8, anywhere in the body | DLQ `bad_notification` |
| 48 | `objectKey` that doesn't end with `mail.messageId`, or disagrees with `objectKeyPrefix` | DLQ `bad_notification` |
| 49 | Recipient that only fails the recipient checks (`a..b@`, over-long, literal, no `@`, private-use, unassigned or noncharacter code point) next to valid ones | Valid ones delivered; DLQ remainder `bad_recipient` for that index |
| 50 | Virus or spam verdict `dlq` or `drop` with a `bad_recipient` index | Verdict wins for the whole message: DLQ reason `virus` or `spam`, or every index dropped |
| 51 | Queue URL naming a region, a VPC endpoint or emulator host, or a region disagreeing with `AWS_REGION` | Region derived; `AWS_REGION` required; config error |
| 52 | `LRU_SIZE` below 100 or below `CONCURRENCY` × `MAX_MESSAGES` | Config error |
| 53 | Missing or unusable `ApproximateReceiveCount` | Temporary-failure backoff drawn from the whole range up to `BACKOFF_CAP` |
| 54 | Every worker busy for longer than `LIVENESS_WINDOW` | Heartbeats keep `/healthz` passing; no receive until a worker is free |
| 55 | Message held close to SQS's 12-hour visibility limit | Heartbeat stops before it; abort before `.`; released within the limit |
| 56 | SES's notification for its `AMAZON_SES_SETUP_NOTIFICATION` object | Counted, SQS message deleted; no DLQ send, object left |

Further cases, to be numbered from 57 as their tests land: verdict `drop` and `dlq`; `412`
on delete; the `retain` policy; `drop` for unknown recipients; dedupe off; the LRU-loss false alarm; CLI flags; the
metrics contract; health semantics; a log-leak storm; `config_conflict` with and without the
hold tag; a redrive within one process lifetime reaching the DLQ again; SIZE measurement after an under-declared
size; DLQ retention below H + 2 days (fail) or below 14 days (warn); `S3_LIFECYCLE_DAYS` below DLQ retention + 2
days (fail); a redrive target that isn't `DLQ_URL` (fail); the LRU eviction
metrics; the `deduped` delivery result; a target too long for the recipient's detail; and a recipient the tag marks
delivered that now fails the recipient checks (a build with older Unicode tables), which stays delivered, so a
message of only such recipients completes.

## 10. Testing

| Layer | What | When |
|---|---|---|
| Unit | Pure packages and fakes behind small interfaces; `testing/synctest` for every timer | Every PR, `-race -shuffle=on`, amd64 and arm64 |
| Model | The §3.6 outcome table: every combination of the four recipient states, crash at every step boundary, verdicts, redrive | Every PR |
| Fuzz | Notification parser, reply parser, address parser, dot-stuffing writer (round trip), tag codec (round trip), differential against a naive reference | 30 s per target on PRs; longer nightly |
| Contract | The same LMTP scenarios against `lmtpfake` and real Dovecot 2.4.5, compared on `(stage, code, enhanced code, count)` | Integration job |
| Integration | `objstore`, `queue`, `awsclient` against the AWS Emulator behind a PQ-only TLS proxy, plus a fault proxy for throttling, 5xx, resets, latency and clock skew | Every PR, amd64 and arm64 |
| End to end | The built image, the emulator (envelope and raw SNS subscriptions, DLQ with redrive) and Dovecot; assertions on the Maildir, queues, DLQ attributes, tags, deletion, metrics and logs; kill tests; read-only root with no tmpfs | Every PR, amd64 and arm64 |
| Mutation | Planted-defect suite (one mutant per invariant, all must die) and `gremlins` on core packages | PRs touching core packages; weekly |

- **lmtpfake** is written here (no maintained LMTP fault-injection server exists). It is strict: it rejects bare CR
  or LF and unstuffed dots, asserts that received bytes never exceed the declared SIZE, and runs over TLS only with
  a per-test CA and PQ-only groups.
- **Dovecot test profiles:** `default`, `rcptcheck`, `limits`, `tempfail` and `lmtptls` (PQ-only TLS set for LMTP
  alone, so other listeners keep Dovecot's defaults), each with a self-check: `doveconf -f protocol=lmtp` must show
  the profile's settings and the TLS settings. `internal/testutil/dovecot` runs Dovecot's own image, pinned by digest
  only, since no upstream signature covers it (`SESLMTP_DOVECOT_IMAGE` replaces it), with a per-run CA and LMTPS
  limited to TLS 1.3 and `X25519MLKEM768`. The container may hold `CAP_SYS_CHROOT`, which the image's service binaries
  carry as a file capability, and nothing else. The contract tests live in `internal/lmtp` and run with the
  integration tests.
- **PQ enforcement:** a unit test inspects the transport of every constructed SDK client and credential provider (SQS,
  S3, STS, web identity); the LMTP ClientHello is asserted to offer only TLS 1.3 and PQ groups; integration and e2e put
  a PQ-only proxy in front of the emulator, so any classical-capable path fails.
- **Coverage:** 100% unit-only statement coverage on `bridge`, `progress`, `lmtp`, `mailbox`, `address`,
  `sesnotify`, `objstore`, `queue`, `awsclient` and `pqtls`; at least 95% merged overall; a per-package ratchet.
- **No skipping:** `t.Skip` and `testing.Short` are banned by lint, and CI fails on any skipped test in
  `go test -json` output.
- Test images are pinned by digest. The emulator image is built from AWS's GPG-signed package with the fingerprint
  checked, published to GHCR and signed with cosign by the `testenv-images` workflow on `main`, and runs with
  telemetry off. CI fails if the digest pinned in `internal/testutil/emulator` lacks that signature (a check on where
  the pin came from, not a sandbox for PR code). Test configuration is copied into containers, never bind-mounted.
- **Running integration tests:** they carry the `integration` build tag and need podman or docker, which
  `internal/testutil/container` drives through the CLI (`SESLMTP_CONTAINER_ENGINE` picks one). Containers publish
  on 127.0.0.1 only and are removed when the test ends. `internal/testutil/emulator` starts the emulator and its
  PQ-only proxy, and reads that run's CA and generated keys from the container; `SESLMTP_EMULATOR_IMAGE` replaces
  the pinned image, for example with a local build of `test/images/aws-emulator`. Run
  `go test -tags integration ./...`. Every container carries the label `io.github.bshaw.ses-lmtp-bridge.test=1`;
  if a test binary is killed before its cleanups run, remove leftovers with
  `podman rm -f --filter label=io.github.bshaw.ses-lmtp-bridge.test=1`, or with docker
  `docker rm -f $(docker ps -aq --filter label=io.github.bshaw.ses-lmtp-bridge.test=1)`. Logs dumped on
  failure have the emulator's per-run secret key redacted.
- **Fault proxy:** the PQ-only proxy forwards HTTP requests, so it can also inject faults. A test's
  `Emulator.SetFaults` rule picks one per request: an SQS (JSON) or S3 (XML) error, a dropped connection before the
  emulator sees the request or after it has acted on it, a truncated body, a body stalled halfway, a delay, or a
  shifted `Date` header. `awsclient`'s fault tests run every class the proxy can inject (all but `canceled` and
  `tls_policy`) through the real SDK, retries included, and pin two SDK behaviours: a request that took effect but
  lost its response is sent again on every retry, and the client keeps the clock offset it learns from a response's
  `Date` and signs later calls with it. `objstore`'s and `queue`'s fault tests drop the response to each call whose
  effect the bridge relies on: a lost `DeleteObject`, `DeleteMessage` or `ChangeMessageVisibility` (release) response
  is retried and succeeds, a lost `PutObjectTagging` response leaves the same tags, a lost DLQ `SendMessage` response
  leaves a duplicate DLQ entry (a duplicate, never a loss, as with a crash in §3.6), and a lost `ReceiveMessage`
  response is one reported failure, after which the message returns with a higher receive count once its visibility
  timeout ends. A `GetObject` body cut off mid-stream is a `Read` error, never a short body.
- **Running e2e tests:** `test/e2e` carries the `e2e` build tag and runs the image named by `SESLMTP_E2E_IMAGE`,
  built by ko from `.ko.yaml` (§8). Each test starts its own emulator and Dovecot, creates the bucket, both queues
  (visibility 10 s, `maxReceiveCount` 3, retention values that pass §3.10 without a warning), and an SNS topic
  subscribed to the source queue, enveloped or raw, behind a queue policy that admits only that topic. A test
  stores the message as the S3 action would and publishes its notification to the topic. The bridge runs on the
  host's network, to reach the emulator's PQ-only proxy and Dovecot on 127.0.0.1, with a read-only root, no
  tmpfs and its configuration copied in. Tests assert on the mailboxes (`doveadm`), the queues, the DLQ's
  attributes, the object, `/metrics` and the logs, which must hold no address, subject or body text. Covered so
  far: delivery through both subscription shapes, a DLQ remainder, a temporary failure retried until SQS
  moves the message to the DLQ, the `retain` policy, a `config_conflict` followed by the release procedure
  (§3.4), a shutdown mid-DATA that commits nothing and exits within `SHUTDOWN_TIMEOUT`, after which a restart
  delivers the message once, and a shutdown during a short stall that lets the delivery finish before exiting
  (§3.11).
- **Named tests and mutants:** an invariant-2 ordering test against a recording fake AWS layer; planted-defect
  mutants for `NoSuchKey` treated as done without `completed`, an ignored h8 mismatch, an ignored hold tag, sending
  past the declared SIZE, and a same-process redrive that must reach the DLQ again; `gremlins` efficacy ≥ 90%; a
  hand-written classification table test; a reflection-leak test on `Address` with `fmt`; the canary in the
  unit suite and in `test/e2e`, where the built image takes canaries through a delivery under `retain`,
  temporary failures retried until SQS moves them (a `4xx` reply; a connection reset mid-body, an EOF where the
  greeting should be and a refused dial), an EOF after the final `.` before the replies (committed, so the retry
  delivers a second copy and completes), and a set of permanent failures (unknown recipient, an RCPT rejection,
  a recipient that fails the grammar, missing, empty and encrypted objects, virus and spam verdicts, a permanent
  quota reply, `too_large` against the advertised `SIZE` and against `MAX_MESSAGE_BYTES`, `config_conflict`,
  `tag_capacity`, unsupported and undecodable notifications); a positive control proves the checker catches each
  encoding it looks for (hex, URL escaping, base64 and base32 at every alignment, plain text in any case).
- **Resources and artefacts:** a bounded-heap test at 40 MB; an e2e kill test asserting the grace-period bound
  (§3.11); an uninstrumented smoke e2e on the release digest; integration tests asserting the SDK's S3 checksum
  defaults.
- **Skip detection:** a required-test manifest and minimum test counts.
- Fixtures use `example.com` and `example.net`. Scrubbed real SES fixtures are a v1.0 requirement.

### Not built yet

These parts of §8 to §11 are planned. Whoever builds one removes it from this list.

- **Tests:** the planted-defect suite and `gremlins`; the bounded-heap test at 40 MB; the e2e kill test; the
  smoke e2e on the release digest; scrubbed real SES fixtures.
- **CI:** fuzzing (each PR runs only the seed inputs, as ordinary tests); failing on a skipped test in
  `go test -json` output (lint bans the calls); the required-test manifest and minimum test counts;
  `docs/test-matrix.md`; fixture hashes (§9 case 45); the binary size budget; Scorecard and govulncheck (§13);
  `make` targets for the workflow, shell and go-policy checks (§11).
- **Linters:** hadolint, markdownlint, typos, editorconfig-checker and a check for SPDX headers.

## 11. Linting

golangci-lint v2 with, beyond the standard set: `gosec`, `errorlint`, `bodyclose`, `contextcheck`, `noctx`,
`revive`, `gocritic`, `modernize`, `nolintlint`, `exhaustive`, `forbidigo`, `sloglint`, `depguard` (dependency
allowlist), `paralleltest`, `err113`, `wrapcheck` (adapters) and complexity limits; `gofumpt` and `gci`. Also
`go mod tidy` and `go fix -diff` must be clean, `go vet`, actionlint, zizmor, shellcheck, hadolint, markdownlint,
typos, editorconfig-checker and SPDX headers. `make lint test integration e2e` will run exactly what CI runs.

## 12. Roadmap

| Phase | Deliverables | Exit criteria |
|---|---|---|
| 1. Scaffold | Governance, CI on an empty skeleton, Renovate | First agent PR merged; a gate-file PR blocked pending the owner |
| 2. Core | `address`, `sesnotify`, `mailbox`, `lmtp` and `lmtpfake`, `progress`, `config` | 100% unit coverage on these; fuzz clean |
| 3. Pipeline | `awsclient`, `objstore`, `queue`, `bridge`, `obs`, `main` | Every §9 case tested; canary test passes |
| 4. Integration | Emulator, Dovecot, fault proxy, image e2e on both architectures | ≥ 95% merged coverage; contract tests pass on fake and real Dovecot |
| 5. Release | ko, signing, attestations, release-please; v0.1.0 pre-release | Verification commands in the README work; reproducible digest |
| 6. Agent operations | AI review, deterministic `gate` check, scheduled agents, settings drift | A Renovate patch merges with no human |
| 7. v1.0.0 | Complete docs and examples | §13 acceptance criteria |

## 13. v1.0.0 acceptance criteria

1. Every upstream defect in §1 fixed and every §9 case covered by a test.
2. CI, CodeQL, Scorecard, zizmor, govulncheck and dependency review green; Scorecard ≥ 8 is the goal.
3. A signed multi-arch image on GHCR with SBOM and provenance; the README shows how to verify it.
4. Documentation: configuration reference, AWS setup with IAM JSON, LMTP server notes, operations runbook (alerts,
   DLQ redrive, the `config_conflict` release procedure, credential rotation), privacy statement.
5. The §4 deployment contract holds.
6. Release notes describe the duplicate-delivery window and the Sieve `duplicate` mitigation.

## 14. Open questions

- Whether objects stored by SES always contain the `X-SES-*` and `Authentication-Results` headers, and whether
  SES delivers internationalised domains as U-labels or A-labels (and so whether `x/net/idna` is needed, and
  whether non-ASCII local parts should be case-folded or normalised, §3.3). Both need a real SES send. The first
  real deployment's messages had the headers (#89); that shows they can be there, not that they always are.
- How SES writes an empty envelope sender in `mail.source` (§2.2), including whether it ever leaves the field out. The
  test send must have an empty sender; an ordinary message doesn't answer it. The simplest repeatable way is to send
  straight to the SES inbound endpoint for the region with an empty `MAIL FROM` (for example `swaks --from '<>'`;
  check that the session transcript shows `MAIL FROM:<>`). SES's own bounce, from its mailbox simulator, was delivered
  with `Return-Path: <>` (#89), so SES wrote that one in a form the bridge accepts; a message sent directly by an
  outside server is still untested. It matters because the null sender is used by bounces, DSNs and most auto-replies,
  and if SES leaves the field out, sends `null`, or uses any other form containing `<` or `>`, every such message goes
  to the DLQ as `bad_notification`. Its object is kept, so nothing is lost as long as the parser is fixed and the
  messages are redriven before the DLQ message expires (DLQ retention after the send, at most 14 days) or
  `bridge_redrive_by` passes, whichever is first (§3.10). After that the notification is gone and the object stays
  unreferenced until the lifecycle rule deletes it. A non-empty form without brackets or an `@` (such as
  `MAILER-DAEMON`) is `bad_notification` too, with the same recovery. One with an `@` but no brackets would be sent as
  the envelope sender, so the message would be delivered with the wrong sender.
- Whether to refuse `http://` proxies (§5.1). The CONNECT line and proxy credentials cross the network in clear,
  though AWS traffic stays inside TLS. Refusing them is stricter but breaks the common egress-proxy setup.
- Whether release-please's commits are verified as the agent App.
- Whether h8 should be longer than 32 bits. It detects a broken one-action-per-prefix requirement (§3.4), but a
  sender who can choose `RCPT TO` variants, and knows two rules overlap on one prefix, picks both recipient lists
  and so needs only a birthday collision (about 2¹⁶ hashes). The second notification would then skip indices the first
  delivered, or under `delete` find the object gone and count it as done: silent loss instead of
  `config_conflict`. 16 hex characters would cut the tag to 1,192 indices and still fall to about 2³² hashes;
  resisting it needs a much longer digest or a keyed MAC. It needs the hard requirement broken first.
- Whether SES treats a quoted local part (`"bob"@example.com`) as the same recipient as its unquoted form when
  matching receipt rules. The bridge compares local parts as written, so a quoted form misses its `mailboxes`
  entry: without a domain catch-all it's unknown (the DLQ under the default policy), and with one it's delivered
  to the catch-all target rather than the listed mailbox. Canonicalising a quoted
  local part that is a valid dot-string would fix it, once a real send shows SES accepts such recipients.
- Whether SQS's 12-hour visibility limit restarts with each receive (§3.1). The bridge assumes it does. If it
  doesn't, a message first received more than 12 hours earlier can't be extended or released with a delay: its
  heartbeat fails, the bridge aborts before the `.`, and the message reappears after the visibility timeout, so
  a delivery longer than V/3 keeps failing until `maxReceiveCount` sends it to the DLQ. Nothing is lost. A real
  SQS test (receive, let it reappear after 12 hours, extend it) settles it.
- Whether dedupe also applies against an address delivered in an earlier attempt (for example after a recipient
  is added to the map and its remainder is redriven), §3.3.
- Which characters SES's inbound SMTP endpoint accepts in `RCPT TO`: whether it supports SMTPUTF8 or passes 8-bit
  bytes through. Third-party reports say it doesn't; no AWS document says so. If it does, a recipient with a
  non-ASCII space, a format character or a line or paragraph separator could reach the bridge from an ordinary
  sender, and the §2.2 rule would send a whole message to the DLQ where only one recipient is bad. The same send
  shows whether private-use or unassigned code points, noncharacters (U+FFFE, U+FFFF) or invisible letters
  (U+3164 HANGUL FILLER) get through. Recipients with the first three are `bad_recipient` (owner decision,
  §5.3). Invisible letters are still accepted, so they could make one address look like another, though they
  can't inject SMTP commands; whether to reject them too is open.
- Whether SES ever writes invalid UTF-8 or an unpaired surrogate escape (such as `\ud800`) into the notification,
  most likely in `mail.headers`, which echo header values. The parser rejects the whole body (§2.2): the message
  goes to the DLQ with its object kept. Accepting it instead would let a mangled recipient through, because the
  decoder replaces invalid bytes with U+FFFD. A test send with raw 8-bit header bytes answers it.
- Whether SES adds a `/` after a prefix that doesn't end in one, and what `objectKeyPrefix` then holds. If it left
  the `/` out of `objectKeyPrefix` but not of `objectKey`, they would disagree and every notification would go to the
  DLQ (object kept). A prefix ending in `/` is settled: the key is `<prefix><id>`, with both fields agreeing (#89).
  Until a real send with a prefix such as `test` settles the rest, operators end the prefix with `/` (§2.2).
- Which S3 Encryption Client format SES writes. A real send with a KMS key answers it; if SES ever used instruction
  files instead of metadata, detection would need another check. Unencrypted objects had no user metadata in the first
  real deployment (#89), so the `x-amz-` rule in §2.2 doesn't catch them. Also whether SES always stores a full-object
  checksum: that deployment's objects had one (§3.6 step 1).
- S3's error shapes, which `objstore`'s unit tests take from AWS documentation or infer, and encode in a fake
  endpoint: a conditional delete of a missing key (`404 NoSuchKey`, inferred), of a changed one (`412`), and on a
  versioned bucket whose current version is a delete marker (`412` as documented, though a third party reports
  `404` from real buckets; both are handled); a bodiless `404` on `HeadObject`; an untyped `NoSuchKey`
  from the tagging calls, including whether `GetObjectTagging` on a delete marker answers `404` or `405` (a `405`
  would take the generic temporary path instead of the `NoSuchKey` rule). An `objstore` contract test against the
  emulator, and a real S3 check for what the emulator can't show, settle them.
