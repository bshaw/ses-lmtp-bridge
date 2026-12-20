# Usage

This guide covers deploying and running ses-lmtp-bridge. You can follow it without reading the
[design](design.md), which this guide links to where you want the details. Where the two disagree, the design is
right and this guide gets fixed.

**This is an early 0.x pre-release.** Expect bugs, pin the image by digest, and read
[Compatibility before 1.0](#compatibility-before-10) before you update. Please
[report what you find](#reporting-problems).

## What you need

- An AWS account in a region with SES email receiving, and a domain whose MX record you can point at SES.
- An S3 bucket, an SNS topic and two SQS standard queues (a source queue and its dead-letter queue, DLQ). They're
  described [below](#aws-setup); any IaC tool can create them.
- An LMTP server that speaks **TLS 1.3 with ML-KEM hybrid key exchange**, such as Dovecot 2.4 built with OpenSSL
  3.5 or later. There's no plaintext mode and no way to turn the post-quantum requirement off
  ([LMTP server](#lmtp-server)).
- A container runtime. The image is `ghcr.io/bshaw/ses-lmtp-bridge`, for linux/amd64 and linux/arm64.
- **Exactly one replica.** Two bridges on the same queue can deliver a message twice, because S3 tag writes aren't
  conditional. In Kubernetes, use `replicas: 1` and `strategy: Recreate`.

The bridge only makes outbound connections: to SQS, S3 (and STS, for some credential types) and the LMTP server.
Its one listening port serves `/metrics`, `/healthz` and `/readyz` and belongs on a private network.

## Quick start

1. Pick a release from the [releases page](https://github.com/bshaw/ses-lmtp-bridge/releases) and take the image
   reference from its `image.txt`. Use the digest, not the tag: tags can move.

   ```sh
   gh release download vX.Y.Z --repo bshaw/ses-lmtp-bridge -p image.txt -O -
   # ghcr.io/bshaw/ses-lmtp-bridge:vX.Y.Z@sha256:...
   ```

   The README's [Verify a release](../README.md#verify-a-release) shows how to check its signature and provenance.

2. Write the mailbox map, which lists every address the bridge delivers and where it goes
   ([Mailbox map](#mailbox-map)):

   ```yaml
   # /etc/seslmtp/mailboxes.yaml
   mailboxes:
     "alice@example.com": "alice@example.com"
     "postmaster@example.com": "alice@example.com"
   ```

3. Write the settings to an environment file. Keep it private: it holds the AWS key in this example.

   ```sh
   # /etc/seslmtp/bridge.env
   SQS_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/111122223333/ses-inbound
   DLQ_URL=https://sqs.us-east-1.amazonaws.com/111122223333/ses-inbound-dlq
   S3_LIFECYCLE_DAYS=45
   S3_BUCKET=example-ses-inbound
   S3_KEY_PREFIX=inbound/
   SNS_TOPIC_ARN=arn:aws:sns:us-east-1:111122223333:ses-inbound
   CONFIG_FILE=/etc/seslmtp/mailboxes.yaml
   LMTP_ADDR=mail.example.com:31024
   LMTP_TLS_CA_FILE=/etc/seslmtp/lmtp-ca.pem
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   ```

4. Check the configuration and the queues, then run it:

   ```sh
   image=ghcr.io/bshaw/ses-lmtp-bridge@sha256:...   # from image.txt
   run() {
     podman run --env-file /etc/seslmtp/bridge.env \
       --read-only --read-only-tmpfs=false --cap-drop all --security-opt no-new-privileges \
       -v /etc/seslmtp/mailboxes.yaml:/etc/seslmtp/mailboxes.yaml:ro \
       -v /etc/seslmtp/lmtp-ca.pem:/etc/seslmtp/lmtp-ca.pem:ro \
       "$@"
   }
   run --rm "$image" --check-config      # exits 0 when the settings and the queues pass
   run --name ses-lmtp-bridge -d --restart on-failure -p 127.0.0.1:9090:9090 --stop-timeout 60 "$image"
   curl -fsS --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:9090/readyz
   podman logs -f ses-lmtp-bridge
   ```

   The image runs as UID 65532 with no shell, so the mounted files must be readable by that user (mode 0644 is
   simplest; the map and the CA aren't secret). On SELinux hosts, add `,z` to each volume's options (`:ro,z`).
   `--read-only-tmpfs=false` stops podman mounting writable tmpfs directories: the bridge writes nothing to disk.
   `--stop-timeout 60` gives a delivery in progress time to finish on `podman stop` ([Shutdown](#shutdown)).
   `/readyz` answers only once start-up has read the queues, which takes a few seconds.

   **Liveness needs an outside check.** Persistent AWS errors (expired credentials, say) don't make the bridge
   exit: it keeps backing off and `/healthz` starts failing, and something has to restart it. The image has no
   shell or `curl`, so a podman `HEALTHCHECK` inside the container can't do it. Under podman, run the container
   from a systemd unit (a Quadlet `.container` file, for example) and add a timer on the host that runs
   `curl -fsS http://127.0.0.1:9090/healthz || podman restart ses-lmtp-bridge`. Kubernetes' liveness probe does
   this for you ([Endpoints](#endpoints)).

`--check-config` validates every setting and the map, reads both queues' attributes and checks the retention rules
([Retention](#retention)), then exits without receiving anything. It needs the same credentials and network access
as the bridge itself. Exit codes: 0 success, 1 a configuration or start-up error, 2 a bad command line. Every
invalid setting is reported by name on standard error, without its value.

`--help` lists every setting with its default; `--version` prints the version.

## LMTP server

### Requirements

- **TLS 1.3 with a key exchange group the bridge offers:** `LMTP_TLS_GROUPS`, by default only `X25519MLKEM768`
  (`SecP256r1MLKEM768` and `SecP384r1MLKEM1024` can be added). OpenSSL supports these from 3.5, so Dovecot must be
  built against OpenSSL 3.5 or later. A server or proxy that can't
  negotiate one of them gets a `tls_policy` error and no mail. TLS-intercepting proxies don't work.
- **A certificate the bridge can verify.** Verification is always on. Give the CA in `LMTP_TLS_CA_FILE` (default:
  the system roots) and, if the certificate's name isn't the `LMTP_ADDR` host, set `LMTP_TLS_SERVER_NAME`.
  Certificates stay classical (RSA or ECDSA); only the key exchange is post-quantum.
- **Implicit TLS** (an LMTPS listener, `LMTP_TLS_MODE=tls`, the default) is the mode tested against Dovecot.
  `LMTP_TLS_MODE=starttls` is supported, but a server that doesn't advertise STARTTLS is refused.
- **Recipients that exist.** The bridge sends one `RCPT TO` per recipient and records each reply. An unknown user
  (`550 5.1.1`) is a permanent failure for that recipient only.
- **Matching subaddress delimiters.** With the default `PRESERVE_DETAIL=true`, `alice+lists@example.com` is sent
  as `RCPT TO:<alice+lists@example.com>`, and the server decides which user that is by cutting at its own
  delimiter. Every character in `SUBADDRESS_DELIMITER` (default `+`) must also be a server delimiter (Dovecot
  `recipient_delimiter`, default `+`). Otherwise set `PRESERVE_DETAIL=false`.
- **Headroom on the size limit.** Dovecot's `quota_mail_size` applies to the stored message, which includes the
  headers Dovecot adds. Leave room between it and the largest message SES delivers (40 MB), or such messages fail
  temporarily after the data is sent and retry until they reach the DLQ.
- **SMTPUTF8** for internationalised addresses. Without it, a recipient with a non-ASCII address fails permanently
  (`smtputf8_unsupported`). Dovecot also refuses non-ASCII user names unless `auth_username_chars` is cleared
  (below).

The LMTP server should be reachable only from the bridge: Dovecot doesn't enforce client certificates for LMTP, so
network policy is the access control. An optional client certificate is supported (`LMTP_TLS_CERT_FILE`,
`LMTP_TLS_KEY_FILE`).

### Dovecot example

The official `dovecot/dovecot` 2.4 image already listens for LMTPS on port 31024, with its certificate at
`/etc/dovecot/ssl/tls.crt` and `tls.key`, and ships OpenSSL 3.5. The bridge's end-to-end tests run against
`dovecot/dovecot:2.4.5`. Add a file to `/etc/dovecot/conf.d/`:

```text
# /etc/dovecot/conf.d/zz-seslmtp.conf
# Only TLS 1.3 with ML-KEM hybrid key exchange.
ssl_min_protocol = TLSv1.3
ssl_curve_list = X25519MLKEM768

# Only the users you list exist. The image's default accepts any user name.
userdb passwd-file {
  passwd_file_path = /etc/dovecot/users
}

recipient_delimiter = +

# Allow UTF-8 local parts; the default allows ASCII user names only.
auth_username_chars =
```

`/etc/dovecot/users` holds one line per mailbox, in passwd-file format: `alice@example.com:::::::`.

The image's service binaries need the `SYS_CHROOT` capability (`--cap-add SYS_CHROOT`). On a distribution
package, check `openssl version` and `doveconf ssl_min_protocol ssl_curve_list`, and add an LMTPS listener:

```text
service lmtp {
  inet_listener lmtps {
    port = 24
    ssl = yes
  }
}
```

Two Dovecot settings are worth knowing:

- Quota: Dovecot answers an over-quota delivery with `552 5.2.2` by default. The bridge treats that as temporary
  (`QUOTA_POLICY=temporary`), so the message waits in the queue until there's room or it reaches the DLQ. With
  Dovecot's `quota_full_tempfail = yes` the reply is `452 4.2.2`, temporary whatever the bridge's setting.
- Duplicates: a narrow window remains where a delivery succeeds but recording it fails, so a retry delivers it
  again. Sieve's `duplicate` extension (RFC 7352) on the server is the recommended second line of defence.

## Mailbox map

`CONFIG_FILE` is a YAML file with two mappings, from an envelope recipient (or a whole domain) to the address sent in
`RCPT TO`:

```yaml
mailboxes:
  "alice@example.com": "alice@example.com"
  "postmaster@example.com": "alice@example.com"
  "abuse@example.com": "alice@example.com"
domains:                   # optional catch-all per domain, off by default
  "example.net": "alice@example.com"
```

- Lookup tries an exact `mailboxes` entry first, then the recipient's domain under `domains`. Anything else is an
  unknown recipient (`UNKNOWN_RECIPIENT_POLICY`).
- Domains compare without ASCII case. Local parts do too, unless `LOCAL_PART_CASE_SENSITIVE=true`. Non-ASCII
  characters compare exactly, with no Unicode normalisation or IDNA conversion.
- The lookup ignores a `+detail` (`SUBADDRESS_DELIMITER`), and the detail is re-attached to the target unless
  `PRESERVE_DETAIL=false`: `alice+lists@example.com` above is delivered to `alice+lists@example.com`.
- Recipients that resolve to the same target are delivered once (`DEDUPE=true`). Different details are separate
  deliveries, so Sieve `:detail` keeps working.
- The map is read once at start-up and validated: it must have at least one entry, every address must be valid, a
  `mailboxes` source can't carry a detail, and no source may repeat. Errors cite a line, never a value. A change
  needs a restart.
- The file is plain YAML: string keys and values only, no anchors, aliases, merge keys or tags, at most 1 MiB. A
  symbolic link may point only within the file's own directory (Kubernetes ConfigMap mounts satisfy this).

List the same exact addresses in the SES receipt rule, so SES rejects unknown recipients during the SMTP session.
An unknown recipient at the bridge then means the rule and the map disagree, which deserves an alert.

## Configuration reference

All settings are environment variables. An empty variable counts as unset. Booleans are exactly `true` or `false`;
durations are Go durations (`30s`, `15m`, `12h`). Start-up reports every invalid setting at once, by name. The
design's [§4](design.md#4-configuration-and-deployment-contract) has the full rules; `--help` prints the same list
from the code.

### Required

| Setting | Effect |
|---|---|
| `SQS_QUEUE_URL` | The SQS standard queue SNS delivers SES notifications to: `https://<host>/<12-digit account>/<name>`, not `.fifo`. |
| `DLQ_URL` | Its dead-letter queue: in the same account and region, and the source queue's redrive target. |
| `S3_LIFECYCLE_DAYS` | Days the bucket's lifecycle rule keeps an object (1 to 36,500). The bridge can't read the rule, so you declare it; start-up checks it against the queues ([Retention](#retention)). |
| `CONFIG_FILE` | Path of the mailbox map. |
| `LMTP_ADDR` | The LMTP server's `host:port`. Always TLS. |

### AWS and notifications

| Setting | Default | Effect |
|---|---|---|
| `AWS_REGION` | from the queue URLs | Needed only when the queue URLs don't name a region (a VPC endpoint, for example). Every region named must agree. |
| `S3_BUCKET` | any | Only accept notifications for this bucket. |
| `S3_KEY_PREFIX` | none | The SES S3 action's object key prefix. **Set it whenever the rule has a prefix**: SES notifications usually name the object without its prefix, so the bridge adds this one. |
| `SNS_TOPIC_ARN` | any | Only accept notifications from this topic. |

`S3_BUCKET` and `SNS_TOPIC_ARN` are defence in depth behind IAM and the queue policy. A notification that fails
one goes to the DLQ as `unsupported_notification`.

AWS credentials come from the SDK's default chain: environment variables, web identity (a projected Kubernetes
service-account token), ECS or EKS Pod Identity container credentials, or instance metadata. Start-up refuses
`credential_process` (including the IAM Roles Anywhere helper) and SSO or `aws login` sessions, and
`AWS_CA_BUNDLE`: put a private CA in `SSL_CERT_FILE` instead. `HTTPS_PROXY` works with CONNECT tunnels.

### Polling, limits and timing

| Setting | Default | Effect |
|---|---|---|
| `CONCURRENCY` | `1` | Messages processed at once (1 to 100). |
| `MAX_MESSAGES` | `CONCURRENCY`, at most 10 | Messages per `ReceiveMessage` call (1 to 10). |
| `MAX_MESSAGE_BYTES` | `50331648` (48 MiB) | Largest object delivered; a larger one goes to the DLQ as `too_large`. |
| `LRU_SIZE` | `10000` | Objects remembered in memory (100 to 10,000,000, and at least `CONCURRENCY` × `MAX_MESSAGES`). |
| `BACKOFF_CAP` | `15m` | Longest wait before retrying a temporary failure (1s to 12h). Part of the retry horizon ([Retention](#retention)). |
| `AWS_BACKOFF_CAP` | `1m` | Longest wait after a failed SQS receive (1s to 15m). |
| `LIVENESS_WINDOW` | `10m` | `/healthz` fails when no receive or visibility extension has succeeded for this long (1m to 24h, and more than `AWS_BACKOFF_CAP` + 20s). |
| `SHUTDOWN_TIMEOUT` | `25s` | Time to finish the message in flight after SIGTERM (1s to 1h). |
| `POST_DOT_TIMEOUT` | `20s` | Time to read the LMTP replies and record the results once a message is sent, even during shutdown (2s to 1h). |

### Policies

| Setting | Default | Values and effect |
|---|---|---|
| `COMPLETION_POLICY` | `delete` | `delete` removes a fully delivered object; `retain` tags it `seslmtp-state=delivered` and leaves it to the lifecycle rule. |
| `UNKNOWN_RECIPIENT_POLICY` | `deliver_known` | `deliver_known` delivers known recipients and sends the rest to the DLQ (`unknown_recipient`); `dlq` delivers nothing if any recipient is unknown; `drop` (discouraged) drops unknown recipients. |
| `VIRUS_VERDICT_POLICY` | `dlq` | SES virus verdict `FAIL`: `dlq`, `deliver` or `drop`. |
| `SPAM_VERDICT_POLICY` | `deliver` | SES spam verdict `FAIL`: `deliver` (let Sieve sort it) or `dlq`. |
| `QUOTA_POLICY` | `temporary` | A `5xx` over-quota reply: `temporary` (retry) or `permanent` (DLQ, `quota`). A `4xx` is always temporary. |
| `TRACE_HEADER` | `false` | Add `X-SES-Bridge-Id: <SES message ID>` to delivered messages. |

### Mailbox map

| Setting | Default | Effect |
|---|---|---|
| `SUBADDRESS_DELIMITER` | `+` | Delimiter characters, from ``!#$%&'*+-/=?^_`{\|}~``, or `none` to turn subaddressing off. |
| `PRESERVE_DETAIL` | `true` | Re-attach a recipient's detail to its target. |
| `LOCAL_PART_CASE_SENSITIVE` | `false` | Compare local parts exactly instead of ignoring ASCII case. |
| `DEDUPE` | `true` | Deliver once to recipients that resolve to the same address. |

### LMTP

| Setting | Default | Effect |
|---|---|---|
| `LMTP_TLS_MODE` | `tls` | `tls` (implicit TLS) or `starttls`. |
| `LMTP_TLS_CA_FILE` | system roots | PEM CA bundle that verifies the server. |
| `LMTP_TLS_SERVER_NAME` | the `LMTP_ADDR` host | Name (or IP address) verified in the server's certificate. |
| `LMTP_TLS_GROUPS` | `X25519MLKEM768` | Comma-separated: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Nothing else is accepted. |
| `LMTP_TLS_CERT_FILE`, `LMTP_TLS_KEY_FILE` | none | PEM client certificate and key, together or not at all. |
| `LMTP_HELO_NAME` | `localhost` | Domain sent in `LHLO`. |
| `LMTP_CONNECT_TIMEOUT` | `10s` | TCP connect and TLS handshake (1s to 1h). |
| `LMTP_COMMAND_TIMEOUT` | `30s` | Each command and its reply (1s to 1h). |
| `LMTP_DATA_TIMEOUT` | `60s` | Base time to send a message, plus its size over `LMTP_MIN_DATA_RATE` (1s to 1h). |
| `LMTP_MIN_DATA_RATE` | `65536` | Slowest send rate allowed, in bytes per second. |
| `LMTP_POST_DOT_TIMEOUT` | `10s` | Time for the replies after the message is sent; at most half of `POST_DOT_TIMEOUT`. |

### Endpoints and logging

| Setting | Default | Effect |
|---|---|---|
| `METRICS_ADDR` | `:9090` | Listen address for `/metrics`, `/healthz` and `/readyz`. |
| `DEBUG_PPROF` | off | A loopback address such as `127.0.0.1:6060` for CPU and runtime profiles. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |

Files (`CONFIG_FILE` and the TLS files) are read once at start-up, at most 1 MiB each.

## AWS setup

The examples use these names; replace them with yours. **Put every resource, the bucket included, in the region
whose SES endpoint receives the mail.** SES itself allows a bucket elsewhere, but the bridge uses one region for S3
and SQS, taken from the queue URLs, so it can't read a bucket in another region.

| Resource | Example |
|---|---|
| Account, region | `111122223333`, `us-east-1` |
| Bucket, prefix | `example-ses-inbound`, `inbound/` |
| SNS topic | `arn:aws:sns:us-east-1:111122223333:ses-inbound` |
| Source queue | `arn:aws:sqs:us-east-1:111122223333:ses-inbound` |
| DLQ | `arn:aws:sqs:us-east-1:111122223333:ses-inbound-dlq` |
| Receipt rule | rule set `default`, rule `bridge` |

### Domain

Verify the domain as an SES identity and point its MX record at `inbound-smtp.<region>.amazonaws.com`. See AWS's
[Setting up Amazon SES email receiving](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-setting-up.html).

### S3 bucket

- Block all public access. Default encryption with SSE-S3 is simplest. SSE-KMS with a customer managed key works
  too: the key policy must let `ses.amazonaws.com` use it (`kms:GenerateDataKey*` and `kms:Decrypt`, conditioned
  on the receipt rule as in the bucket policy below; see
  [AWS](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-permissions.html)), and the bridge needs
  `kms:Decrypt` ([IAM policy](#iam-policy-for-the-bridge)).
- **Don't use SES's own message encryption** (the S3 action's KMS key option). It encrypts on the client side, which
  the bridge doesn't support: such messages go to the DLQ as `encrypted_object_unsupported`.
- SES doesn't support buckets with an Object Lock default retention.
- Prefer an unversioned bucket. If it's versioned, add lifecycle expiry for noncurrent versions and delete markers
  too, because the bridge's deletes leave old versions behind.
- A **lifecycle rule** that expires objects under the prefix after `S3_LIFECYCLE_DAYS` days. It's the backstop for
  objects the bridge keeps (DLQ messages, conflicts), and it must outlast every retry and a redrive
  ([Retention](#retention)). With `COMPLETION_POLICY=retain` you can add a shorter rule filtered on the tag
  `seslmtp-state=delivered`.

Bucket policy, so SES can store messages ([AWS](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-permissions.html)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowSESPuts",
      "Effect": "Allow",
      "Principal": { "Service": "ses.amazonaws.com" },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::example-ses-inbound/inbound/*",
      "Condition": {
        "StringEquals": {
          "AWS:SourceAccount": "111122223333",
          "AWS:SourceArn": "arn:aws:ses:us-east-1:111122223333:receipt-rule-set/default:receipt-rule/bridge"
        }
      }
    }
  ]
}
```

### SQS queues

Create the DLQ first, then the source queue with a redrive policy that targets it:

| Attribute | Source queue | DLQ |
|---|---|---|
| Type | standard | standard |
| `MessageRetentionPeriod` | `1209600` (14 days) | `1209600` (14 days) |
| `VisibilityTimeout` | `300` (10 s to 12 h; the bridge extends it while it works) | any |
| `RedrivePolicy` | `{"deadLetterTargetArn":"<DLQ ARN>","maxReceiveCount":1000}` | none |

`maxReceiveCount` is how many attempts a temporarily failing message gets before SQS moves it to the DLQ. With
1000 attempts and the default 15-minute `BACKOFF_CAP`, a message keeps retrying for up to about 10 days (typically
about 5, because the backoff is randomised), which rides out a long LMTP outage. After that it waits in the DLQ for
a redrive. The retention checks ([Retention](#retention)) limit how far you can push it.

Queue policy on the source queue, so only the topic can send to it. It stands in for SNS signature checks, which the
bridge doesn't do ([AWS](https://docs.aws.amazon.com/sns/latest/dg/subscribe-sqs-queue-to-sns-topic.html)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "sns.amazonaws.com" },
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:us-east-1:111122223333:ses-inbound",
      "Condition": {
        "ArnEquals": { "aws:SourceArn": "arn:aws:sns:us-east-1:111122223333:ses-inbound" }
      }
    }
  ]
}
```

Use SSE-SQS encryption on the queues. With SSE-KMS, the key must be a customer managed key whose policy lets
`sns.amazonaws.com` use it (`kms:GenerateDataKey*` and `kms:Decrypt`), or SNS deliveries are silently lost; the
AWS managed `aws/sqs` key can't be granted to SNS. The bridge then also needs `kms:Decrypt` and
`kms:GenerateDataKey` on that key.

### SNS topic

Create a standard topic and subscribe the source queue (protocol `sqs`). Raw message delivery can be on or off:
the bridge detects either form. SES in the same account needs no topic policy; a topic in another account does. An encrypted
topic needs a customer managed key whose key policy lets `ses.amazonaws.com` use it (`kms:GenerateDataKey*`,
`kms:Decrypt`); the AWS managed `aws/sns` key can't be granted
([AWS](https://docs.aws.amazon.com/ses/latest/dg/receiving-email-permissions.html)). The
bridge deletes SNS subscription confirmations without following them, so for a topic in another account, confirm
the subscription before starting the bridge (`aws sns confirm-subscription` with the token from the message in the
queue).

### SES receipt rule

One rule with an S3 action that names the bucket, the prefix and the topic, followed by a Stop action. Enable
scanning if you want the verdict policies to have something to act on. With the AWS CLI:

```json
{
  "Name": "bridge",
  "Enabled": true,
  "ScanEnabled": true,
  "Recipients": ["alice@example.com", "postmaster@example.com", "abuse@example.com"],
  "Actions": [
    {
      "S3Action": {
        "BucketName": "example-ses-inbound",
        "ObjectKeyPrefix": "inbound/",
        "TopicArn": "arn:aws:sns:us-east-1:111122223333:ses-inbound"
      }
    },
    { "StopAction": { "Scope": "RuleSet" } }
  ]
}
```

```sh
aws ses describe-active-receipt-rule-set     # is a rule set already active in this region?
# If one is, add the rule to that set instead: only one rule set per region can be active, and activating
# another stops SES receiving for everything the old one handled.
aws ses create-receipt-rule-set --rule-set-name default
aws ses create-receipt-rule --rule-set-name default --rule file://rule.json
aws ses set-active-receipt-rule-set --rule-set-name default
```

When the rule is created, SES writes a test object named `AMAZON_SES_SETUP_NOTIFICATION` to the bucket. If it
also publishes a notification for it, the bridge sends that to the DLQ as `bad_notification` (whether it does is
one of the [go-live](#go-live-checklist) questions). Such a DLQ message is harmless: delete it, and the object.

Rules that matter:

- **One S3 action per bucket and prefix.** Each object must have exactly one recipient list. Two rules storing under
  the same prefix (for overlapping recipients) break that, and the bridge sends the second notification to the
  DLQ as `config_conflict`. The Stop action keeps later rules from storing the same message again. A second
  prefix needs its own topic, queues and bridge.
- **End the prefix with `/`** and set `S3_KEY_PREFIX` to exactly the same value.
- **List exact recipient addresses** rather than whole domains, so SES rejects unknown addresses during the SMTP
  session and they never reach the bridge.

### IAM policy for the bridge

Least privilege, for the `delete` completion policy. With `retain`, leave out `s3:DeleteObject` and the two `Deny`
statements.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SourceQueue",
      "Effect": "Allow",
      "Action": [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:ChangeMessageVisibility",
        "sqs:GetQueueAttributes"
      ],
      "Resource": "arn:aws:sqs:us-east-1:111122223333:ses-inbound"
    },
    {
      "Sid": "DeadLetterQueue",
      "Effect": "Allow",
      "Action": ["sqs:SendMessage", "sqs:GetQueueAttributes"],
      "Resource": "arn:aws:sqs:us-east-1:111122223333:ses-inbound-dlq"
    },
    {
      "Sid": "ListBucket",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-ses-inbound"
    },
    {
      "Sid": "Objects",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:GetObjectTagging", "s3:PutObjectTagging", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::example-ses-inbound/inbound/*"
    },
    {
      "Sid": "DenyDeleteWithoutETag",
      "Effect": "Deny",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::example-ses-inbound/inbound/*",
      "Condition": { "Null": { "s3:if-match": "true" } }
    },
    {
      "Sid": "DenyDeleteWithWildcardETag",
      "Effect": "Deny",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::example-ses-inbound/inbound/*",
      "Condition": { "StringEquals": { "s3:if-match": "*" } }
    }
  ]
}
```

- `s3:ListBucket` has no prefix condition on purpose: without it, S3 answers a missing object with `403` instead
  of `404`, and the bridge can't tell a lost object from a permission error.
- The two `Deny` statements make S3 refuse any delete that isn't conditional on the object's ETag, so the bridge
  can only delete the exact object it delivered.
- For SSE-KMS, add `kms:Decrypt` on the bucket's key, conditioned on `kms:ViaService` = `s3.<region>.amazonaws.com`.
- Prefer short-lived credentials (web identity, Pod Identity, an instance role). A static key works. The bridge
  reads environment credentials only at start-up, and podman reads `--env-file` only when it creates a container
  (`podman restart` keeps the old values). To rotate a key: create the new one, update the environment file,
  recreate the container (`podman rm -f ses-lmtp-bridge`, then the same `run` line; or restart a systemd unit that
  creates it), check it polls (`/healthz`), then delete the old key.

### Retention

The object must outlive every retry and one redrive cycle, so the queue retentions, `maxReceiveCount`,
`BACKOFF_CAP` and the lifecycle rule depend on each other. Start-up (and `--check-config`) reads both queues,
computes the retry horizon H (roughly `maxReceiveCount` × max(`BACKOFF_CAP`, visibility timeout)), logs it as
`queue retention checked` with `horizon` and `minimum_lifecycle` (in nanoseconds: 86400000000000 is one day),
and **refuses to start** if:

- the source queue has no redrive policy, or it doesn't target `DLQ_URL`;
- the visibility timeout is outside 10 s to 12 h;
- the source queue's retention is shorter than H;
- the DLQ's retention is less than H + 2 days;
- `S3_LIFECYCLE_DAYS` is less than the DLQ's retention + 2 days.

It warns (metric `seslmtp_retention_warning`) if `S3_LIFECYCLE_DAYS` is below source retention + DLQ retention +
H + 2 days, or if the DLQ's retention is below 14 days.

With the example above (14-day retention on both queues, `maxReceiveCount` 1000, visibility 5 min, default
`BACKOFF_CAP` 15 min), H is about 10.4 days and the recommended lifecycle is at least about 40.4 days, so 45 is a
good value. With `BACKOFF_CAP=5m`, H is about 3.5 days and the recommended minimum about 33.5 days. The design's
[§3.10](design.md#310-retention) has the exact rules.

## Running it

### Endpoints

| Path | Meaning |
|---|---|
| `/readyz` | `ok` once the process has started with a valid configuration. |
| `/healthz` | Liveness: `503` when no SQS receive or visibility extension has succeeded for `LIVENESS_WINDOW` (default 10 min), for example after persistent credential errors. Restart on failure. LMTP problems never fail it: mail waits safely in SQS and S3. |
| `/metrics` | Prometheus text format, every metric prefixed `seslmtp_`. |

Only `GET` and `HEAD` are served. Keep the port reachable only by the probes and the scraper: anyone who can reach
it can hold all 64 connections and fail the liveness probe. In Kubernetes:

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 9090 }
  periodSeconds: 30
  failureThreshold: 3
readinessProbe:
  httpGet: { path: /readyz, port: 9090 }
terminationGracePeriodSeconds: 60
securityContext:
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities: { drop: [ALL] }
  seccompProfile: { type: RuntimeDefault }
```

### Logs

JSON lines on standard error, one object per event, with `time`, `level` and `msg`. Logs never contain message
content, headers, addresses or LMTP reply text; they carry IDs, counts, codes and classes. The fields you'll use
most:

| Field | Meaning |
|---|---|
| `ses_message_id` | The SES message ID, which is also the object key after the prefix. The correlation ID. |
| `sqs_message_id` | The SQS message ID. |
| `reason` | A DLQ reason or an LMTP failure reason (below). |
| `index`, `recipients`, `failed_indices` | A recipient's position in the notification's list, and counts (`failed_indices` is a count in logs; the positions are in the DLQ attribute). Never addresses. |
| `stage`, `code`, `enhanced` | Where an LMTP transaction ended and the server's reply code. |
| `op`, `class` | The AWS operation and error class (`auth`, `throttle`, `network`, `tls_policy`, `clock_skew`, ...). |
| `redrive_by` | Logged when a redriven message arrives after its `bridge_redrive_by` deadline ([Dead-letter queue](#dead-letter-queue)). |

### Metrics

| Metric | Labels | Use |
|---|---|---|
| `seslmtp_messages_received_total` | | Messages received. |
| `seslmtp_messages_finished_total` | `outcome`: `completed`, `dead_lettered`, `retry`, `confirmation` | What happened to each. |
| `seslmtp_recipients_total` | `result`: `delivered`, `deduped`, `temp_failed`, `perm_failed`, `dropped_by_policy` | Per-recipient results. |
| `seslmtp_dlq_sends_total` | `reason` | Messages the bridge sent to the DLQ. |
| `seslmtp_lmtp_failures_total` | `stage`, `reason` | LMTP transactions that failed for every remaining recipient. |
| `seslmtp_lmtp_tls_groups_total` | `group` | Negotiated LMTP key exchange. |
| `seslmtp_aws_errors_total` | `op`, `class` | Failed S3 and SQS calls while handling messages. |
| `seslmtp_sqs_poll_errors_total` | `op`, `class` | Failed receives, visibility extensions and releases. |
| `seslmtp_objects_missing_total` | | **Possible data loss**: an object vanished without the bridge completing it. |
| `seslmtp_config_conflicts_total`, `seslmtp_hold_failed_total` | | Two recipient lists for one object ([Conflicts](#config_conflict)). |
| `seslmtp_unreadable_tags_total` | | Objects with a bridge tag the bridge can't read; they're never deleted. |
| `seslmtp_recording_failed_total` | | Deliveries that couldn't be recorded; a retry may duplicate them. |
| `seslmtp_redrive_deadline_passed_total` | | Redriven messages handled after their `bridge_redrive_by`. |
| `seslmtp_last_alive_timestamp_seconds`, `seslmtp_last_delivery_timestamp_seconds` | | Last successful receive or visibility extension (what `/healthz` checks), and last delivery. |
| `seslmtp_retention_warning` | `check` | 1 when a start-up retention check warned. |

Also histograms of message size, delivery duration, SQS message age and receive count, verdict counts, LRU
evictions, unvalidated bodies and build info.

Recommended alerts: DLQ depth above zero (`ApproximateNumberOfMessagesVisible` on the DLQ, from CloudWatch), the
source queue's oldest message age, any increase in `seslmtp_objects_missing_total` or
`seslmtp_config_conflicts_total`, `seslmtp_lmtp_failures_total{reason="tls_policy"}` or `{reason="tls_verify"}`,
and AWS `auth` or `tls_policy` errors.

### How a message is handled

For each message the bridge fetches the object, delivers it to every recipient in one LMTP transaction, and
records each recipient that was delivered in an S3 tag on the object (`seslmtp-v1`), so no retry or redrive
delivers to them again. Then:

- **Everyone delivered** (or dropped by policy): delete the object (or tag it, under `retain`) and delete the SQS
  message.
- **Any temporary failure** (a `4xx`, a timeout, an unreachable server): keep everything and retry after a backoff,
  until it succeeds or SQS moves the message to the DLQ after `maxReceiveCount` receives.
- **Otherwise, a permanent failure** (a `5xx`, an unknown recipient): send the message to the DLQ with the failed
  recipients' indices, delete it from the source queue and keep the object. A later redrive delivers only those.

A crash at any point can duplicate a delivery or a DLQ entry, never lose one.

### What failures look like

| Symptom | Likely cause | What to do |
|---|---|---|
| Exits at start-up naming a setting | Invalid or missing setting | Fix that setting; `--check-config` repeats the check. |
| Exits at start-up with a retention error | Queues, `maxReceiveCount` or `S3_LIFECYCLE_DAYS` don't fit ([Retention](#retention)) | Adjust the queue attributes or the declared lifecycle. |
| `AWS rejected the credentials or permissions`, then `/healthz` fails | Credentials or IAM | Fix the IAM policy, or the credentials and then recreate the container (a `podman restart` keeps the old environment). |
| `AWS rejected the request time; check the clock (NTP)` | Clock skew | Fix the host clock. |
| `AWS connection refused by the post-quantum TLS policy` | A proxy or endpoint without ML-KEM, or a TLS-intercepting proxy | Use a CONNECT proxy, or no proxy. |
| `LMTP transaction ended early`, `reason` `tls_policy` | The LMTP server can't negotiate ML-KEM | Upgrade OpenSSL to 3.5+, set `ssl_curve_list`. Mail waits in SQS. |
| Same, `reason` `tls_verify` | Certificate doesn't verify | Check `LMTP_TLS_CA_FILE` and `LMTP_TLS_SERVER_NAME`. |
| Same, `reason` `connection` | Server unreachable | Check the network path. Mail waits in SQS. |
| `message sent to the DLQ`, `reason` `unknown_recipient` | The map doesn't list a recipient SES accepted | Fix the map or the receipt rule, restart, redrive. |
| `reason` `rcpt_rejected` | The LMTP server has no such user | Create the user or fix the map, redrive. |
| `reason` `bad_notification` or `unsupported_notification` | A notification the bridge can't parse, or one for another bucket, prefix or topic | Check `S3_BUCKET`, `S3_KEY_PREFIX`, `SNS_TOPIC_ARN` and the rule. Please report any you can't explain. |
| `reason` `object_missing` | The object was deleted, or `S3_KEY_PREFIX` is wrong | Check the prefix; after a restart it can be a false alarm for mail already delivered (check the mailbox). |
| `reason` `encrypted_object_unsupported` | The S3 action uses SES message encryption | Turn it off; use bucket encryption. |
| `reason` `too_large` | Over `MAX_MESSAGE_BYTES` or the server's limit | Raise the limit if appropriate, redrive. |
| `reason` `config_conflict` | Two S3 actions stored one object | See [Conflicts](#config_conflict). |
| `reason` `bad_recipient` | A recipient address that isn't valid (a typo, an address literal, too long), or one whose target is too long once its detail is added | Nothing to fix for a typo; the other recipients were delivered. Delete the DLQ message. |
| `reason` `lmtp_rejected` | Any other permanent (`5xx`) LMTP reply | Check the LMTP server's own log for that time. |
| `reason` `smtputf8_unsupported` | A non-ASCII address, and the server doesn't advertise SMTPUTF8 | Enable SMTPUTF8 on the server, redrive. |
| `reason` `quota` | Mailbox full, with `QUOTA_POLICY=permanent` | Free space, redrive. |
| `reason` `virus` or `spam` | SES verdict `FAIL` under the `dlq` verdict policy | Inspect the object if you need to; redrive only if it's a false positive, after changing the policy. |
| `reason` `too_many_recipients` | More than 1,232 recipients, more than the progress tag can track | Can't be delivered by the bridge; handle the object by hand. |
| `reason` `tag_capacity` | The object already has too many S3 tags for the bridge's own | Remove foreign tags (S3 allows 10), redrive. |
| `reason` `bad_object` | An empty object | Check what wrote it; delete the DLQ message. |

The design's [§3.9](design.md#39-dead-letter-queue) has the full rules.

### Dead-letter queue

Messages reach the DLQ two ways:

- **From the bridge**, for permanent failures. These carry message attributes: `bridge_reason`,
  `bridge_ses_message_id`, `bridge_failed_indices` (recipient positions, never addresses) and `bridge_redrive_by`
  (RFC 3339, UTC).
- **From SQS**, after `maxReceiveCount` temporary failures. These carry no `bridge_*` attributes; look up the SES
  message ID in the logs.

The object is always kept. To recover, fix the cause, then redrive **before `bridge_redrive_by`** (after that the
lifecycle rule may delete the object before the retries finish), **always naming the source queue as the
destination**:

```sh
aws sqs start-message-move-task \
  --source-arn arn:aws:sqs:us-east-1:111122223333:ses-inbound-dlq \
  --destination-arn arn:aws:sqs:us-east-1:111122223333:ses-inbound
```

Without `--destination-arn`, the move fails with `CouldNotDetermineMessageSource` for messages the bridge sent,
because it sends them with `SendMessage`. A redrive is safe: the tags make sure nobody is delivered twice.

### config_conflict

`config_conflict` means one object was stored for two different recipient lists, almost always because two S3
actions write to the same bucket and prefix. The bridge delivers nothing more for it, tags it `seslmtp-hold=1` so
nothing deletes it, and sends the message to the DLQ. To release it:

1. Fix the SES rules so only one S3 action uses the prefix.
2. Wait until the first notification for that object (match `bridge_ses_message_id`) is in neither the source
   queue nor the DLQ.
3. Remove the `seslmtp-hold` and `seslmtp-v1` tags together, in one `PutObjectTagging` that keeps any other tags.
4. Redrive the conflicting notification.

### Shutdown

On SIGTERM (or SIGINT) the bridge stops receiving, finishes the message in flight within `SHUTDOWN_TIMEOUT`
(25 s), then exits 0. If the deadline arrives before the message is fully sent, it drops the LMTP connection so
nothing is committed, and the message is retried later. Once a message is sent, the bridge always reads the replies
and records the results, within `POST_DOT_TIMEOUT` (20 s). A second signal exits at once, which is no worse than a
crash.

Give it a grace period longer than `SHUTDOWN_TIMEOUT` + `POST_DOT_TIMEOUT` + 5 s: 60 s with the defaults
(Kubernetes' default of 30 s is too short; `podman stop` defaults to 10 s). Each restart counts towards the
receive count of messages it had received, so frequent restarts use up `maxReceiveCount` sooner.

## Go-live checklist

Some AWS behaviour can only be confirmed with real SES traffic. The first real deployment settles it; please report
the results in an issue (redacted, [Reporting problems](#reporting-problems)) even when everything works.

Before relying on the bridge for real mail:

- [ ] `--check-config` passes, and `queue retention checked` shows the expected `horizon` and
      `minimum_lifecycle`.
- [ ] **The setup notification**: after creating the receipt rule, report whether a `bad_notification` reached the
      DLQ for `AMAZON_SES_SETUP_NOTIFICATION` ([SES receipt rule](#ses-receipt-rule)).
- [ ] **An ordinary message** from an outside sender to a mapped address arrives in the mailbox, and the object is
      deleted (or tagged, under `retain`). Report the outcome, and whether `seslmtp_unvalidated_bodies_total` rose
      (whether SES objects carry a checksum). If it went to the DLQ as `encrypted_object_unsupported`, SES put
      `x-amz-*` metadata on an unencrypted object: report that urgently, it affects every message.
- [ ] **The object key**: report the stored key's shape (`inbound/<id>`, with no doubled `/`).
- [ ] **Headers**: report whether the stored message has SES's `X-SES-*` and `Authentication-Results` headers.
- [ ] **A message with an empty envelope sender** (`MAIL FROM:<>`), sent straight to
      `inbound-smtp.<region>.amazonaws.com`, for example with `swaks --from '<>'`. Check that the swaks transcript
      shows `MAIL FROM:<>`. Bounces and auto-replies use the null sender, and how SES writes it is undocumented:
      report whether it was delivered or went to the DLQ as `bad_notification`.
- [ ] **A message with several recipients**, one of them listed in the receipt rule but not in the map: the known
      ones arrive, the unknown one goes to the DLQ as `unknown_recipient`. Add it to the map, restart, redrive, and
      check that only the new recipient receives a copy.
- [ ] **A redrive's receive count.** Use a message the bridge itself sent to the DLQ (it has a `bridge_reason`
      attribute), ideally the only one there, such as the `unknown_recipient` above. With the bridge stopped,
      receive it twice from the DLQ (`aws sqs receive-message --queue-url <DLQ URL> --wait-time-seconds 20
      --visibility-timeout 0 --attribute-names ApproximateReceiveCount --message-attribute-names All`, run twice;
      check it's the same message), redrive it to the source queue, receive it once from there the same way, then
      start the bridge. Report the count: 1 means a redrive resets it, 3 means it carries over.
- [ ] Alerts are in place for DLQ depth and the metrics under [Metrics](#metrics).

If you can, also settle these (each is a design question; none blocks going live):

- [ ] **A prefix without `/`**: a temporary second rule (no bridge needed) storing under a prefix such as `test`
      for one address. Report the key SES writes (`test<id>` or `test/<id>`), then remove the rule.
- [ ] **An internationalised domain** (if you receive any): report whether recipients arrive as U-labels
      (`例え.example`) or A-labels (`xn--r8jz45g.example`), by the map entry that matched. Don't post the address.
- [ ] **A quoted local part** (`"alice"@example.com`): whether SES's rule accepts it, and whether it reaches the
      bridge as `unknown_recipient`.
- [ ] **Unusual characters**: whether SES accepts a `RCPT TO` with non-ASCII characters at all (SMTPUTF8), and
      whether a message with raw 8-bit header bytes reaches the bridge or goes to the DLQ as `bad_notification`.

Left for later, because they need long-running or contrived tests: whether SQS's 12-hour visibility limit restarts
with each receive, and S3's exact error shapes for deletes on versioned buckets.

## Compatibility before 1.0

Until 1.0.0 the interface can change: setting names and defaults, metric names and labels, log fields, DLQ
attributes and the S3 tag format. Changes follow these rules:

- A breaking change bumps the **minor** version (0.1.x to 0.2.0) and is listed under **BREAKING CHANGES** in the
  [changelog](../CHANGELOG.md). A minor bump can also be just a new feature, so read the notes. A patch release
  (0.1.1 to 0.1.2) doesn't break anything on purpose.
- If the S3 progress tag's format changes, it gets a new key (`seslmtp-v2`, say). A bridge that finds a tag
  version it doesn't know never deletes the object. Read the release notes before rolling back across such a
  change.
- Pin a release by digest (or at least `vX.Y.Z`), read the changelog before updating, and update deliberately.
  The `vX.Y` and `vX` tags move; don't follow them in production.

## Reporting problems

Open an issue at <https://github.com/bshaw/ses-lmtp-bridge/issues/new/choose> with the version or image digest,
what happened and what you expected, and the relevant log lines. **Redact first**: no message content, headers,
addresses, AWS account IDs, queue URLs, bucket names or credentials. The bridge's own logs and metrics hold none of
these by design, so they're usually safe to paste; your own notes may not be. Use `example.com` addresses and
`111122223333` as the account in anything you write.

Report security vulnerabilities privately, as [SECURITY.md](../SECURITY.md) describes, never in a public issue.
