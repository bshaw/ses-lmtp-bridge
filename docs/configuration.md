<!-- Generated from internal/config by TestConfigurationDoc; don't edit. Regenerate with
     go test ./internal/config -run TestConfigurationDoc -update -->

# Configuration reference

Every setting is an environment variable, listed here in the order `--help` prints them. An empty variable
is the same as an unset one. Booleans are exactly `true` or `false`; durations are Go durations
(`30s`, `15m`, `12h`). Start-up reports every invalid setting at once, by name, never quoting a value. The
[usage guide](usage.md) explains how the settings fit together, and
[design §4](design.md#4-configuration-and-deployment-contract) has the full rules.

| Setting | Default | Effect |
|---|---|---|
| `SQS_QUEUE_URL` | **required** | URL of the SQS standard queue (not FIFO) SNS delivers SES notifications to: https://\<host\>/\<12-digit account\>/\<name\>. |
| `DLQ_URL` | **required** | URL of the queue's dead-letter queue, in the same account and region, also its redrive target. |
| `AWS_REGION` | — | AWS region. Derived from the queue URLs when unset; needed when they don't name one. |
| `S3_LIFECYCLE_DAYS` | **required** | Days the bucket's lifecycle rule keeps an object (1 to 36,500). Start-up checks it against the queues' retention. |
| `S3_BUCKET` | — | Only accept notifications for this bucket. |
| `S3_KEY_PREFIX` | — | The S3 action's object key prefix. Set it whenever the rule has one: a key the notification names without a prefix gets this one, and a notification stating another is rejected. |
| `SNS_TOPIC_ARN` | — | Only accept notifications from this SNS topic. |
| `CONCURRENCY` | `1` | Messages processed at once (1 to 100). |
| `MAX_MESSAGES` | — | Messages per ReceiveMessage call (1 to 10). Default: CONCURRENCY, at most 10. |
| `MAX_MESSAGE_BYTES` | `50331648` | Largest object delivered, in bytes (1 to 2^40); larger is too\_large. The default, 48 MiB, is SES's 40 MB limit plus headroom for the headers it adds. |
| `LRU_SIZE` | `10000` | Objects whose progress is remembered in memory: 100 to 10,000,000, and at least CONCURRENCY × MAX\_MESSAGES. |
| `BACKOFF_CAP` | `15m` | Longest backoff after a temporary failure (1s to 12h). |
| `AWS_BACKOFF_CAP` | `1m` | Longest backoff after an AWS error (1s to 15m). |
| `LIVENESS_WINDOW` | `10m` | /healthz fails when neither a ReceiveMessage call nor a visibility extension has succeeded for this long (1m to 24h, and longer than AWS\_BACKOFF\_CAP + 20s). |
| `SHUTDOWN_TIMEOUT` | `25s` | Time to finish the message in flight after SIGTERM (1s to 1h). |
| `POST_DOT_TIMEOUT` | `20s` | Time to read the LMTP replies after the final dot and record the results, even during shutdown (2s to 1h). |
| `COMPLETION_POLICY` | `delete` | delete removes a completed object (every recipient delivered or dropped by policy); retain tags it seslmtp-state=delivered and leaves it to the lifecycle rule. |
| `VIRUS_VERDICT_POLICY` | `dlq` | Virus verdict FAIL: dlq, deliver or drop. |
| `SPAM_VERDICT_POLICY` | `deliver` | Spam verdict FAIL: deliver or dlq. |
| `TRACE_HEADER` | `false` | Add X-SES-Bridge-Id: \<SES message ID\> to delivered messages. |
| `CONFIG_FILE` | **required** | Path of the YAML mailbox map. |
| `UNKNOWN_RECIPIENT_POLICY` | `deliver_known` | Recipients the map doesn't know: deliver\_known delivers the rest and sends these to the DLQ; dlq sends the whole message to the DLQ, delivering no one; drop (discouraged) drops them. |
| `SUBADDRESS_DELIMITER` | `+` | Subaddress delimiter characters, from !#$%&'\*+-/=?^\_\`{\|}\~, or none to turn subaddressing off. The LMTP server must cut at each too. |
| `PRESERVE_DETAIL` | `true` | Re-attach a recipient's subaddress detail to its target. |
| `LOCAL_PART_CASE_SENSITIVE` | `false` | Compare local parts exactly instead of ignoring ASCII case. |
| `DEDUPE` | `true` | Deliver once to recipients that resolve to the same RCPT TO address. |
| `LMTP_ADDR` | **required** | LMTP server host:port. Always TLS. |
| `LMTP_TLS_MODE` | `tls` | tls (implicit TLS) or starttls. |
| `LMTP_TLS_CA_FILE` | — | PEM CA bundle that verifies the LMTP server. Default: the system roots. |
| `LMTP_TLS_SERVER_NAME` | — | Name or IP address verified in the LMTP server's certificate. Default: the LMTP\_ADDR host. |
| `LMTP_TLS_GROUPS` | `X25519MLKEM768` | Comma-separated key exchanges: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Nothing else is accepted. |
| `LMTP_TLS_CERT_FILE` | — | PEM client certificate, with LMTP\_TLS\_KEY\_FILE. |
| `LMTP_TLS_KEY_FILE` | — | PEM client key, with LMTP\_TLS\_CERT\_FILE. |
| `LMTP_HELO_NAME` | `localhost` | Domain sent in LHLO. |
| `LMTP_CONNECT_TIMEOUT` | `10s` | LMTP TCP connect and TLS handshake timeout (1s to 1h). |
| `LMTP_COMMAND_TIMEOUT` | `30s` | Timeout for each LMTP command and its reply (1s to 1h). |
| `LMTP_DATA_TIMEOUT` | `60s` | Base timeout for sending a message, plus its size over LMTP\_MIN\_DATA\_RATE (1s to 1h). |
| `LMTP_MIN_DATA_RATE` | `65536` | Slowest send rate allowed, in bytes per second (1 to 2^40). |
| `LMTP_POST_DOT_TIMEOUT` | `10s` | Time to read the LMTP replies after the final dot. At most half of POST\_DOT\_TIMEOUT. |
| `QUOTA_POLICY` | `temporary` | A 5xx over-quota reply: temporary (retried) or permanent (DLQ, reason quota). A 4xx is always temporary. |
| `METRICS_ADDR` | `:9090` | Listen address for /metrics, /healthz and /readyz. |
| `DEBUG_PPROF` | — | Loopback address for pprof, such as 127.0.0.1:6060. Off when unset. |
| `LOG_LEVEL` | `info` | debug, info, warn or error. |
