# AI request tracing

Every TaraSec model call creates a fresh 32-character hexadecimal `request_id`
and attaches the sender's NetBird IPv4 address as `source_ip`. Retries and
separate model rounds get separate IDs. The IP identifies the requesting node;
the request ID identifies one call.

Flowise prediction requests carry `request_id`, `source_ip`, and the same value
as `chatId`, plus an `X-Request-ID` header. For the operations worker, those
trace fields are also encoded in a JSON object inside the `question` string.
The Flowise socket adapter forwards only `question` to the dispatcher, so this
preserves the trace through that hop without changing proxy-derived client IP
headers. The object contains `type`, `version`, `request_id`, `source_ip`, and
the original prompt as `question`, matching the dashboard recorder's object
decoder. The caller records Flowise's returned `chatId` and `chatMessageId`
when available. Gateway assessments pass the ID through the gateway API and
include it in the node's saved assessment envelope.

Direct OpenAI chat-completion requests carry the ID and IP in the supported
`metadata` JSON object and use `X-Client-Request-Id`. The worker records the
provider's `x-request-id` response header alongside the local ID.

The operations worker writes request IDs, source IPs, and provider correlation
IDs to its audit log. Its approval-model calls write the same trace fields to
the system journal. Prompts, bearer tokens, and model responses are not added to
these trace records.
