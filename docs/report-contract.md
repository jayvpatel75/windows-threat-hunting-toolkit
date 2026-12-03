# Report contract v1.0

The hunting tools emit an object with `schema_version: "1.0"`, `source: "windows" | "aws"`, `events`, `findings`, and `limitations`.
Each event has a unique `id`, UTC `timestamp`, and local raw `data`. Windows events also carry `host` and `type`; AWS events carry `actor`.
Each finding has `id`, `rule_id`, `title`, `technique`, `severity`, `actor`, `evidence_ids`, `timestamp`, and `status: "needs_review"`.
Every evidence reference must resolve to an event in that same report. Stable finding IDs hash rule and evidence references.
Windows event references combine computer and event record ID. AWS references combine account and CloudTrail event ID.
Do not combine separate Windows log generations that reuse record IDs; duplicate references are rejected rather than silently merged.
The assistant namespaces references by input report index and maps them to fresh opaque aliases before inference.
