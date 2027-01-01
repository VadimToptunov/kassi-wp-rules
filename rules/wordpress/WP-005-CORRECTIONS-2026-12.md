# WP-005 — correction proposals

**Date**: 2026-12-14. Not applied to `WP-005.yml`. Proposal for independent review before
merge, per Round-3 directive requiring independent review and local verification before
submission.

## Source of corrections

`freelance-factory-audit/SECURITY-PIPELINE-BACKLOG.md §2` documents the
overgeneralizations. Those corrections, mapped to `WP-005.yml` fields:

## Proposed edits

### 1. `precision_notes` — strengthen the second-order SQLi note

Current: "Known misses: ... values stored in the database (second-order SQLi)."

Propose adding:
- `LIKE '%$v%'` with addslashes-only input: NOT covered by `esc_sql`/`prepare`; `%` and `_`
  are LIKE metacharacters that remain unescaped → pattern injection (CVE-2023-38511,
  CVE-2020-20604 type). The correct defender is `esc_like($v)` combined with
  `$wpdb->prepare`.
- **Multibyte charset edge case**: a plugin calling `mysql_set_charset('gbk')` (or similar
  multibyte charset that uses `\` as a byte prefix) can see addslashes' `\'` consumed by a
  multibyte prefix. Rule should flag `mysql_set_charset` with a non-utf8 charset in the
  code path and mark downstream string-context SQL as `charset_dependent` finding — not
  auto-suppress.
- Capability check presence ≠ safety: `admin_checks` presence should not auto-downgrade
  severity unless the check matches the function's effect level (`current_user_can('read')`
  on a function that writes is as unsafe as no check at all). Flagging should carry the
  `cap_effect_match` sub-status.

### 2. `source` — note `$_SERVER` already listed; emphasize `wp_remote_*` and option reads

`$_SERVER[HTTP_*]`, `$_SERVER[REQUEST_URI]`, `$_SERVER[QUERY_STRING]` are already in the
source list — good. Add a propagation note that:
- `wp_remote_get`, `wp_remote_post` responses carry attacker-influenced data (second-order).
- `get_option`, `get_transient`, `get_post_meta`, `get_user_meta` CAN be tainted if a
  previous request wrote to them without sanitization.

These are propagation considerations for `wp-taint-analyser` more than new sources in the
YAML, but the YAML's `precision_notes` should name them explicitly.

### 3. `sink` — split into sub-contexts

Current single `sink: wpdb_query_sql`. Propose adding sub-contexts (new YAML field
`sink_contexts`):

```yaml
sink_contexts:
  - name: unquoted_integer
    pattern: "WHERE $field = $v"              # bare interpolation into equality
    defender: [intval, absint, "(int)", "%d sprintf"]
  - name: like_pattern
    pattern: "LIKE '%$v%'"
    defender: [esc_like, "prepare + esc_like"]
  - name: order_by_identifier
    pattern: "ORDER BY $v"
    defender: [sanitize_sql_orderby, whitelist_map]
  - name: limit_offset
    pattern: "LIMIT $v, $m"
    defender: [intval, absint, "%d sprintf"]
  - name: in_list
    pattern: "IN ($v)"
    defender: [wp_parse_id_list, "%d sprintf join"]
  - name: regex_pattern
    pattern: "REGEXP $v"
    defender: [preg_quote, whitelist]
  - name: prepare_format_string_injection
    pattern: 'prepare("SELECT ... $v", $other)'
    defender: ["%s placeholder with literal format string"]
```

### 4. New sanitizer `esc_like` added to `sanitizers:`

Currently missing. Add `esc_like` to the list.

## What this proposal does NOT do

- Does not edit `WP-005.yml` itself. Await review.
- Does not change inspection code in `kassi-wp-security-linter`.
- Does not change `wp-taint-analyser` detection logic.
- Does not reclassify any existing finding in the ledger.

## Review pointers for independent reviewer

1. Check whether the YAML schema (`kassi-wp-security-linter/core/Rule.kt`) accepts the
   proposed `sink_contexts` field, or whether it needs a schema change first.
2. Check whether `esc_like` is already recognized by the linter (search core/kb for it).
3. Decide whether sub-contexts should be separate rule IDs (`WP-005a`, `WP-005b`, …) or
   sub-facets of WP-005.
4. For each proposed correction, cite at least one CVE-published fixed plugin before
   accepting.
