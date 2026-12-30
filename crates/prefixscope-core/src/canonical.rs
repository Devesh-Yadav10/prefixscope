use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Recursively sorts all JSON object keys in ascending lexicographical order.
/// Array element ordering and primitive values are preserved exactly.
#[must_use]
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, Value)> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            entries.sort_by_key(|(a, _)| *a);

            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), v);
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        _ => value.clone(),
    }
}

/// Serializes a JSON value in canonical form (all object keys sorted recursively, compact formatting).
#[must_use]
pub fn canonical_json_string(value: &Value) -> String {
    let canonical = canonicalize_value(value);
    serde_json::to_string(&canonical).unwrap_or_default()
}

/// Serializes a JSON value preserving its exact wire key order (requires `serde_json/preserve_order`).
#[must_use]
pub fn preserve_order_json_string(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Canonicalizes ONLY tool definitions (`tools` and legacy `functions`) inside an LLM request body,
/// strictly preserving `system`, `messages`, `contents`, `instructions`, `input`, and all other
/// payload fields byte-for-byte.
#[must_use]
pub fn canonicalize_tools_only(body: &Value) -> Value {
    let Value::Object(map) = body else {
        return body.clone();
    };

    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        if k == "tools" || k == "functions" {
            out.insert(k.clone(), canonicalize_value(v));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

/// Canonicalizes object keys inside `tools`/`functions` AND deterministically sorts the top-level
/// tool array by tool name (and canonical JSON tie-breaker), while preserving all non-tool fields
/// (including `system` and `messages`) byte-for-byte.
#[must_use]
pub fn canonicalize_tools_sorted(body: &Value) -> Value {
    let Value::Object(map) = body else {
        return body.clone();
    };

    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        if k == "tools" || k == "functions" {
            let canonical = canonicalize_value(v);
            let sorted = sort_tool_array(canonical);
            out.insert(k.clone(), sorted);
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn sort_tool_array(value: Value) -> Value {
    let Value::Array(mut items) = value else {
        return value;
    };

    // Recursively sort Gemini's nested `functionDeclarations` array inside tool wrappers first.
    for item in &mut items {
        if let Value::Object(obj) = item
            && let Some(decls) = obj.get("functionDeclarations").cloned()
        {
            obj.insert("functionDeclarations".to_string(), sort_tool_array(decls));
        }
    }

    // Preserve Anthropic `cache_control` breakpoint semantics when sorting tools:
    // - If only the final tool carries `cache_control`, migrate that marker onto the new final tool after sorting.
    // - If a non-final tool carries `cache_control` or multiple tools carry `cache_control`, skip array
    //   reordering (object keys inside each tool were already canonicalized safely).
    let cc_positions: Vec<usize> = items
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            item.as_object()
                .and_then(|obj| obj.get("cache_control"))
                .filter(|cc| !cc.is_null())
                .map(|_| idx)
        })
        .collect();

    let trailing_cache_control = match cc_positions.as_slice() {
        [] => None,
        [pos] if *pos == items.len().saturating_sub(1) => items[*pos]
            .as_object_mut()
            .and_then(|obj| obj.shift_remove("cache_control")),
        _ => {
            // Multiple or non-final `cache_control` markers: preserve array order so cache boundaries stay intact.
            return Value::Array(items);
        }
    };

    let mut keyed: Vec<(String, String, Value)> = items
        .into_iter()
        .map(|item| {
            let name = extract_tool_name(&item).unwrap_or_default();
            let tie = preserve_order_json_string(&item);
            (name, tie, item)
        })
        .collect();

    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut sorted_items: Vec<Value> = keyed.into_iter().map(|(_, _, v)| v).collect();

    if let Some(cc) = trailing_cache_control
        && let Some(last) = sorted_items.last_mut()
        && let Some(obj) = last.as_object_mut()
    {
        obj.insert("cache_control".to_string(), cc);
        *last = canonicalize_value(last);
    }

    Value::Array(sorted_items)
}

/// Extracts the logical tool name from Anthropic, OpenAI, or Gemini tool definitions.
#[must_use]
pub fn extract_tool_name(tool: &Value) -> Option<String> {
    if let Some(name) = tool.get("name").and_then(Value::as_str) {
        return Some(name.to_string());
    }
    if let Some(name) = tool
        .get("function")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
    {
        return Some(name.to_string());
    }
    None
}

/// Returns true iff `a` and `b` are semantically equivalent JSON values regardless of object key order.
#[must_use]
pub fn json_semantically_equal(a: &Value, b: &Value) -> bool {
    canonical_json_string(a) == canonical_json_string(b)
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_value_sorts_nested_keys_and_preserves_array_order() {
        let a: Value =
            serde_json::from_str(r#"{"z": 1, "a": {"d": true, "b": [3, 1, 2], "c": "hello"}}"#)
                .expect("valid json");
        let b: Value =
            serde_json::from_str(r#"{"a": {"c": "hello", "b": [3, 1, 2], "d": true}, "z": 1}"#)
                .expect("valid json");

        assert_ne!(
            preserve_order_json_string(&a),
            preserve_order_json_string(&b),
            "wire key order must be preserved by serde_json/preserve_order"
        );
        assert_eq!(canonical_json_string(&a), canonical_json_string(&b));
        assert!(json_semantically_equal(&a, &b));

        let canon_str = canonical_json_string(&a);
        assert_eq!(
            canon_str,
            r#"{"a":{"b":[3,1,2],"c":"hello","d":true},"z":1}"#
        );
    }

    #[test]
    fn canonicalize_tools_only_preserves_messages_and_system_byte_for_byte() {
        let req_a: Value = serde_json::from_str(
            r#"{
                "model": "claude-sonnet-4-5",
                "system": "Preserve   exact   spacing\nand emoji 🚀!",
                "tools": [
                    {
                        "description": "Search docs",
                        "name": "search",
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "limit": {"type": "integer"},
                                "query": {"type": "string"}
                            }
                        }
                    }
                ],
                "messages": [
                    {"content": "Do not reorder my keys", "role": "user"}
                ]
            }"#,
        )
        .expect("valid json");

        let req_b: Value = serde_json::from_str(
            r#"{
                "model": "claude-sonnet-4-5",
                "system": "Preserve   exact   spacing\nand emoji 🚀!",
                "tools": [
                    {
                        "name": "search",
                        "input_schema": {
                            "properties": {
                                "query": {"type": "string"},
                                "limit": {"type": "integer"}
                            },
                            "type": "object"
                        },
                        "description": "Search docs"
                    }
                ],
                "messages": [
                    {"content": "Do not reorder my keys", "role": "user"}
                ]
            }"#,
        )
        .expect("valid json");

        let canon_a = canonicalize_tools_only(&req_a);
        let canon_b = canonicalize_tools_only(&req_b);

        assert_eq!(
            preserve_order_json_string(&canon_a["tools"]),
            preserve_order_json_string(&canon_b["tools"])
        );
        // Message and system bytes must remain strictly identical, including key order inside messages.
        assert_eq!(
            preserve_order_json_string(&canon_a["messages"]),
            preserve_order_json_string(&req_a["messages"])
        );
        assert_eq!(
            preserve_order_json_string(&canon_a["system"]),
            preserve_order_json_string(&req_a["system"])
        );
        assert!(json_semantically_equal(&req_a, &canon_a));
        assert!(json_semantically_equal(&req_b, &canon_b));
    }

    #[test]
    fn canonicalize_tools_sorted_stabilizes_permuted_tool_array() {
        let req_a: Value = serde_json::from_str(
            r#"{"tools":[{"name":"zeta","x":1},{"name":"alpha","x":2}],"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .expect("valid json");
        let req_b: Value = serde_json::from_str(
            r#"{"tools":[{"x":2,"name":"alpha"},{"x":1,"name":"zeta"}],"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .expect("valid json");

        let stab_a = canonicalize_tools_sorted(&req_a);
        let stab_b = canonicalize_tools_sorted(&req_b);
        assert_eq!(
            preserve_order_json_string(&stab_a),
            preserve_order_json_string(&stab_b)
        );
        assert_eq!(
            preserve_order_json_string(&stab_a["messages"]),
            preserve_order_json_string(&req_a["messages"])
        );
    }
}
