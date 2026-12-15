//! `ContractFake` (M12, docs/design/m12-simulators.md §3.1, ADR 0016):
//! schema-valid JSON answers from an OpenAPI 3 document for one target,
//! the same bytes for the same request fingerprint.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value};

use crate::http::parse_url;

/// How deep `$ref`s and nested schemas are followed.
const MAX_DEPTH: usize = 16;

/// The most JSON values one answer may have; past it there is no answer.
const MAX_NODES: usize = 10_000;

/// The longest string an answer may have; a longer `minLength` gives no
/// answer.
const MAX_STRING: usize = 4096;

/// The most bytes one answer may have (strings, `const` and `enum` values
/// at their serialized size, keys and scalars); past it there is no answer.
/// Values are counted, not nodes alone: one `const` can be a megabyte.
const MAX_BYTES: usize = 1 << 20;

/// A parsed OpenAPI document for one target.
#[derive(Debug, Clone)]
pub struct Contract {
    doc: Value,
    /// The path prefix of `servers[0].url`, stripped from request paths.
    base: String,
}

/// A generated answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractAnswer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Choices drawn from BLAKE3's output stream: deterministic per seed. Also
/// the budget of one answer and the `$ref`s on the current path.
struct Draw<'a> {
    xof: blake3::OutputReader,
    nodes: usize,
    /// The bytes left of [`MAX_BYTES`].
    bytes: usize,
    /// The schema cannot be satisfied within the bounds: no answer.
    over: bool,
    path: Vec<String>,
    /// An array or repeated `$ref` can draw from a large enum many times.
    /// Filter it once per answer. The immutable schema's address is only
    /// a lookup key. Choices stay in document order.
    choices: BTreeMap<*const Value, Vec<usize>>,
    /// Each enclosing allOf can revisit a generated node. Bound the work
    /// even when the replacement has more children than the original.
    checks: usize,
    /// A single visit can hash or compare the entire merged value. Like
    /// visits, these bytes are shared by all checks, not by generation.
    check_bytes: usize,
    /// Membership only, never draw order. A repeated branch with a large
    /// enum should not scan the whole list for each item of an array.
    members: BTreeMap<*const Value, HashSet<&'a Value>>,
    /// An allOf that returned a non-object used just one branch. Keep
    /// that choice when checking a surrounding object merge.
    unmerged: BTreeMap<*const Value, &'a Value>,
}

impl Draw<'_> {
    fn next(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.xof.fill(&mut b);
        u64::from_le_bytes(b)
    }

    /// A number in `0..n` (`n` > 0).
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// Charges `n` bytes to the answer; past the budget there is no answer.
    fn charge(&mut self, n: usize) {
        match self.bytes.checked_sub(n) {
            Some(left) => self.bytes = left,
            None => self.over = true,
        }
    }

    /// Charge before inspecting data. Exhaustion rules out the whole
    /// answer, not just the current alternative of a oneOf or anyOf.
    fn inspect(&mut self, bytes: usize) -> bool {
        let Some(left) = self.check_bytes.checked_sub(bytes) else {
            self.over = true;
            return false;
        };
        self.check_bytes = left;
        true
    }

    /// Hashing and equality can descend through every child without
    /// visiting another schema. Count eight bytes per value plus the UTF-8
    /// bytes of strings and keys, without serializing or copying them.
    fn inspect_value(&mut self, value: &Value) -> bool {
        self.inspect(8)
            && match value {
                Value::String(s) => self.inspect(s.len()),
                Value::Array(items) => items.iter().all(|v| self.inspect_value(v)),
                Value::Object(props) => props
                    .iter()
                    .all(|(name, v)| self.inspect(name.len()) && self.inspect_value(v)),
                _ => true,
            }
    }

    /// Charges a literal value at its serialized size, then gives a copy,
    /// or Null past the budget (the copy is never made then).
    fn literal(&mut self, v: &Value) -> Value {
        // Serialized at most until the budget runs out: a contract is at
        // most 1 MiB, so this is bounded too.
        let n = match v {
            Value::String(s) => s.len() + 2,
            _ => serde_json::to_vec(v).map_or(usize::MAX, |b| b.len()),
        };
        self.charge(n);
        if self.over { Value::Null } else { v.clone() }
    }

    fn enumeration(&mut self, schema: &Value, values: &[Value]) -> Value {
        let constant = schema.get("const");
        // A const consumes no randomness. An enum consumes exactly one
        // draw, even when only one value qualifies.
        let bits = if constant.is_some() { 0 } else { self.next() };
        let choices = self
            .choices
            .entry(std::ptr::from_ref(schema))
            .or_insert_with(|| {
                values
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| constant.is_none_or(|c| c == *v) && fits_literal(schema, v))
                    .map(|(i, _)| i)
                    .collect()
            });
        if choices.is_empty() {
            self.over = true;
            return Value::Null;
        }
        let i = choices[(bits % choices.len() as u64) as usize];
        self.literal(constant.unwrap_or(&values[i]))
    }

    /// Whether `schema` is a `$ref` already being generated (recursion).
    fn on_path(&self, schema: &Value) -> bool {
        schema
            .get("$ref")
            .and_then(Value::as_str)
            .is_some_and(|r| self.path.iter().any(|p| p == r))
    }
}

/// An integer in `lo..=hi` (`lo <= hi`), without overflow.
fn int_between(draw: &mut Draw, lo: i64, hi: i64) -> i64 {
    let span = (i128::from(hi) - i128::from(lo) + 1) as u128;
    let off = u128::from(draw.next()) % span;
    i64::try_from(i128::from(lo) + off as i128).unwrap_or(lo)
}

impl Contract {
    /// Parses an OpenAPI 3.0 or 3.1 document in JSON.
    pub fn parse(bytes: &[u8]) -> Result<Contract, String> {
        let doc: Value =
            serde_json::from_slice(bytes).map_err(|e| format!("contract is not JSON: {e}"))?;
        let version = doc.get("openapi").and_then(Value::as_str).unwrap_or("");
        if !version.starts_with("3.") {
            return Err("contract must be an OpenAPI 3 document (\"openapi\": \"3.x\")".into());
        }
        if !doc.get("paths").is_some_and(Value::is_object) {
            return Err("contract has no paths".into());
        }
        let base = doc
            .pointer("/servers/0/url")
            .and_then(Value::as_str)
            .map(|u| match u.split_once("://") {
                Some((_, rest)) => rest.find('/').map_or("", |i| &rest[i..]).to_owned(),
                None => u.to_owned(),
            })
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned();
        Ok(Contract { doc, base })
    }

    /// The document's `info.title`, if any.
    pub fn title(&self) -> Option<&str> {
        self.doc.pointer("/info/title").and_then(Value::as_str)
    }

    /// The answer for a request, or `None` when no operation matches or
    /// the generator cannot satisfy its JSON response schema. `seed`
    /// identifies the request (target and fingerprint).
    pub fn answer(&self, method: &str, url: &str, seed: &[u8]) -> Option<ContractAnswer> {
        let t = parse_url(url).ok()?;
        // The base ends at a segment boundary: `/v1charges` keeps its `/v1`.
        let path = match t.path.strip_prefix(&self.base) {
            Some("") => "/",
            Some(rest) if rest.starts_with('/') => rest,
            _ => &t.path,
        };
        let item = self.path_item(path)?;
        let op = item.get(method.to_ascii_lowercase())?;
        let (status, schema) = response_schema(op)?;
        let mut h = blake3::Hasher::new();
        h.update(b"kronik.contract.v1\0");
        h.update(seed);
        let mut draw = Draw {
            xof: h.finalize_xof(),
            nodes: MAX_NODES,
            bytes: MAX_BYTES,
            over: false,
            path: Vec::new(),
            choices: BTreeMap::new(),
            checks: MAX_NODES * MAX_DEPTH,
            check_bytes: MAX_BYTES * MAX_DEPTH,
            members: BTreeMap::new(),
            unmerged: BTreeMap::new(),
        };
        let value = self.generate(schema, &mut draw, 0);
        if draw.over {
            return None;
        }
        Some(ContractAnswer {
            status,
            body: serde_json::to_vec(&value).ok()?,
        })
    }

    /// The path item whose template matches `path`: most literal segments
    /// first, then the smallest template.
    fn path_item(&self, path: &str) -> Option<&Value> {
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let paths = self.doc.get("paths")?.as_object()?;
        let mut best: Option<(usize, &str, &Value)> = None;
        for (template, item) in paths {
            let tsegs: Vec<&str> = template.trim_start_matches('/').split('/').collect();
            if tsegs.len() != segs.len() {
                continue;
            }
            let mut literals = 0;
            let fits = tsegs.iter().zip(&segs).all(|(t, s)| {
                if t.starts_with('{') && t.ends_with('}') {
                    !s.is_empty()
                } else {
                    literals += 1;
                    t == s
                }
            });
            if !fits {
                continue;
            }
            let better = match best {
                None => true,
                Some((l, tmpl, _)) => literals > l || (literals == l && template.as_str() < tmpl),
            };
            if better {
                best = Some((literals, template, item));
            }
        }
        best.map(|(_, _, item)| item)
    }

    /// Follow up to `MAX_DEPTH - depth` local `$ref`s. Even with no hops,
    /// the generator needs an object or `true`. During a merge check,
    /// charge each pointer before looking it up.
    fn resolve<'a>(
        &'a self,
        schema: &'a Value,
        depth: usize,
        mut inspect: impl FnMut(usize) -> bool,
    ) -> Option<&'a Value> {
        let mut s = schema;
        let mut hops = depth..MAX_DEPTH;
        while let Some(r) = s.get("$ref").and_then(Value::as_str) {
            hops.next()?;
            if !inspect(r.len()) {
                return None;
            }
            s = r.strip_prefix('#').and_then(|p| self.doc.pointer(p))?;
        }
        // A schema is an object, or `true` (any value). `false` allows no
        // value, and `null` or a string is no schema at all.
        matches!(s, Value::Object(_) | Value::Bool(true)).then_some(s)
    }

    fn generate<'a>(&'a self, schema: &'a Value, draw: &mut Draw<'a>, depth: usize) -> Value {
        // Past a bound the schema gets no answer rather than an invalid one.
        if depth >= MAX_DEPTH || draw.nodes == 0 {
            draw.over = true;
        }
        if draw.over {
            return Value::Null;
        }
        draw.nodes -= 1;
        let Some(resolved) = self.resolve(schema, depth, |_| true) else {
            draw.over = true;
            return Value::Null;
        };
        if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
            draw.path.push(r.to_owned());
            let v = self.generate_resolved(resolved, draw, depth);
            draw.path.pop();
            return v;
        }
        self.generate_resolved(resolved, draw, depth)
    }

    fn generate_resolved<'a>(
        &'a self,
        schema: &'a Value,
        draw: &mut Draw<'a>,
        depth: usize,
    ) -> Value {
        // An empty `enum`, `oneOf` or `anyOf` allows no value, whatever the
        // schema's other keywords say (#1692).
        if ["enum", "oneOf", "anyOf"].into_iter().any(|k| {
            schema
                .get(k)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
        }) {
            draw.over = true;
            return Value::Null;
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            return draw.enumeration(schema, values);
        }
        if let Some(c) = schema.get("const") {
            if !fits_literal(schema, c) {
                draw.over = true;
                return Value::Null;
            }
            return draw.literal(c);
        }
        for key in ["oneOf", "anyOf"] {
            if let Some(first) = schema
                .get(key)
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                return self.generate(first, draw, depth + 1);
            }
        }
        if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
            let mut out = Map::new();
            for part in all {
                match self.generate(part, draw, depth + 1) {
                    Value::Object(m) => out.extend(m),
                    other if out.is_empty() => {
                        draw.unmerged.insert(std::ptr::from_ref(schema), part);
                        return other;
                    }
                    _ => {}
                }
            }
            // Fill the siblings after the branches so a required name
            // keeps the value a branch supplied. Check the final object
            // against both the branches and the sibling properties.
            let merged = self.fill_object(schema, draw, depth, out);
            if draw.over || !self.fits_children(schema, &merged, draw, depth) {
                draw.over = true;
                return Value::Null;
            }
            return merged;
        }
        let ty = match schema.get("type") {
            Some(Value::String(t)) => t.as_str(),
            // 3.1 type lists: the first non-null type.
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .find(|t| *t != "null")
                .unwrap_or("null"),
            _ if schema.get("properties").is_some() => "object",
            _ if schema.get("items").is_some() => "array",
            _ => "object",
        };
        match ty {
            "object" => self.fill_object(schema, draw, depth, Map::new()),
            "array" => {
                let min = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0);
                let max = schema
                    .get("maxItems")
                    .and_then(Value::as_u64)
                    .unwrap_or(u64::MAX);
                // Missing `items` allows any value; explicit `null` does not.
                let items = schema.get("items").unwrap_or(&Value::Bool(true));
                if min > max {
                    draw.over = true;
                    return Value::Null;
                }
                // One item when the schema allows it, unless it recurses.
                let n = if min > 0 || draw.on_path(items) {
                    min
                } else {
                    max.min(1)
                };
                let mut out = Vec::new();
                for _ in 0..n {
                    if draw.over {
                        break;
                    }
                    out.push(self.generate(items, draw, depth + 1));
                }
                Value::Array(out)
            }
            "string" => {
                let s = string(schema, draw);
                draw.charge(s.len() + 2);
                Value::String(s)
            }
            "integer" => {
                let (Ok(min), Ok(max)) = (
                    bound(schema, "minimum", Value::as_i64),
                    bound(schema, "maximum", Value::as_i64),
                ) else {
                    draw.over = true;
                    return Value::Null;
                };
                let (lo, hi) = match (min, max) {
                    (Some(lo), Some(hi)) => (lo, hi),
                    (Some(lo), None) => (lo, lo.saturating_add(1000)),
                    (None, Some(hi)) if hi >= 0 => (0, hi),
                    (None, Some(hi)) => (hi.saturating_sub(1000), hi),
                    (None, None) => (0, 1000),
                };
                if lo > hi {
                    draw.over = true;
                    return Value::Null;
                }
                draw.charge(20);
                Value::from(int_between(draw, lo, hi))
            }
            "number" => {
                let (Ok(min), Ok(max)) = (
                    bound(schema, "minimum", Value::as_f64),
                    bound(schema, "maximum", Value::as_f64),
                ) else {
                    draw.over = true;
                    return Value::Null;
                };
                let (lo, hi) = match (min, max) {
                    (Some(lo), Some(hi)) => (lo, hi),
                    (Some(lo), None) => (lo, lo + 1000.0),
                    (None, Some(hi)) if hi >= 0.0 => (0.0, hi),
                    (None, Some(hi)) => (hi - 1000.0, hi),
                    (None, None) => (0.0, 1000.0),
                };
                if !lo.is_finite() || !hi.is_finite() || lo > hi {
                    draw.over = true;
                    return Value::Null;
                }
                draw.charge(24);
                let frac = draw.below(1_000_001) as f64 / 1_000_000.0;
                let x = lo + (hi - lo) * frac;
                // A span past f64 (-1e308 to 1e308) has no answer, not null.
                if !x.is_finite() {
                    draw.over = true;
                    return Value::Null;
                }
                // lo + (hi - lo) can round one step past hi.
                Value::from(x.clamp(lo, hi))
            }
            "boolean" => Value::Bool(draw.below(2) == 1),
            _ => Value::Null,
        }
    }

    /// Fill an ordinary object or the result of merging allOf branches.
    fn fill_object<'a>(
        &'a self,
        schema: &'a Value,
        draw: &mut Draw<'a>,
        depth: usize,
        mut out: Map<String, Value>,
    ) -> Value {
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            // serde_json's map is ordered by key: name order.
            for (name, sub) in props {
                if draw.over {
                    return Value::Null;
                }
                // An optional property that recurses is left out.
                if draw.on_path(sub) && !required.contains(&name.as_str()) {
                    continue;
                }
                // Keep a compatible branch value without drawing again.
                // A branch that only required the name may have supplied {}.
                if let Some(value) = out.get(name)
                    && self.fits_branch(sub, value, draw, depth + 1)
                {
                    continue;
                }
                draw.charge(name.len() + 4);
                out.insert(name.clone(), self.generate(sub, draw, depth + 1));
            }
        }
        // A missing required name without a schema gets an empty object.
        // Charge new siblings to the draw, keeping the original accounting
        // inside branches so a merge without siblings gets the same answer.
        let merged = schema.get("allOf").is_some_and(Value::is_array);
        for name in required {
            if draw.over {
                return Value::Null;
            }
            if !out.contains_key(name) {
                let value = if merged {
                    draw.charge(name.len() + 4);
                    self.generate(&Value::Bool(true), draw, depth + 1)
                } else {
                    Value::Object(Map::new())
                };
                out.insert(name.to_owned(), value);
            }
        }
        Value::Object(out)
    }

    /// Check a merged value against one branch, including constraints on
    /// children that may have been replaced along with their parent.
    fn fits_branch<'a>(
        &'a self,
        schema: &'a Value,
        value: &Value,
        draw: &mut Draw<'a>,
        depth: usize,
    ) -> bool {
        if draw.checks == 0 {
            draw.over = true;
        }
        if draw.over || depth >= MAX_DEPTH {
            return false;
        }
        draw.checks -= 1;
        let Some(schema) = self.resolve(schema, depth, |n| draw.inspect(n)) else {
            return false;
        };
        // A type list can be long, and length and format checks scan the string.
        if let Some(types) = schema.get("type").and_then(Value::as_array)
            && !draw.inspect(types.len())
        {
            return false;
        }
        if let Some(s) = value.as_str()
            && !draw.inspect(s.len())
        {
            return false;
        }
        if !fits_literal(schema, value) {
            return false;
        }
        if let Some(c) = schema.get("const")
            && (!draw.inspect_value(value) || c != value)
        {
            return false;
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            if !draw.inspect_value(value) {
                return false;
            }
            // The schema's values are hashed once, the candidate on every probe.
            let key = std::ptr::from_ref(schema);
            if !draw.members.contains_key(&key) && !values.iter().all(|v| draw.inspect_value(v)) {
                return false;
            }
            let members = draw
                .members
                .entry(key)
                .or_insert_with(|| values.iter().collect());
            if !members.contains(value) {
                return false;
            }
        }
        // A non-object can also be a replacement for a nested object.
        // Only skip branches if generation itself stopped at a non-object.
        if !value.is_object()
            && let Some(&part) = draw.unmerged.get(&std::ptr::from_ref(schema))
        {
            return self.fits_branch(part, value, draw, depth + 1);
        }
        self.fits_children(schema, value, draw, depth)
    }

    fn fits_children<'a>(
        &'a self,
        schema: &'a Value,
        value: &Value,
        draw: &mut Draw<'a>,
        depth: usize,
    ) -> bool {
        'choices: for key in ["oneOf", "anyOf"] {
            let Some(parts) = schema.get(key).and_then(Value::as_array) else {
                continue;
            };
            for part in parts {
                if self.fits_branch(part, value, draw, depth + 1) {
                    continue 'choices;
                }
                if draw.over {
                    return false;
                }
            }
            return false;
        }
        if let Some(parts) = schema.get("allOf").and_then(Value::as_array) {
            let accepted = parts
                .iter()
                .all(|part| self.fits_branch(part, value, draw, depth + 1));
            if !accepted || !value.is_object() {
                return accepted;
            }
        }
        if let Some(object) = value.as_object() {
            if let Some(required) = schema.get("required").and_then(Value::as_array)
                && (!draw.inspect(required.len())
                    || required
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|name| !draw.inspect(name.len()) || !object.contains_key(name)))
            {
                return false;
            }
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                return props.iter().all(|(name, sub)| {
                    draw.inspect(name.len() + 1)
                        && object
                            .get(name)
                            .is_none_or(|v| self.fits_branch(sub, v, draw, depth + 1))
                });
            }
        }
        if let Some(items) = value.as_array() {
            return within(
                schema,
                "minItems",
                "maxItems",
                items.len() as u64,
                Value::as_u64,
            ) && schema.get("items").is_none_or(|sub| {
                items
                    .iter()
                    .all(|v| self.fits_branch(sub, v, draw, depth + 1))
            });
        }
        true
    }
}

/// A literal already has a type. Apply bounds of that type even without
/// an explicit `type`, and allow any member of a 3.1 type list.
fn fits_literal(schema: &Value, value: &Value) -> bool {
    let fits = |ty: &str| match ty {
        "integer" => value
            .as_i64()
            .is_some_and(|n| within(schema, "minimum", "maximum", n, Value::as_i64)),
        "number" => {
            number_key(value).is_some_and(|n| within(schema, "minimum", "maximum", n, number_key))
        }
        "string" => value.as_str().is_some_and(|s| {
            within(
                schema,
                "minLength",
                "maxLength",
                s.chars().count() as u64,
                Value::as_u64,
            ) && fits_format(schema.get("format").and_then(Value::as_str), s)
        }),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    };
    match schema.get("type") {
        Some(Value::String(t)) => fits(t),
        // Even a list with duplicate entries must scan the string only once.
        Some(Value::Array(types)) if value.is_string() => {
            types.iter().any(|t| t == "string") && fits("string")
        }
        Some(Value::Array(types)) => types.iter().filter_map(Value::as_str).any(fits),
        _ if value.is_string() => fits("string"),
        _ if value.is_number() => fits("number"),
        _ => true,
    }
}

/// Adjacent integer literals above 2^53 can round to the same f64.
/// Break ties with the exact integer. A float that ties an integer
/// already has an integral value, so the cast loses no fraction.
fn number_key(value: &Value) -> Option<(f64, i128)> {
    let number = value.as_number()?;
    let f = number.as_f64()?;
    Some((f, number.as_i128().unwrap_or(f as i128)))
}

fn within<T: PartialOrd>(
    schema: &Value,
    min: &str,
    max: &str,
    n: T,
    read: fn(&Value) -> Option<T>,
) -> bool {
    bound(schema, min, read).is_ok_and(|lo| lo.is_none_or(|lo| lo <= n))
        && bound(schema, max, read).is_ok_and(|hi| hi.is_none_or(|hi| n <= hi))
}

fn fits_format(format: Option<&str>, s: &str) -> bool {
    match format {
        Some("uuid") => {
            s.len() == 36
                && s.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        }
        Some("date") => {
            s.len() == 10
                && time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]"))
                    .is_ok()
        }
        Some("date-time") => {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).is_ok()
        }
        Some("email") => s.split_once('@').is_some_and(|(local, domain)| {
            local.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            }) && domain.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        }),
        Some("uri" | "url") => {
            // A parser can repair invalid escapes or missing slashes.
            let invalid = std::cell::Cell::new(false);
            url::Url::options()
                .syntax_violation_callback(Some(&|violation| {
                    if violation != url::SyntaxViolation::EmbeddedCredentials {
                        invalid.set(true);
                    }
                }))
                .parse(s)
                .is_ok()
                && !invalid.get()
        }
        _ => true,
    }
}

/// `schema[key]` as `read` gives it: `Ok(None)` when absent, `Err` when
/// present but not a bound the draw can honor (`1.5` or 2^63 for an
/// integer), which gives no answer rather than an unbounded one (#1492).
fn bound<T>(schema: &Value, key: &str, read: fn(&Value) -> Option<T>) -> Result<Option<T>, ()> {
    schema.get(key).map(|b| read(b).ok_or(())).transpose()
}

/// The lowest 2xx response with a JSON schema, else `default` / `2XX`.
fn response_schema(op: &Value) -> Option<(u16, &Value)> {
    let responses = op.get("responses")?.as_object()?;
    fn schema(r: &Value) -> Option<&Value> {
        let content = r.get("content")?.as_object()?;
        content
            .iter()
            .find(|(t, _)| t.starts_with("application/json") || t.ends_with("+json"))
            .and_then(|(_, m)| m.get("schema"))
    }
    let mut codes: Vec<(u16, &Value)> = responses
        .iter()
        .filter_map(|(code, r)| {
            let n: u16 = code.parse().ok()?;
            (200..300).contains(&n).then_some((n, r))
        })
        .collect();
    codes.sort_by_key(|(n, _)| *n);
    for (n, r) in codes {
        if let Some(s) = schema(r) {
            return Some((n, s));
        }
    }
    ["2XX", "default"]
        .iter()
        .find_map(|k| responses.get(*k).and_then(schema))
        .map(|s| (200, s))
}

fn string(schema: &Value, draw: &mut Draw) -> String {
    let hex = |draw: &mut Draw, n: usize| -> String {
        (0..n)
            .map(|_| char::from_digit(draw.below(16) as u32, 16).unwrap_or('0'))
            .collect()
    };
    let format = schema.get("format").and_then(Value::as_str);
    let s = match format {
        Some("date-time") => format!(
            "2026-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            1 + draw.below(12),
            1 + draw.below(28),
            draw.below(24),
            draw.below(60),
            draw.below(60)
        ),
        Some("date") => format!("2026-{:02}-{:02}", 1 + draw.below(12), 1 + draw.below(28)),
        Some("uuid") => {
            let h = hex(draw, 32);
            format!(
                "{}-{}-4{}-a{}-{}",
                &h[..8],
                &h[8..12],
                &h[13..16],
                &h[17..20],
                &h[20..]
            )
        }
        Some("email") => format!("user{}@example.com", draw.below(10_000)),
        Some("uri" | "url") => format!("https://example.com/{}", hex(draw, 8)),
        _ => format!("s{}", hex(draw, 8)),
    };
    let formatted = matches!(
        format,
        Some("date-time" | "date" | "uuid" | "email" | "uri" | "url")
    );
    let min = schema.get("minLength").and_then(Value::as_u64).unwrap_or(0);
    let max = schema
        .get("maxLength")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let len = s.len() as u64; // ASCII
    // Padding or cutting would break the format; past MAX_STRING is too big.
    if min > max || min > MAX_STRING as u64 || (formatted && (len < min || len > max)) {
        draw.over = true;
        return String::new();
    }
    let mut s = s;
    if len < min {
        s.extend(std::iter::repeat_n('x', (min - len) as usize));
    }
    if len > max {
        s.truncate(max as usize);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r##"{
      "openapi": "3.0.3",
      "info": {"title": "Payments", "version": "1"},
      "servers": [{"url": "https://payments.internal/v1"}],
      "paths": {
        "/charges/{id}": {"get": {"responses": {
          "404": {"description": "missing"},
          "200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Charge"}}}}
        }}},
        "/charges/search": {"get": {"responses": {
          "200": {"content": {"application/json": {"schema": {
            "type": "array", "minItems": 2, "maxItems": 3,
            "items": {"$ref": "#/components/schemas/Charge"}}}}}
        }}},
        "/refunds": {"post": {"responses": {
          "201": {"content": {"application/json": {"schema": {"allOf": [
            {"type": "object", "required": ["id"], "properties": {"id": {"type": "string", "format": "uuid"}}},
            {"type": "object", "properties": {"ok": {"type": "boolean"}}}
          ]}}}}
        }}}
      },
      "components": {"schemas": {
        "Charge": {"type": "object", "required": ["id", "amount", "status"], "properties": {
          "id": {"type": "string", "minLength": 4, "maxLength": 12},
          "amount": {"type": "integer", "minimum": 1, "maximum": 100000},
          "fee": {"type": "number", "minimum": 0, "maximum": 3.5},
          "status": {"type": "string", "enum": ["pending", "succeeded", "failed"]},
          "created": {"type": "string", "format": "date-time"},
          "email": {"type": "string", "format": "email"},
          "tags": {"type": "array", "items": {"type": "string"}},
          "meta": {"oneOf": [{"type": "object", "properties": {"k": {"type": "string"}}}, {"type": "string"}]}
        }}
      }}
    }"##;

    /// An independent validator for the keywords the generator covers.
    fn valid(doc: &Value, schema: &Value, v: &Value) -> Result<(), String> {
        let schema = match schema.get("$ref").and_then(Value::as_str) {
            Some(r) => doc.pointer(&r[1..]).ok_or("dangling ref")?,
            None => schema,
        };
        if schema.get("const").is_some_and(|c| c != v) {
            return Err(format!("{v} differs from const"));
        }
        if let Some(e) = schema.get("enum").and_then(Value::as_array)
            && !e.contains(v)
        {
            return Err(format!("{v} not in enum"));
        }
        if let Some(one) = schema.get("oneOf").and_then(Value::as_array) {
            return one
                .iter()
                .any(|s| valid(doc, s, v).is_ok())
                .then_some(())
                .ok_or(format!("{v} matches no oneOf branch"));
        }
        if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
            all.iter().try_for_each(|s| valid(doc, s, v))?;
        }
        if let Some(types) = schema.get("type").and_then(Value::as_array) {
            let mut branch = schema.clone();
            for ty in types.iter().filter(|t| t.is_string()) {
                branch["type"] = ty.clone();
                if valid(doc, &branch, v).is_ok() {
                    return Ok(());
                }
            }
            return Err(format!("{v} matches no type"));
        }
        let ty = schema.get("type").and_then(Value::as_str).or(match v {
            Value::Object(_) => Some("object"),
            Value::String(_) => Some("string"),
            Value::Number(_) => Some("number"),
            _ => None,
        });
        match ty {
            Some("object") => {
                let o = v.as_object().ok_or(format!("{v} is not an object"))?;
                for r in schema
                    .get("required")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let r = r.as_str().unwrap_or("");
                    o.get(r).ok_or(format!("missing {r}"))?;
                }
                if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                    for (k, sub) in props {
                        if let Some(x) = o.get(k) {
                            valid(doc, sub, x)?;
                        }
                    }
                }
                Ok(())
            }
            Some("array") => {
                let a = v.as_array().ok_or(format!("{v} is not an array"))?;
                let min = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize;
                let max = schema
                    .get("maxItems")
                    .and_then(Value::as_u64)
                    .map_or(usize::MAX, |m| m as usize);
                if a.len() < min || a.len() > max {
                    return Err(format!("{} items", a.len()));
                }
                let items = schema.get("items").cloned().unwrap_or(Value::Null);
                a.iter().try_for_each(|x| valid(doc, &items, x))
            }
            Some("string") => {
                let s = v.as_str().ok_or(format!("{v} is not a string"))?;
                let n = s.chars().count() as u64;
                if schema
                    .get("minLength")
                    .is_some_and(|m| m.as_u64().is_none_or(|m| n < m))
                    || schema
                        .get("maxLength")
                        .is_some_and(|m| m.as_u64().is_none_or(|m| n > m))
                {
                    return Err(format!("{s:?} has the wrong length"));
                }
                match schema.get("format").and_then(Value::as_str) {
                    Some("uuid")
                        if !s.split('-').map(str::len).eq([8, 4, 4, 4, 12])
                            || !s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()) =>
                    {
                        Err(format!("{s} is not a uuid"))
                    }
                    Some("date" | "date-time") => {
                        let timestamp = if schema["format"] == "date" {
                            format!("{s}T00:00:00Z")
                        } else {
                            s.to_owned()
                        };
                        time::OffsetDateTime::parse(
                            &timestamp,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                    }
                    Some("email")
                        if s.matches('@').count() != 1
                            || s.starts_with('@')
                            || s.ends_with('@')
                            || s.contains("..")
                            || s.contains(char::is_whitespace) =>
                    {
                        Err(format!("{s} is not an email"))
                    }
                    Some("uri" | "url")
                        if url::Url::parse(s).is_err() || s.contains(char::is_whitespace) =>
                    {
                        Err(format!("{s} is not a URI"))
                    }
                    _ => Ok(()),
                }
            }
            Some("integer") => {
                let n = v.as_i64().ok_or(format!("{v} is not an integer"))?;
                let lo = schema
                    .get("minimum")
                    .map_or(Some(i64::MIN), Value::as_i64)
                    .ok_or("invalid integer minimum")?;
                let hi = schema
                    .get("maximum")
                    .map_or(Some(i64::MAX), Value::as_i64)
                    .ok_or("invalid integer maximum")?;
                (lo..=hi)
                    .contains(&n)
                    .then_some(())
                    .ok_or(format!("{n} out of range"))
            }
            Some("number") => {
                let n = v.as_f64().ok_or(format!("{v} is not a number"))?;
                for key in ["minimum", "maximum"] {
                    let Some(limit) = schema.get(key) else {
                        continue;
                    };
                    let bound = limit.as_f64().ok_or("invalid number bound")?;
                    let order = if n == bound {
                        let exact = |x: &Value| x.as_number().and_then(serde_json::Number::as_i128);
                        exact(v)
                            .unwrap_or(n as i128)
                            .cmp(&exact(limit).unwrap_or(bound as i128))
                    } else {
                        n.total_cmp(&bound)
                    };
                    if (key == "minimum" && order.is_lt()) || (key == "maximum" && order.is_gt()) {
                        return Err(format!("{v} violates {key} {limit}"));
                    }
                }
                Ok(())
            }
            Some("boolean") => v
                .is_boolean()
                .then_some(())
                .ok_or(format!("{v} is not a bool")),
            Some("null") if !v.is_null() => Err(format!("{v} is not null")),
            _ => Ok(()),
        }
    }

    #[test]
    fn answers_are_schema_valid_and_deterministic() {
        let c = Contract::parse(DOC.as_bytes()).unwrap();
        let doc: Value = serde_json::from_str(DOC).unwrap();
        assert_eq!(c.title(), Some("Payments"));
        let charge = doc.pointer("/components/schemas/Charge").unwrap();
        let search = doc
            .pointer("/paths/~1charges~1search/get/responses/200/content/application~1json/schema")
            .unwrap();
        let refund = doc
            .pointer("/paths/~1refunds/post/responses/201/content/application~1json/schema")
            .unwrap();
        for i in 0..300u32 {
            let seed = i.to_le_bytes();
            let a = c
                .answer(
                    "GET",
                    &format!("https://payments.internal/v1/charges/ch_{i}"),
                    &seed,
                )
                .unwrap();
            assert_eq!(a.status, 200);
            let v: Value = serde_json::from_slice(&a.body).unwrap();
            valid(&doc, charge, &v).unwrap_or_else(|e| panic!("{e}: {v}"));
            // The same request (seed) gives the same bytes.
            let again = c
                .answer(
                    "GET",
                    &format!("https://payments.internal/v1/charges/ch_{i}"),
                    &seed,
                )
                .unwrap();
            assert_eq!(a, again);
            let s = c
                .answer("GET", "https://payments.internal/v1/charges/search", &seed)
                .unwrap();
            let v: Value = serde_json::from_slice(&s.body).unwrap();
            valid(&doc, search, &v).unwrap_or_else(|e| panic!("{e}: {v}"));
            let r = c
                .answer("POST", "https://payments.internal/v1/refunds", &seed)
                .unwrap();
            assert_eq!(r.status, 201);
            let v: Value = serde_json::from_slice(&r.body).unwrap();
            valid(&doc, refund, &v).unwrap_or_else(|e| panic!("{e}: {v}"));
        }
        // The disjoint allOf branches keep their original draws and bytes.
        let refund = c
            .answer("POST", "https://payments.internal/v1/refunds", b"seed")
            .unwrap();
        assert_eq!(
            refund.body,
            br#"{"id":"f46ef262-ae30-4df2-a478-20a6602dadbe","ok":true}"#
        );
        // Different requests differ.
        let a = c
            .answer("GET", "https://payments.internal/v1/charges/a", b"1")
            .unwrap();
        let b = c
            .answer("GET", "https://payments.internal/v1/charges/a", b"2")
            .unwrap();
        assert_ne!(a.body, b.body);
    }

    #[test]
    fn matching_and_parse_errors() {
        let c = Contract::parse(DOC.as_bytes()).unwrap();
        // The literal template wins over {id}.
        let s = c
            .answer("GET", "https://payments.internal/v1/charges/search", b"x")
            .unwrap();
        assert!(serde_json::from_slice::<Value>(&s.body).unwrap().is_array());
        assert!(
            c.answer("DELETE", "https://payments.internal/v1/charges/a", b"x")
                .is_none()
        );
        assert!(
            c.answer("GET", "https://payments.internal/v1/other", b"x")
                .is_none()
        );
        // The server base (/v1) is stripped at a segment boundary only: a
        // path that merely continues it is not an operation (#1330).
        for (method, url) in [
            ("GET", "https://payments.internal/v1charges/search"),
            ("GET", "https://payments.internal/v1charges/ch_1"),
            ("POST", "https://payments.internal/v1refunds"),
        ] {
            assert!(c.answer(method, url, b"x").is_none(), "{method} {url}");
        }
        let a = c
            .answer("GET", "https://payments.internal/v1/charges/ch_1", b"x")
            .unwrap();
        assert_eq!(a.status, 200);
        assert!(Contract::parse(b"{}").is_err());
        assert!(Contract::parse(br#"{"openapi": "2.0", "paths": {}}"#).is_err());
        assert!(Contract::parse(b"not json").is_err());
    }

    /// The answer for `GET /x` whose schema is `components.schemas.N`.
    fn fake(n: Value) -> Option<Value> {
        fake_seeded(n, b"seed")
    }

    fn fake_seeded(n: Value, seed: &[u8]) -> Option<Value> {
        fake_among(serde_json::json!({"N": n}), seed)
    }

    /// The answer for `GET /x` whose schema is `N` of `schemas`, the
    /// document's `components.schemas`.
    fn fake_among(schemas: Value, seed: &[u8]) -> Option<Value> {
        contract_among(schemas)
            .answer("GET", "https://h/x", seed)
            .map(|a| serde_json::from_slice(&a.body).unwrap())
    }

    fn contract_among(schemas: Value) -> Contract {
        let doc = serde_json::json!({
            "openapi": "3.0.3",
            "paths": {"/x": {"get": {"responses": {"200": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/N"}}}}}}}},
            "components": {"schemas": schemas},
        });
        Contract::parse(&serde_json::to_vec(&doc).unwrap()).unwrap()
    }

    /// #1492: a `minimum` or `maximum` the generator cannot honor gives no
    /// answer, never a value outside it or `null` for a number.
    #[test]
    fn bounds_the_generator_cannot_honor_give_no_answer() {
        for n in [
            // Integer bounds that are not an i64: 2^63, float tokens, a string.
            serde_json::json!({"type": "integer", "minimum": 9_223_372_036_854_775_808u64}),
            serde_json::json!({"type": "integer", "maximum": 9_223_372_036_854_775_808u64}),
            serde_json::json!({"type": "integer", "minimum": 1.5}),
            serde_json::json!({"type": "integer", "minimum": 1.0, "maximum": 5}),
            serde_json::json!({"type": "integer", "maximum": "5"}),
            // Number bounds that are not numbers.
            serde_json::json!({"type": "number", "minimum": "5"}),
            // Finite bounds whose span is not.
            serde_json::json!({"type": "number", "minimum": -1e308, "maximum": 1e308}),
        ] {
            assert_eq!(fake(n.clone()), None, "{n}");
        }
        // Bounds the generator handles still bound the answer, with the same
        // bytes as before.
        let v =
            fake(serde_json::json!({"type": "integer", "minimum": 1, "maximum": 100000})).unwrap();
        assert!((1..=100_000).contains(&v.as_i64().unwrap()), "{v}");
        let v = fake(serde_json::json!({"type": "number", "minimum": -1e307, "maximum": 1e307}))
            .unwrap();
        assert!(v.as_f64().unwrap().abs() <= 1e307, "{v}");
    }

    /// #1492: the top of a number's range is the maximum, even where
    /// `minimum + (maximum - minimum)` rounds past it (2^53 + 4 here).
    #[test]
    fn a_number_answer_does_not_round_past_its_maximum() {
        let n = serde_json::json!({"type": "number", "minimum": -1, "maximum": 9_007_199_254_740_994u64});
        // This seed draws the top of the range (frac 1).
        let v = fake_seeded(n, b"top1591445").unwrap();
        assert_eq!(v.as_f64(), Some(9_007_199_254_740_994.0), "{v}");
    }

    /// M4: recursion and breadth are bounded; an unsatisfiable schema gets
    /// no answer, never an invalid one or a panic.
    #[test]
    fn generation_is_bounded() {
        let me = serde_json::json!({"$ref": "#/components/schemas/N"});
        // Required self-references cannot end: no answer.
        let required = serde_json::json!({"type": "object", "required": ["a", "b"],
            "properties": {"a": me, "b": me}});
        assert_eq!(fake(required), None);
        // One reaches depth 16, rather than ending in `{}` at 15 (#1691).
        let one = serde_json::json!({"type": "object", "required": ["a"], "properties": {"a": me}});
        assert_eq!(fake(one), None);
        // Optional ones are left out.
        let optional = fake(serde_json::json!({"type": "object", "properties": {
            "child": me, "kids": {"type": "array", "items": me}, "v": {"type": "integer"}}}))
        .unwrap();
        let keys: Vec<&String> = optional.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["kids", "v"], "{optional}");
        assert_eq!(optional["kids"], serde_json::json!([]));
        // Too many values, a too long string: no answer.
        assert_eq!(
            fake(serde_json::json!({"type": "array", "minItems": 1_000_000})),
            None
        );
        assert_eq!(
            fake(serde_json::json!({"type": "string", "minLength": 5000})),
            None
        );
        // N12-1: values are counted in bytes, not only nodes: a 10 KiB const
        // a thousand times (10 MB) gets no answer, and so do strings that
        // add up past the budget; within it the answer stays.
        let big = "x".repeat(10 << 10);
        assert_eq!(
            fake(serde_json::json!({"type": "array", "minItems": 1000,
                "items": {"const": big}})),
            None
        );
        assert_eq!(
            fake(serde_json::json!({"type": "array", "minItems": 1000,
                "items": {"enum": [{"a": big}]}})),
            None
        );
        assert_eq!(
            fake(serde_json::json!({"type": "array", "minItems": 1000,
                "items": {"type": "string", "minLength": 2000}})),
            None
        );
        let ok = fake(serde_json::json!({"type": "array", "minItems": 50,
            "items": {"const": big}}))
        .unwrap();
        assert_eq!(ok.as_array().unwrap().len(), 50);
        // The full i64 range does not overflow.
        let v = fake(serde_json::json!({"type": "integer",
            "minimum": i64::MIN, "maximum": i64::MAX}))
        .unwrap();
        assert!(v.is_i64(), "{v}");
    }

    /// L2: keywords the first generator got wrong.
    #[test]
    fn keyword_edges() {
        let v = fake(serde_json::json!({"type": "integer", "maximum": -1})).unwrap();
        assert!(v.as_i64().unwrap() <= -1, "{v}");
        let v = fake(serde_json::json!({"type": "number", "maximum": -1.5})).unwrap();
        assert!(v.as_f64().unwrap() <= -1.5, "{v}");
        let v = fake(serde_json::json!({"type": "array", "minItems": 20,
            "items": {"type": "integer"}}))
        .unwrap();
        assert_eq!(v.as_array().unwrap().len(), 20);
        let v = fake(
            serde_json::json!({"type": "object", "required": ["id", "extra"],
            "properties": {"id": {"type": "string"}}}),
        )
        .unwrap();
        assert!(v.get("extra").is_some() && v["id"].is_string(), "{v}");
        // A format that does not fit the length: no answer rather than a cut.
        assert_eq!(
            fake(serde_json::json!({"type": "string", "format": "date-time", "maxLength": 10})),
            None
        );
        assert_eq!(
            fake(serde_json::json!({"type": "integer", "minimum": 5, "maximum": 1})),
            None
        );
    }

    /// #1778: the object keywords alongside allOf apply to the merged object.
    #[test]
    fn all_of_fills_sibling_properties_and_required_names() {
        use serde_json::json;

        let schema = json!({
            "allOf": [{"type": "object", "properties": {"a": {"type": "string", "enum": ["ok"]}}}],
            "required": ["b"],
            "properties": {"b": {"type": "integer", "minimum": 1, "maximum": 1}}
        });
        let answer = fake(schema.clone()).unwrap();
        assert_eq!(answer, json!({"a": "ok", "b": 1}));
        valid(&Value::Null, &schema, &answer).unwrap();
        assert!(valid(&Value::Null, &schema, &json!({"a": "ok"})).is_err());
        assert!(valid(&Value::Null, &schema, &json!({"a": "ok", "b": 2})).is_err());

        // A required name alone keeps an existing value or gets an empty object.
        assert_eq!(
            fake(json!({
                "allOf": [{"properties": {"id": {"const": 7}}}],
                "required": ["id", "extra"]
            })),
            Some(json!({"id": 7, "extra": {}}))
        );
        // A branch can require a name whose schema only the sibling supplies.
        // Keep the other field's compatible value instead of drawing a new one.
        assert_eq!(
            fake(json!({
                "allOf": [{"required": ["fee"], "properties": {"id": {"const": 7}}}],
                "properties": {"fee": {"const": 1}, "id": {"type": "integer"}}
            })),
            Some(json!({"fee": 1, "id": 7}))
        );
        // Optional siblings follow the same recursion rule as ordinary properties.
        let schemas = json!({
            "N": {
                "allOf": [{"$ref": "#/components/schemas/Base"}],
                "properties": {
                    "child": {"$ref": "#/components/schemas/N"},
                    "label": {"const": "new"}
                }
            },
            "Base": {"properties": {"id": {"const": 7}}}
        });
        assert_eq!(
            fake_among(schemas, b"seed"),
            Some(json!({"id": 7, "label": "new"}))
        );
    }

    #[test]
    fn all_of_cannot_drop_an_unsatisfiable_sibling() {
        use serde_json::json;

        for sub in [
            json!({"$ref": "#/components/schemas/N"}),
            json!({"type": "integer", "minimum": 2, "maximum": 1}),
            json!({"type": "array", "minItems": MAX_NODES}),
            json!(false),
        ] {
            assert_eq!(
                fake(json!({
                    "allOf": [{"type": "object"}],
                    "required": ["b"],
                    "properties": {"b": sub}
                })),
                None,
                "{sub}"
            );
        }
    }

    #[test]
    fn only_new_siblings_spend_more_of_the_generation_budget() {
        use serde_json::json;

        // Two nodes per item still fit. A third for a new sibling does not.
        let count = MAX_NODES / 3 + 1;
        let array =
            |items: Value| fake(json!({"type": "array", "minItems": count, "items": items}));
        let branch = json!({"required": ["id"]});
        let answer = array(json!({"allOf": [branch]})).unwrap();
        assert_eq!(answer.as_array().unwrap().len(), count);
        assert_eq!(
            array(json!({"allOf": [branch], "required": ["extra"]})),
            None
        );
    }

    /// #1777: a later branch can replace a value the first one generated.
    #[test]
    fn an_all_of_merge_must_satisfy_every_object_branch() {
        use serde_json::json;

        let five = json!({"type": "object", "properties": {
            "n": {"type": "integer", "minimum": 5, "maximum": 5}
        }});
        let range = json!({"type": "object", "properties": {
            "n": {"type": "integer", "minimum": 0, "maximum": 10}
        }});
        // This seed draws 9 for the second branch. Reversing the branches
        // leaves 5, which both accept.
        assert_eq!(fake(json!({"allOf": [five, range]})), None);
        let compatible = json!({"allOf": [range, five]});
        let answer = fake(compatible.clone()).unwrap();
        assert_eq!(answer, json!({"n": 5}));
        valid(&Value::Null, &compatible, &answer).unwrap();
        // Only the final value matters. A third branch can restore it.
        assert_eq!(fake(json!({"allOf": [five, range, five]})), Some(answer));

        // The second branch generates {} for name without a type.
        assert_eq!(
            fake(json!({"allOf": [
                {"type": "object", "properties": {"name": {"type": "string"}}},
                {"type": "object", "properties": {"name": {"minLength": 1}}}
            ]})),
            None
        );

        // Only object branches merge. Scalar generation still takes the first.
        let scalar = json!({"allOf": [
            {"type": "integer", "minimum": 10}, {"type": "integer", "maximum": 5}
        ]});
        assert_eq!(fake(scalar.clone()), Some(json!(301)));
        assert_eq!(
            fake(json!({"allOf": [
                {"properties": {"n": scalar}}, {"properties": {"ok": {"const": true}}}
            ]})),
            Some(json!({"n": 301, "ok": true}))
        );
    }

    #[test]
    fn all_of_checks_replaced_properties_through_refs_and_nested_schemas() {
        use serde_json::json;

        for (constraint, replacement) in [
            (json!({"const": "ok"}), json!("other")),
            (json!({"enum": ["one", "two"]}), json!("three")),
            (json!({"type": "string", "format": "date"}), json!("today")),
            (json!({"type": "array", "minItems": 1}), json!([])),
            (
                json!({"type": "array", "items": {"type": "integer"}}),
                json!(["x"]),
            ),
            (json!({"type": "object", "required": ["id"]}), json!({})),
            (json!({"allOf": [{}, {"type": "object"}]}), json!(false)),
            (
                json!({"allOf": [{"properties": {"id": {"const": 1}}}]}),
                json!({"id": 2}),
            ),
            (json!({"allOf": [{}], "required": ["id"]}), json!({})),
            (
                json!({"allOf": [{}], "properties": {"id": {"const": 1}}}),
                json!({"id": 2}),
            ),
            (
                json!({"anyOf": [{"type": "string"}, {"type": "null"}]}),
                json!(false),
            ),
        ] {
            let schemas = json!({
                "N": {"allOf": [
                    {"$ref": "#/components/schemas/First"},
                    {"properties": {"value": {"const": replacement}}}
                ]},
                "First": {"properties": {"value": constraint}}
            });
            assert_eq!(fake_among(schemas, b"seed"), None, "{constraint}");
        }
    }

    #[test]
    fn checking_a_merge_does_not_spend_the_generation_budget_twice() {
        use serde_json::json;

        // Five generated nodes per item. The second branch replaces the
        // first choice, but either of its choices belongs to the first enum.
        let count = (MAX_NODES - 1) / 5;
        let schema = json!({"type": "array", "minItems": count, "items": {"allOf": [
            {"properties": {"n": {"enum": [1, 2, 3]}}},
            {"properties": {"n": {"enum": [2, 3]}}}
        ]}});
        let answer = fake(schema).unwrap();
        let items = answer.as_array().unwrap();
        assert_eq!(items.len(), count);
        assert!(items.iter().all(|item| item["n"] == 2 || item["n"] == 3));
    }

    /// #1872: every enum probe would hash the whole merged object, even
    /// though generation only visits the first alternative at each level.
    #[test]
    #[allow(clippy::disallowed_methods)] // Only the test measures wall time.
    fn checking_a_large_merge_stops_well_before_a_second() {
        use serde_json::json;
        use std::time::{Duration, Instant};

        let refs = vec![json!({"$ref": "#/components/schemas/Y"}); 1600];
        let enums = vec![json!({"enum": [0]}); 100];
        let contract = contract_among(json!({
            "N": {"allOf": [
                {"properties": {"v": {"type": "array", "minItems": 255,
                    "items": {"type": "string", "minLength": 4096}}}},
                {"anyOf": refs}
            ]},
            "Y": {"anyOf": enums}
        }));
        let start = Instant::now();
        assert!(contract.answer("GET", "https://h/x", b"seed").is_none());
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    }

    /// Running out of bytes is not a mismatch that a later alternative
    /// can repair. Within the budget, that same alternative still works.
    #[test]
    fn merge_check_bytes_are_shared_across_alternatives() {
        use serde_json::json;

        // Each candidate has 128 KiB of text, even though it has half
        // that many characters. 129 probes exceed the 16 MiB budget.
        let text = "é".repeat(64 << 10);
        for (constraint, replacement) in [
            (json!({"enum": [0]}), json!({"nested": [text]})),
            (
                json!({"const": [format!("{text}a")]}),
                json!([format!("{text}b")]),
            ),
            (json!({"type": "string", "maxLength": 1}), json!(text)),
        ] {
            let answer = |count| {
                let mut parts = vec![json!({"$ref": "#/components/schemas/X"}); count];
                parts.push(json!(true));
                fake_among(
                    json!({
                        "N": {"allOf": [
                            {"properties": {"v": {"oneOf": parts}}},
                            {"properties": {"v": {"const": replacement}}}
                        ]},
                        "X": constraint
                    }),
                    b"seed",
                )
            };
            assert!(answer(2).is_some_and(|v| v["v"] == replacement));
            assert!(answer(129).is_none());
        }
    }

    /// #1776: a literal must satisfy the other keywords too. Check the
    /// validator separately, including values that belong to the enum.
    #[test]
    fn a_literal_outside_the_schema_gives_no_answer() {
        use serde_json::json;

        for (schema, bad) in [
            (json!({"type": "integer"}), json!("x")),
            (json!({"type": "integer", "minimum": 10}), json!(1)),
            (json!({"type": "integer", "minimum": 1.5}), json!(1)),
            (
                json!({"type": "integer", "maximum": 9_007_199_254_740_992u64}),
                json!(9_007_199_254_740_993u64),
            ),
            (
                json!({"type": "number", "maximum": 9_007_199_254_740_992u64}),
                json!(9_007_199_254_740_993u64),
            ),
            (
                json!({"minimum": 9_007_199_254_740_993u64}),
                json!(9_007_199_254_740_992u64),
            ),
            (json!({"type": "number", "maximum": 0.5}), json!(0.6)),
            (json!({"type": "string", "minLength": 10}), json!("hi")),
            (json!({"type": "string", "maxLength": 1}), json!("ab")),
            (
                json!({"type": "string", "format": "uuid"}),
                json!("not-a-uuid"),
            ),
            (
                json!({"type": "string", "format": "date"}),
                json!("2025-02-29"),
            ),
            (
                json!({"type": "string", "format": "date-time"}),
                json!("2026-01-01T25:00:00Z"),
            ),
            (
                json!({"type": "string", "format": "email"}),
                json!("no-domain@"),
            ),
            (
                json!({"type": "string", "format": "uri"}),
                json!("relative/path"),
            ),
            (json!({"type": "boolean"}), json!(1)),
            (json!({"type": "null"}), json!(false)),
            (json!({"type": "array"}), json!({})),
            (json!({"type": "object"}), json!([])),
            (json!({"minimum": 1}), json!(0)),
            (json!({"maxLength": 0}), json!("x")),
        ] {
            for (key, literal) in [("const", bad.clone()), ("enum", json!([bad]))] {
                let mut schema = schema.clone();
                schema[key] = literal;
                assert_eq!(fake(schema.clone()), None, "{schema}");
                assert!(valid(&Value::Null, &schema, &bad).is_err(), "{schema}");
            }
        }
        assert_eq!(fake(json!({"const": "a", "enum": ["b"]})), None);
        assert_eq!(
            fake(json!({"type": "integer", "minimum": 10, "enum": [1, 2, 3]})),
            None
        );
        assert_eq!(
            fake(json!({"type": "object", "properties": {
                "id": {"type": "integer", "const": false}
            }})),
            None
        );
    }

    #[test]
    fn enum_draws_only_from_valid_literals_in_document_order() {
        use serde_json::json;

        let mixed = json!({"type": "integer", "minimum": 10, "maximum": 20,
            "enum": [9, 20, "x", 10, 21]});
        let allowed = json!({"enum": [20, 10]});
        for i in 0..64u32 {
            let seed = i.to_le_bytes();
            let answer = fake_seeded(mixed.clone(), &seed).unwrap();
            valid(&Value::Null, &mixed, &answer).unwrap();
            assert_eq!(Some(answer), fake_seeded(allowed.clone(), &seed));
        }
        // The original pick for b"seed" when both choices are valid.
        assert_eq!(
            fake(json!({"type": "string", "enum": ["pending", "succeeded"]})),
            Some(json!("succeeded"))
        );
        assert_eq!(
            fake(json!({"type": ["string", "null"], "minLength": 1,
            "maxLength": 1, "enum": ["", "é", 2]})),
            Some(json!("é"))
        );
        assert_eq!(
            fake(json!({"type": ["integer", "null"], "minimum": 1,
            "const": null, "enum": [1, null]})),
            Some(Value::Null)
        );
        for (format, good) in [
            ("date-time", "2024-02-29T11:23:00.1+02:00"),
            ("date", "2024-02-29"),
            ("uuid", "00112233-4455-4677-8899-aabbccddeeff"),
            ("email", "billing+test@example.com"),
            ("uri", "urn:example:charge"),
            ("url", "https://example.com/charges"),
        ] {
            let schema = json!({"type": "string", "format": format, "enum": ["?", good]});
            let answer = fake(schema.clone()).unwrap();
            assert_eq!(answer, good, "{schema}");
            valid(&Value::Null, &schema, &answer).unwrap();
        }
    }

    /// #1692: an empty `enum`, `oneOf` or `anyOf` allows no value, so the
    /// schema gets no answer, never a value outside the enum or `{}`, even
    /// beside a `const` or a combinator that has a branch. A non-empty one
    /// still picks a value or takes its first branch.
    #[test]
    fn an_empty_enum_one_of_or_any_of_gives_no_answer() {
        for n in [
            serde_json::json!({"type": "string", "enum": []}),
            serde_json::json!({"enum": []}),
            serde_json::json!({"oneOf": []}),
            serde_json::json!({"anyOf": []}),
            serde_json::json!({"const": "pending", "enum": []}),
            serde_json::json!({"oneOf": [{"type": "string"}], "anyOf": []}),
            serde_json::json!({"type": "object", "properties": {"a": {"oneOf": []}}}),
            serde_json::json!({"allOf": [{"type": "object"}, {"anyOf": []}]}),
        ] {
            assert_eq!(fake(n.clone()), None, "{n}");
        }
        let v =
            fake(serde_json::json!({"type": "string", "enum": ["pending", "succeeded"]})).unwrap();
        assert!(v == "pending" || v == "succeeded", "{v}");
        for key in ["oneOf", "anyOf"] {
            let one = serde_json::json!({ key: [{"type": "integer", "minimum": 3, "maximum": 3}] });
            assert_eq!(fake(one), Some(serde_json::json!(3)), "{key}");
        }
    }

    /// #1890: inline schemas must satisfy the same rule as `$ref` targets,
    /// including when the generator reaches them inside another schema.
    #[test]
    fn inline_schemas_must_be_objects_or_true() {
        use serde_json::json;

        let answer = |schema: &Value| {
            let doc = json!({
                "openapi": "3.1.0",
                "paths": {"/x": {"get": {"responses": {"200": {"content": {
                    "application/json": {"schema": schema}}}}}}},
            });
            let c = Contract::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
            c.answer("GET", "https://h/x", b"seed").map(|a| a.body)
        };
        for schema in [
            json!(false),
            json!(null),
            json!(42),
            json!("string"),
            json!([]),
            json!({"type": "array", "items": false}),
            json!({"type": "array", "items": null}),
            json!({"oneOf": [false]}),
            json!({"anyOf": [false]}),
            json!({"type": "object", "properties": {"a": false}}),
        ] {
            assert_eq!(answer(&schema), None, "{schema}");
        }
        assert_eq!(answer(&json!(true)).unwrap(), b"{}");
        // Omitting `items` leaves each item unconstrained, unlike `items: null`.
        assert_eq!(answer(&json!({"type": "array"})).unwrap(), b"[{}]");
    }

    /// #1691: a `$ref` that does not resolve within the depth budget gives
    /// no answer, never `{}`; one that does is generated as its schema.
    #[test]
    fn a_ref_that_does_not_resolve_gives_no_answer() {
        for n in [
            // A pointer at nothing, and one that is not a `#` pointer.
            serde_json::json!({"$ref": "#/components/schemas/Missing"}),
            serde_json::json!({"$ref": "other.json#/components/schemas/N"}),
            // A pointer at no schema: the `null` of an empty YAML entry, and
            // `false`, which no value satisfies.
            Value::Null,
            serde_json::json!(false),
            // A chain that is still a `$ref` when its hops run out: N
            // names itself.
            serde_json::json!({"$ref": "#/components/schemas/N"}),
        ] {
            assert_eq!(fake(n.clone()), None, "{n}");
        }
        // `true` allows any value.
        assert_eq!(fake(serde_json::json!(true)), Some(serde_json::json!({})));
        let leaf = serde_json::json!({"type": "string", "enum": ["ok"]});
        // From depth 0 a chain has 16 hops, the first the response's `$ref`
        // to N: 16 reach the leaf, 17 do not.
        for (hops, want) in [(16, Some(serde_json::json!("ok"))), (17, None)] {
            let name = |i: usize| if i == 1 { "N".into() } else { format!("C{i}") };
            let mut schemas: Map<String, Value> = (1..hops)
                .map(|i| {
                    let next = format!("#/components/schemas/{}", name(i + 1));
                    (name(i), serde_json::json!({ "$ref": next }))
                })
                .collect();
            schemas.insert(name(hops), leaf.clone());
            let v = fake_among(Value::Object(schemas), b"seed");
            assert_eq!(v, want, "{hops} hops");
        }
        // Under 15 object wrappers the leaf's `$ref` is at depth 15, the
        // deepest the generator goes.
        for wrappers in [14, 15] {
            let mut n = serde_json::json!({"$ref": "#/components/schemas/Leaf"});
            for _ in 0..wrappers {
                n = serde_json::json!({"type": "object", "properties": {"a": n}});
            }
            let mut v = fake_among(serde_json::json!({"N": n, "Leaf": leaf}), b"seed")
                .unwrap_or_else(|| panic!("{wrappers} wrappers: no answer"));
            for _ in 0..wrappers {
                v = v["a"].take();
            }
            assert_eq!(v, "ok", "{wrappers} wrappers");
        }
    }
}
