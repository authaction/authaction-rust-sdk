//! Hosted MCP: choose, in code, which endpoints of your API become tools on
//! your AuthAction hosted MCP server, and write the manifest you push from CI
//! with `npx @authaction/cli hosted-mcp sync <slug> --manifest <file>`.
//!
//! Rust web frameworks do not expose their route tables, so record each tool
//! next to the route that serves it:
//!
//! ```rust
//! use authaction::hosted_mcp::{Registry, Tool};
//!
//! let mut tools = Registry::new();
//! tools.add(Tool::get("getOrder", "/orders/{id}").description("Get one order"));
//! tools.add(Tool::post("createOrder", "/orders").read_only(false));
//! // after building the router, before serving:
//! tools.export_if_requested();
//! ```
//!
//! The rules match the other AuthAction SDKs exactly.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

/// Recorded in the manifest's source.
pub const SDK_NAME: &str = "authaction-rust-sdk";
/// Recorded in the manifest's source.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The most tools a manifest may have.
pub const MAX_TOOLS: usize = 200;
/// Names the file [`Registry::export_if_requested`] writes.
pub const EXPORT_ENV: &str = "AUTHACTION_MCP_EXPORT";

const MAX_DESCRIPTION: usize = 1024;
const MAX_INPUT_PROPERTIES: usize = 100;
const MAX_HIDDEN_FIELDS: usize = 50;
const PROPERTY_SOURCE: &str = "^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$";
const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
const NO_BODY: [&str; 3] = ["GET", "HEAD", "DELETE"];

fn re(cell: &'static OnceLock<Regex>, src: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(src).expect("valid regex"))
}

macro_rules! regex {
    ($src:expr) => {{
        static CELL: OnceLock<Regex> = OnceLock::new();
        re(&CELL, $src)
    }};
}

/// A tool or manifest the hosted MCP server would refuse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", match tool { Some(t) => format!("MCP tool \"{t}\": {message}"), None => message.clone() })]
pub struct ManifestError {
    /// The offending tool, when there is one.
    pub tool: Option<String>,
    pub message: String,
}

fn fail<T>(tool: Option<&str>, message: impl Into<String>) -> Result<T, ManifestError> {
    Err(ManifestError { tool: tool.map(str::to_string), message: message.into() })
}

/// One endpoint that should become a tool. Build with [`Tool::get`],
/// [`Tool::post`]... or [`Tool::new`], then add options.
#[derive(Debug, Clone, PartialEq)]
pub struct Tool(Map<String, Value>);

impl Tool {
    /// A tool for any method.
    pub fn new(name: &str, method: &str, path: &str) -> Self {
        let mut m = Map::new();
        m.insert("name".into(), json!(name));
        m.insert("method".into(), json!(method));
        m.insert("path".into(), json!(path));
        Tool(m)
    }
    pub fn get(name: &str, path: &str) -> Self { Self::new(name, "GET", path) }
    pub fn post(name: &str, path: &str) -> Self { Self::new(name, "POST", path) }
    pub fn put(name: &str, path: &str) -> Self { Self::new(name, "PUT", path) }
    pub fn patch(name: &str, path: &str) -> Self { Self::new(name, "PATCH", path) }
    pub fn delete(name: &str, path: &str) -> Self { Self::new(name, "DELETE", path) }

    /// A definition from manifest keys (e.g. parsed JSON).
    pub fn from_value(value: Value) -> Self {
        match value {
            Value::Object(m) => Tool(m),
            other => {
                let mut m = Map::new();
                m.insert("__invalid".into(), other);
                Tool(m)
            }
        }
    }

    fn set(mut self, key: &str, value: Value) -> Self {
        self.0.insert(key.into(), value);
        self
    }
    /// What the tool does, shown to the agent. At most 1024 characters.
    pub fn description(self, text: &str) -> Self { self.set("description", json!(text)) }
    /// Whether the call only reads. Defaults to true for GET and HEAD.
    pub fn read_only(self, value: bool) -> Self { self.set("readOnly", json!(value)) }
    /// `false` keeps the endpoint off the hosted server.
    pub fn enabled(self, value: bool) -> Self { self.set("enabled", json!(value)) }
    /// Response fields removed before the agent sees the result.
    pub fn hide_response_fields(self, fields: &[&str]) -> Self { self.set("hideResponseFields", json!(fields)) }
    /// JSON Schema (`type: "object"`) for the tool input. Defaults to the path parameters.
    pub fn input(self, schema: Value) -> Self { self.set("input", schema) }
    /// Where a non-path input goes: `"query"` or `"body"`.
    pub fn input_in(mut self, field: &str, location: &str) -> Self {
        let entry = self.0.entry("in").or_insert_with(|| json!({}));
        if let Value::Object(m) = entry {
            m.insert(field.into(), json!(location));
        }
        self
    }
}

/// Turns `{id}`, `:id` (axum 0.7) and `[id]` parameters into `{id}`.
pub fn to_mcp_path(path: &Value, tool: Option<&str>) -> Result<String, ManifestError> {
    let path = match path.as_str() {
        Some(p) if !p.is_empty() => p,
        _ => return fail(tool, "path must be a non-empty string"),
    };
    if regex!(r"\[\[?\.\.\.").is_match(path) {
        return fail(tool, format!("path \"{path}\" has a catch-all segment, which cannot be a tool. Add a route for the specific path instead"));
    }
    let out = regex!(r"\[([^\]/]+)\]").replace_all(path, "{$1}").into_owned();
    let mut err = None;
    let out = regex!(r":([A-Za-z_][A-Za-z0-9_]*)(\?|\()?")
        .replace_all(&out, |c: &regex::Captures| {
            let name = &c[1];
            match c.get(2).map(|m| m.as_str()) {
                Some("?") => err.get_or_insert(format!("path \"{path}\" has an optional parameter \":{name}?\". Declare one route per path instead")),
                Some("(") => err.get_or_insert(format!("path \"{path}\" has a pattern on \":{name}\". Use a plain parameter for tool paths")),
                _ => return format!("{{{name}}}"),
            };
            String::new()
        })
        .into_owned();
    if let Some(e) = err {
        return fail(tool, e);
    }
    if out.contains('*') {
        return fail(tool, format!("path \"{path}\" has a wildcard, which cannot be a tool"));
    }
    // A trailing slash is kept: some frameworks route on it.
    Ok(if out.starts_with('/') { out } else { format!("/{out}") })
}

/// The `{param}` names in a path, in order.
pub fn path_params(path: &str) -> Vec<String> {
    regex!(r"\{([^{}]*)\}").captures_iter(path).map(|c| c[1].to_string()).collect()
}

fn validate_path(path: &str, tool: &str) -> Result<(), ManifestError> {
    let t = Some(tool);
    if !regex!(r"^/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2}|\{[a-zA-Z_][a-zA-Z0-9_.-]{0,63}\})*$").is_match(path) {
        return fail(t, format!("path \"{path}\" must start with \"/\" and use only URL path characters and {{name}} parameters"));
    }
    if path.split('/').any(|s| s == "." || s == "..") {
        return fail(t, format!("path \"{path}\" cannot contain \".\" or \"..\" segments"));
    }
    let mut seen = HashSet::new();
    for p in path_params(path) {
        if !seen.insert(p.clone()) {
            return fail(t, format!("path parameter {{{p}}} appears more than once"));
        }
    }
    Ok(())
}

fn derive_input(params: &[String]) -> Value {
    let props: Map<String, Value> = params.iter().map(|p| (p.clone(), json!({ "type": "string" }))).collect();
    let mut out = json!({ "type": "object", "properties": props });
    if !params.is_empty() {
        out["required"] = json!(params);
    }
    out
}

fn validate_input(input: &Value, params: &[String], tool: &str) -> Result<Value, ManifestError> {
    let t = Some(tool);
    let obj = match input.as_object() {
        Some(o) if o.get("type") == Some(&json!("object")) => o,
        _ => return fail(t, "input must be a JSON Schema with type \"object\""),
    };
    let empty = Map::new();
    let props = match obj.get("properties") {
        None => &empty,
        Some(Value::Object(p)) => p,
        Some(_) => return fail(t, "input.properties must be an object"),
    };
    if props.len() > MAX_INPUT_PROPERTIES {
        return fail(t, format!("input has {} properties; at most {MAX_INPUT_PROPERTIES} are allowed", props.len()));
    }
    let mut names: Vec<&String> = props.keys().collect();
    names.sort();
    for n in names {
        if !regex!(PROPERTY_SOURCE).is_match(n) {
            return fail(t, format!("input property \"{n}\" must match {PROPERTY_SOURCE}"));
        }
    }
    for p in params {
        if !props.contains_key(p) {
            return fail(t, format!("path parameter {{{p}}} is missing from input.properties"));
        }
    }
    if let Some(req) = obj.get("required") {
        if !req.as_array().map_or(false, |a| a.iter().all(Value::is_string)) {
            return fail(t, "input.required must be an array of property names");
        }
    }
    Ok(input.clone())
}

fn validate_in(value: &Value, method: &str, schema: &Value, params: &[String], tool: &str) -> Result<Value, ManifestError> {
    let t = Some(tool);
    let map = match value.as_object() {
        Some(m) => m,
        None => return fail(t, "\"in\" must be an object"),
    };
    let props = schema.get("properties").and_then(Value::as_object);
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut out = Map::new();
    for key in keys {
        let loc = map[key].as_str().unwrap_or("");
        if loc != "query" && loc != "body" {
            return fail(t, format!("\"in.{key}\" must be \"query\" or \"body\""));
        }
        if !props.map_or(false, |p| p.contains_key(key)) {
            return fail(t, format!("\"in.{key}\" is not an input property"));
        }
        if params.contains(key) {
            return fail(t, format!("\"in.{key}\" is a path parameter and is always sent in the path"));
        }
        if loc == "body" && NO_BODY.contains(&method) {
            return fail(t, format!("{method} cannot send \"{key}\" in the body"));
        }
        out.insert(key.clone(), json!(loc));
    }
    Ok(Value::Object(out))
}

/// Validates one tool and returns it in manifest form.
pub fn normalize_tool(tool: &Tool, index: usize) -> Result<Value, ManifestError> {
    let d = &tool.0;
    if d.contains_key("__invalid") {
        return fail(None, format!("tool #{} must be an object", index + 1));
    }
    let name = d.get("name").and_then(Value::as_str).unwrap_or("");
    let label = if name.is_empty() { format!("#{}", index + 1) } else { name.to_string() };
    let t = Some(label.as_str());
    if name.is_empty() {
        return fail(t, "name is required");
    }
    if !regex!(r"^[a-zA-Z0-9_-]{1,64}$").is_match(name) {
        return fail(t, "name must be 1 to 64 letters, digits, \"_\" or \"-\"");
    }
    let raw_method = d.get("method").cloned().unwrap_or(Value::Null);
    let method = raw_method.as_str().map(str::to_uppercase).unwrap_or_default();
    if !METHODS.contains(&method.as_str()) {
        let shown = raw_method.as_str().map(str::to_string).unwrap_or_else(|| raw_method.to_string());
        return fail(t, format!("method \"{shown}\" is not supported; use one of {}", METHODS.join(", ")));
    }
    let path = to_mcp_path(d.get("path").unwrap_or(&Value::Null), t)?;
    validate_path(&path, &label)?;
    let params = path_params(&path);

    let mut out = Map::new();
    out.insert("name".into(), json!(name));
    out.insert("method".into(), json!(method));
    out.insert("path".into(), json!(path));
    match d.get("description") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            if s.encode_utf16().count() > MAX_DESCRIPTION {
                return fail(t, format!("description is longer than {MAX_DESCRIPTION} characters"));
            }
            out.insert("description".into(), json!(s));
        }
        Some(_) => return fail(t, "description must be a string"),
    }
    let input = match d.get("input") {
        None | Some(Value::Null) => derive_input(&params),
        Some(i) => validate_input(i, &params, &label)?,
    };
    if let Some(v) = d.get("in").filter(|v| !v.is_null()) {
        out.insert("in".into(), validate_in(v, &method, &input, &params, &label)?);
    }
    out.insert("input".into(), input);
    for key in ["readOnly", "enabled"] {
        match d.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Bool(b)) => {
                out.insert(key.into(), json!(b));
            }
            Some(_) => return fail(t, format!("{key} must be a boolean")),
        }
    }
    match d.get("hideResponseFields") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.iter().all(|f| f.as_str().map_or(false, |s| !s.is_empty())) => {
            if a.len() > MAX_HIDDEN_FIELDS {
                return fail(t, format!("hideResponseFields has {} entries; at most {MAX_HIDDEN_FIELDS} are allowed", a.len()));
            }
            out.insert("hideResponseFields".into(), json!(a));
        }
        Some(_) => return fail(t, "hideResponseFields must be an array of field names"),
    }
    Ok(Value::Object(out))
}

/// Validates tools and returns a version 1 manifest. `None` build falls back
/// to AUTHACTION_BUILD_ID, VERCEL_GIT_COMMIT_SHA or GITHUB_SHA.
pub fn build_manifest(tools: &[Tool], build: Option<&str>) -> Result<Value, ManifestError> {
    if tools.len() > MAX_TOOLS {
        return fail(None, format!("manifest has {} tools; at most {MAX_TOOLS} are allowed", tools.len()));
    }
    let mut names = HashSet::new();
    let mut out = Vec::with_capacity(tools.len());
    for (i, tool) in tools.iter().enumerate() {
        let t = normalize_tool(tool, i)?;
        let name = t["name"].as_str().unwrap_or_default().to_string();
        if !names.insert(name.clone()) {
            return fail(Some(&name), "name is used by more than one tool");
        }
        out.push(t);
    }
    let build = build.filter(|b| !b.is_empty()).map(str::to_string).or_else(|| {
        ["AUTHACTION_BUILD_ID", "VERCEL_GIT_COMMIT_SHA", "GITHUB_SHA"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
    });
    let mut source = json!({ "sdk": SDK_NAME, "sdkVersion": SDK_VERSION });
    if let Some(b) = build {
        source["build"] = json!(b);
    }
    Ok(json!({ "version": 1, "source": source, "tools": out }))
}

/// The tools of one app, recorded next to their routes.
#[derive(Debug, Default, Clone)]
pub struct Registry {
    tools: Vec<Tool>,
}

impl Registry {
    pub fn new() -> Self { Self::default() }

    /// Records a tool.
    pub fn add(&mut self, tool: Tool) -> &mut Self {
        self.tools.push(tool);
        self
    }

    pub fn tools(&self) -> &[Tool] { &self.tools }

    /// Validates the tools and returns the manifest.
    pub fn manifest(&self, build: Option<&str>) -> Result<Value, ManifestError> {
        build_manifest(&self.tools, build)
    }

    /// Writes the manifest as indented JSON; returns the number of tools.
    pub fn write_manifest(&self, file: &std::path::Path, build: Option<&str>) -> Result<usize, Box<dyn std::error::Error>> {
        let m = self.manifest(build)?;
        std::fs::write(file, format!("{}\n", serde_json::to_string_pretty(&m)?))?;
        Ok(m["tools"].as_array().map_or(0, Vec::len))
    }

    /// When `AUTHACTION_MCP_EXPORT` names a file: writes the manifest and
    /// exits (1 with the reason when a tool is invalid). Call it once the
    /// tools are recorded, before serving:
    ///
    /// `AUTHACTION_MCP_EXPORT=mcp-manifest.json cargo run`
    pub fn export_if_requested(&self) {
        let Ok(file) = std::env::var(EXPORT_ENV) else { return };
        if file.is_empty() {
            return;
        }
        match self.write_manifest(std::path::Path::new(&file), None) {
            Ok(n) => {
                eprintln!("authaction-mcp: wrote {n} tools to {file}");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("authaction-mcp: {e}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &str = include_str!("../tests/fixtures/hosted-mcp-manifest-cases.json");

    /// The shared hosted MCP manifest cases: every AuthAction SDK must agree.
    #[test]
    fn shared_tool_cases() {
        let cases: Value = serde_json::from_str(CASES).unwrap();
        for c in cases["tools"].as_array().unwrap() {
            let result = build_manifest(&[Tool::from_value(c["definition"].clone())], Some("b1"));
            match c.get("error").and_then(Value::as_str) {
                Some(err) => {
                    let e = result.expect_err(c["name"].as_str().unwrap());
                    assert!(e.to_string().contains(err), "{}: {e}", c["name"]);
                }
                None => assert_eq!(result.unwrap()["tools"][0], c["expected"], "{}", c["name"]),
            }
        }
    }

    #[test]
    fn shared_manifest_cases() {
        let cases: Value = serde_json::from_str(CASES).unwrap();
        for c in cases["manifests"].as_array().unwrap() {
            let tools: Vec<Tool> = c["definitions"].as_array().unwrap().iter().cloned().map(Tool::from_value).collect();
            match c.get("error").and_then(Value::as_str) {
                Some(err) => {
                    let e = build_manifest(&tools, None).expect_err(c["name"].as_str().unwrap());
                    assert!(e.to_string().contains(err), "{}: {e}", c["name"]);
                }
                None => {
                    let m = build_manifest(&tools, c["build"].as_str()).unwrap();
                    assert_eq!(m["version"], 1);
                    assert_eq!(m["source"]["build"], c["expected"]["source"]["build"]);
                    assert_eq!(m["source"]["sdk"], SDK_NAME);
                    assert_eq!(m["tools"], c["expected"]["tools"]);
                }
            }
        }
    }

    #[test]
    fn registry_and_builders() {
        let mut r = Registry::new();
        r.add(Tool::get("getOrder", "/orders/:id").description("Get one order").hide_response_fields(&["card"]))
            .add(
                Tool::post("createOrder", "/orders")
                    .read_only(false)
                    .input(json!({ "type": "object", "properties": { "item": { "type": "string" }, "dry": { "type": "boolean" } } }))
                    .input_in("dry", "query"),
            );
        let dir = std::env::temp_dir().join(format!("authaction-mcp-{}.json", std::process::id()));
        assert_eq!(r.write_manifest(&dir, Some("b9")).unwrap(), 2);
        let m: Value = serde_json::from_str(&std::fs::read_to_string(&dir).unwrap()).unwrap();
        std::fs::remove_file(&dir).ok();
        assert_eq!(m["source"]["build"], "b9");
        assert_eq!(m["tools"][0]["path"], "/orders/{id}");
        assert_eq!(m["tools"][0]["input"]["required"], json!(["id"]));
        assert_eq!(m["tools"][1]["in"], json!({ "dry": "query" }));
        assert_eq!(m["tools"][1]["readOnly"], false);

        let mut bad = Registry::new();
        bad.add(Tool::get("bad name", "/x"));
        assert!(bad.manifest(None).unwrap_err().to_string().contains("name must be"));
    }
}
