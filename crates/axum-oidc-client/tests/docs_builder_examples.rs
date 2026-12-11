//! Checks the `OAuthConfigurationBuilder` examples in the Markdown docs.
//!
//! The README's Rust blocks are compiled as doctests (`ReadmeDoctests` in
//! `src/lib.rs`), but compiling cannot show that `build()` succeeds, and the
//! other guides are mostly fragments that are not compiled at all. This test
//! reads the fields `build()` requires from its source and fails when a
//! complete builder example in the docs leaves one of them out.

use std::path::Path;

const DOCS: &[&str] = &[
    "README.md",
    "DOCUMENTATION.md",
    "QUICK_REFERENCE.md",
    "PROVIDER_EXAMPLES.md",
    "TOKEN_REFRESH.md",
];

/// Docs that live in the workspace, outside this crate's directory. They are
/// checked in the repository; a packaged copy of the crate does not ship them.
const WORKSPACE_DOCS: &[&str] = &["../../examples/README.md"];

/// Marker of a deliberately partial example.
const FRAGMENT_MARKER: &str = "other config";

/// A builder chain longer than this is not an example: stop looking for `.build()`.
const MAX_CHAIN_LINES: usize = 40;

/// Fields that `with_issuer` (OIDC discovery) sets.
const DISCOVERED_FIELDS: &[&str] = &["authorization_endpoint", "token_endpoint"];

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The field names `build()` reports through `Error::MissingPatameter("<field>")`,
/// read from `build()` up to the unit tests.
fn required_fields() -> Vec<String> {
    let source = read("src/authentication/builder.rs");
    let start = source
        .find("pub fn build(self)")
        .expect("OAuthConfigurationBuilder::build not found");
    let end = source[start..]
        .find("#[cfg(test)]")
        .map_or(source.len(), |offset| start + offset);
    let code: String = source[start..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut fields = Vec::new();
    for (start, _) in code.match_indices("MissingPatameter(") {
        let rest = code[start + "MissingPatameter(".len()..].trim_start();
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let field = rest[..end].to_string();
        if !fields.contains(&field) {
            fields.push(field);
        }
    }
    fields
}

/// Complete builder examples: (start line, chain text). A chain runs from
/// `OAuthConfigurationBuilder::` to the next `.build()`.
fn builder_examples(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut examples = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if !line.contains("OAuthConfigurationBuilder::default()") {
            i += 1;
            continue;
        }
        let last = (i + MAX_CHAIN_LINES).min(lines.len() - 1);
        let Some(end) = (i..=last).find(|&j| lines[j].contains(".build()")) else {
            i += 1;
            continue;
        };
        let chain = lines[i..=end]
            .iter()
            .filter(|line| !is_comment(line))
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        let raw = lines[i..=end].join("\n");
        if !raw.contains(FRAGMENT_MARKER) {
            examples.push((i + 1, chain));
        }
        i = end + 1;
    }
    examples
}

/// A commented-out line (also inside a Markdown quote), e.g. `// .with_scopes(…)`.
fn is_comment(line: &str) -> bool {
    line.trim_start()
        .trim_start_matches('>')
        .trim_start()
        .starts_with("//")
}

fn missing_setters(chain: &str, required: &[String]) -> Vec<String> {
    let discovered = chain.contains(".with_issuer(");
    required
        .iter()
        .filter(|field| !(discovered && DISCOVERED_FIELDS.contains(&field.as_str())))
        .filter(|field| !chain.contains(&format!(".with_{field}(")))
        .cloned()
        .collect()
}

#[test]
fn the_required_fields_are_read_from_build() {
    let mut fields = required_fields();
    fields.sort();

    assert_eq!(
        fields,
        [
            "authorization_endpoint",
            "client_id",
            "client_secret",
            "post_logout_redirect_uri",
            "private_cookie_key",
            "redirect_uri",
            "session_max_age",
            "token_endpoint",
        ],
        "build() changed its required fields: update this list and the docs"
    );
}

#[test]
fn the_scan_finds_a_missing_setter_and_skips_fragments() {
    let required = required_fields();
    let doc = "\
let config = OAuthConfigurationBuilder::default()
    .with_issuer(\"https://issuer\").await?
    .with_client_id(\"id\")
    // .with_client_secret(\"commented out\")
    .build()?;

let partial = OAuthConfigurationBuilder::default()
    // ... other config
    .build()?;
";

    let examples = builder_examples(doc);

    assert_eq!(examples.len(), 1, "{examples:?}");
    let missing = missing_setters(&examples[0].1, &required);
    assert!(
        missing.contains(&"post_logout_redirect_uri".to_string()),
        "{missing:?}"
    );
    assert!(
        !missing.contains(&"token_endpoint".to_string()),
        "{missing:?}"
    );
    assert!(!missing.contains(&"client_id".to_string()), "{missing:?}");
    assert!(
        missing.contains(&"client_secret".to_string()),
        "a commented-out setter does not count: {missing:?}"
    );
}

#[test]
fn every_complete_builder_example_sets_the_required_fields() {
    let required = required_fields();
    let mut failures = Vec::new();

    // Inside the workspace the docs must exist (`read` panics when one is missing);
    // only a packaged copy of the crate, without the workspace root, skips them.
    let in_workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../Cargo.toml")
        .exists();
    let workspace_docs = WORKSPACE_DOCS.iter().filter(|_| in_workspace);
    for doc in DOCS.iter().chain(workspace_docs) {
        for (line, chain) in builder_examples(&read(doc)) {
            let missing = missing_setters(&chain, &required);
            if !missing.is_empty() {
                failures.push(format!("{doc}:{line} misses {missing:?}"));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "builder examples that fail at build() (add the setters, or mark the snippet \
         with `// ... other config` if it is deliberately partial):\n{}",
        failures.join("\n")
    );
}
