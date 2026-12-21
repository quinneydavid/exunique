//! `rulegen`: generates RULES.md, rules/rules.json and the ModSecurity/Coraza export from rules/catalogue.toml,
//! core's reason codes and the corpus. `--check` compares instead of writing and fails on any difference.

use std::env;
use std::fs;
use std::path::Path;
use std::process;

use safereq_core::{Mode, Reason};
use safereq_support::case::{self, Case, Expect};
use safereq_support::toml::{self, Value};
use safereq_support::{base64, escape};

const USAGE: &str = "usage: rulegen [--check] --catalogue FILE --corpus DIR --out DIR\n";

const EXPORTS: [&str; 6] = ["secrule", "partial", "framing", "state", "config", "server-limit"];
const KINDS: [&str; 4] = ["incident", "class", "mutation", "gap"];
const COVERED: [&str; 3] = ["yes", "partial", "no"];
const LAYERS: [&str; 6] = ["head", "request line", "target", "field line", "host", "body"];

struct Rule {
    code: String,
    status: u16,
    n: i64,
    section: String,
    layer: String,
    rule: String,
    why: String,
    compat: Option<String>,
    export: String,
    export_note: Option<String>,
    sec: Vec<String>,
    sec_strict: Vec<String>,
    sec_compat: Vec<String>,
}

struct Attack {
    slug: String,
    name: String,
    date: Option<String>,
    kind: String,
    covered: String,
    summary: Option<String>,
    refs: Vec<String>,
    rules: Vec<String>,
    cases: Vec<String>,
}

struct CorpusCase {
    case: Case,
    dir: String,
    request: Vec<u8>,
    canonical: Option<Vec<u8>>,
}

fn die(msg: &str) -> ! {
    eprintln!("rulegen: {}", msg);
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut check = false;
    let mut catalogue: Option<String> = None;
    let mut corpus: Option<String> = None;
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--check" {
            check = true;
        } else if a == "--catalogue" || a == "--corpus" || a == "--out" {
            if i + 1 >= args.len() {
                die(&format!("{} needs an argument\n{}", a, USAGE));
            }
            let v = Some(args[i + 1].clone());
            if a == "--catalogue" {
                catalogue = v;
            } else if a == "--corpus" {
                corpus = v;
            } else {
                out = v;
            }
            i += 1;
        } else if a == "-h" || a == "--help" {
            print!("{}", USAGE);
            process::exit(0);
        } else {
            die(&format!("unknown argument '{}'\n{}", a, USAGE));
        }
        i += 1;
    }
    let catalogue = catalogue.unwrap_or_else(|| die(USAGE));
    let corpus = corpus.unwrap_or_else(|| die(USAGE));
    let out = out.unwrap_or_else(|| die(USAGE));

    let text = fs::read_to_string(&catalogue).unwrap_or_else(|e| die(&format!("{}: {}", catalogue, e)));
    let entries = toml::parse(&text).unwrap_or_else(|e| die(&format!("{}: {}", catalogue, e)));
    let (version, id_base, rules, attacks) = build(&entries).unwrap_or_else(|e| die(&format!("{}: {}", catalogue, e)));
    let cases = load_corpus(Path::new(&corpus)).unwrap_or_else(|e| die(&e));
    if let Err(e) = validate(&rules, &attacks, &cases) {
        die(&format!("{}: {}", catalogue, e));
    }

    let files: Vec<(String, String)> = vec![
        ("RULES.md".to_string(), rules_md(&version, id_base, &rules, &attacks, &cases)),
        ("rules/rules.json".to_string(), rules_json(&version, id_base, &rules, &attacks, &cases)),
        ("rules/modsecurity/exunique-strict.conf".to_string(), secrules(&version, id_base, &rules, Mode::Strict)),
        ("rules/modsecurity/exunique-compat.conf".to_string(), secrules(&version, id_base, &rules, Mode::Compat)),
    ];

    let mut stale = 0;
    for (name, body) in files.iter() {
        let path = Path::new(&out).join(name);
        if check {
            let current = fs::read_to_string(&path).unwrap_or_default();
            if current != *body {
                eprintln!("rulegen: {} is stale: run `make rules`", name);
                stale += 1;
            }
        } else {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap_or_else(|e| die(&format!("{}: {}", parent.display(), e)));
            }
            fs::write(&path, body.as_bytes()).unwrap_or_else(|e| die(&format!("{}: {}", path.display(), e)));
            println!("wrote {}", name);
        }
    }
    if stale > 0 {
        process::exit(1);
    }
    if check {
        println!("{} rules, {} attacks, {} corpus cases: generated files are current", rules.len(), attacks.len(), cases.len());
    }
}

// ---- Catalogue ---------------------------------------------------------------------------------------------------

fn get_str(v: &Value, key: &str) -> Result<String, String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        other => Err(format!("{} must be a string, not {}", key, other.type_name())),
    }
}

fn get_list(v: &Value, key: &str) -> Result<Vec<String>, String> {
    match v {
        Value::Array(items) => {
            let mut out = Vec::new();
            for it in items.iter() {
                out.push(get_str(it, key)?);
            }
            Ok(out)
        }
        other => Err(format!("{} must be an array of strings, not {}", key, other.type_name())),
    }
}

/// Splits `rule.<name>.<key>` into (name, key).
fn split_key<'a>(rest: &'a str, full: &str) -> Result<(&'a str, &'a str), String> {
    match rest.find('.') {
        Some(dot) => Ok((&rest[..dot], &rest[dot + 1..])),
        None => Err(format!("'{}' is not inside a [table]", full)),
    }
}

fn new_rule(code: &str) -> Rule {
    Rule {
        code: code.to_string(),
        status: 0,
        n: 0,
        section: String::new(),
        layer: String::new(),
        rule: String::new(),
        why: String::new(),
        compat: None,
        export: String::new(),
        export_note: None,
        sec: Vec::new(),
        sec_strict: Vec::new(),
        sec_compat: Vec::new(),
    }
}

fn new_attack(slug: &str) -> Attack {
    Attack {
        slug: slug.to_string(),
        name: String::new(),
        date: None,
        kind: String::new(),
        covered: String::new(),
        summary: None,
        refs: Vec::new(),
        rules: Vec::new(),
        cases: Vec::new(),
    }
}

fn build(entries: &[(String, Value)]) -> Result<(String, u64, Vec<Rule>, Vec<Attack>), String> {
    let mut version: Option<String> = None;
    let mut id_base: Option<u64> = None;
    let mut rules: Vec<Rule> = Vec::new();
    let mut attacks: Vec<Attack> = Vec::new();

    for (full, value) in entries.iter() {
        if let Some(key) = full.strip_prefix("meta.") {
            if key == "version" {
                version = Some(get_str(value, full)?);
            } else if key == "id_base" {
                match value {
                    Value::Int(n) if *n > 0 => id_base = Some(*n as u64),
                    _ => return Err("meta.id_base must be a positive integer".to_string()),
                }
            } else {
                return Err(format!("unknown key '{}'", full));
            }
        } else if let Some(rest) = full.strip_prefix("rule.") {
            let (code, key) = split_key(rest, full)?;
            let idx = match rules.iter().position(|r| r.code == code) {
                Some(i) => i,
                None => {
                    rules.push(new_rule(code));
                    rules.len() - 1
                }
            };
            let r = &mut rules[idx];
            match key {
                "n" => match value {
                    Value::Int(n) if *n > 0 && *n < 100 => r.n = *n,
                    _ => return Err(format!("{} must be an integer from 1 to 99", full)),
                },
                "section" => r.section = get_str(value, full)?,
                "layer" => r.layer = get_str(value, full)?,
                "rule" => r.rule = get_str(value, full)?,
                "why" => r.why = get_str(value, full)?,
                "compat" => r.compat = Some(get_str(value, full)?),
                "export" => r.export = get_str(value, full)?,
                "export_note" => r.export_note = Some(get_str(value, full)?),
                "sec" => r.sec = get_list(value, full)?,
                "sec_strict" => r.sec_strict = get_list(value, full)?,
                "sec_compat" => r.sec_compat = get_list(value, full)?,
                _ => return Err(format!("unknown key '{}'", full)),
            }
        } else if let Some(rest) = full.strip_prefix("attack.") {
            let (slug, key) = split_key(rest, full)?;
            let idx = match attacks.iter().position(|a| a.slug == slug) {
                Some(i) => i,
                None => {
                    attacks.push(new_attack(slug));
                    attacks.len() - 1
                }
            };
            let a = &mut attacks[idx];
            match key {
                "name" => a.name = get_str(value, full)?,
                "date" => a.date = Some(get_str(value, full)?),
                "kind" => a.kind = get_str(value, full)?,
                "covered" => a.covered = get_str(value, full)?,
                "summary" => a.summary = Some(get_str(value, full)?),
                "refs" => a.refs = get_list(value, full)?,
                "rules" => a.rules = get_list(value, full)?,
                "cases" => a.cases = get_list(value, full)?,
                _ => return Err(format!("unknown key '{}'", full)),
            }
        } else {
            return Err(format!("unknown key '{}'", full));
        }
    }

    let version = version.ok_or("missing meta.version")?;
    let id_base = id_base.ok_or("missing meta.id_base")?;
    rules.sort_by_key(|r| r.n);
    fill_status(&mut rules);
    Ok((version, id_base, rules, attacks))
}

fn load_corpus(root: &Path) -> Result<Vec<CorpusCase>, String> {
    let dirs = case::find_case_dirs(root)?;
    let mut out = Vec::new();
    for d in dirs.iter() {
        let c = case::load_file(&d.join("case.toml"))?;
        let request = fs::read(d.join("request.bin")).map_err(|e| format!("{}/request.bin: {}", d.display(), e))?;
        let canonical = fs::read(d.join("canonical.bin")).ok();
        let rel = match d.strip_prefix(root) {
            Ok(p) => format!("corpus/{}", p.display()),
            Err(_) => d.display().to_string(),
        };
        out.push(CorpusCase { case: c, dir: rel, request, canonical });
    }
    out.sort_by(|a, b| a.case.id.cmp(&b.case.id));
    Ok(out)
}

fn contains(list: &[&str], s: &str) -> bool {
    list.iter().any(|x| *x == s)
}

fn validate(rules: &[Rule], attacks: &[Attack], cases: &[CorpusCase]) -> Result<(), String> {
    for reason in Reason::ALL.iter() {
        if !rules.iter().any(|r| r.code == reason.code()) {
            return Err(format!("no [rule.{}] for core's reason code", reason.code()));
        }
    }
    for (i, r) in rules.iter().enumerate() {
        if Reason::from_code(&r.code).is_none() {
            return Err(format!("[rule.{}]: core has no such reason code", r.code));
        }
        if r.n == 0 || r.section.is_empty() || r.rule.is_empty() || r.why.is_empty() || r.export.is_empty() {
            return Err(format!("[rule.{}] needs n, section, layer, rule, why and export", r.code));
        }
        if !contains(&LAYERS, &r.layer) {
            return Err(format!("[rule.{}]: unknown layer '{}'", r.code, r.layer));
        }
        if !contains(&EXPORTS, &r.export) {
            return Err(format!("[rule.{}]: unknown export '{}'", r.code, r.export));
        }
        if i > 0 && rules[i - 1].n == r.n {
            return Err(format!("[rule.{}] and [rule.{}] share n = {}", rules[i - 1].code, r.code, r.n));
        }
        let has_sec = !(r.sec.is_empty() && r.sec_strict.is_empty() && r.sec_compat.is_empty());
        let exported = r.export == "secrule" || r.export == "partial";
        if exported != has_sec {
            return Err(format!("[rule.{}]: export '{}' {} SecRules", r.code, r.export, if has_sec { "can't have" } else { "needs" }));
        }
        if (r.export == "partial" || !exported) && r.export_note.is_none() && r.export != "framing" {
            return Err(format!("[rule.{}]: export '{}' needs an export_note", r.code, r.export));
        }
        if r.sec.len() + r.sec_strict.len() > 9 || r.sec.len() + r.sec_compat.len() > 9 {
            return Err(format!("[rule.{}]: at most 9 SecRules per mode", r.code));
        }
        for s in r.sec.iter().chain(r.sec_strict.iter()).chain(r.sec_compat.iter()) {
            for link in s.split(" && ") {
                parse_link(link).map_err(|e| format!("[rule.{}]: {}", r.code, e))?;
            }
        }
    }
    for a in attacks.iter() {
        if a.name.is_empty() || !contains(&KINDS, &a.kind) || !contains(&COVERED, &a.covered) {
            return Err(format!("[attack.{}] needs a name, a kind ({:?}) and covered ({:?})", a.slug, KINDS, COVERED));
        }
        if a.kind != "gap" && a.kind != "mutation" && a.date.is_none() {
            return Err(format!("[attack.{}] needs a date", a.slug));
        }
        if a.kind != "gap" && a.kind != "mutation" && a.rules.is_empty() {
            return Err(format!("[attack.{}] names no rules", a.slug));
        }
        for code in a.rules.iter() {
            if !rules.iter().any(|r| r.code == *code) {
                return Err(format!("[attack.{}]: unknown rule '{}'", a.slug, code));
            }
        }
        for id in a.cases.iter() {
            if !cases.iter().any(|c| c.case.id == *id) {
                return Err(format!("[attack.{}]: no corpus case '{}'", a.slug, id));
            }
        }
    }
    Ok(())
}

/// A SecRule link: (variables, operator, transformations).
fn parse_link(link: &str) -> Result<(String, String, String), String> {
    let (head, tfn) = match link.find(" ~~ ") {
        Some(p) => (&link[..p], link[p + 4..].to_string()),
        None => (link, "t:none".to_string()),
    };
    let sp = head.find(" \"").ok_or(format!("link '{}' has no quoted operator", link))?;
    let vars = &head[..sp];
    let op = &head[sp + 1..];
    if op.len() < 2 || !op.ends_with('"') || vars.is_empty() || vars.contains(' ') {
        return Err(format!("link '{}' must be VARIABLES \"OPERATOR\"", link));
    }
    let tfn = if tfn.starts_with("t:none") { tfn } else { format!("t:none,{}", tfn) };
    Ok((vars.to_string(), op.to_string(), tfn))
}

// ---- Joins -------------------------------------------------------------------------------------------------------

fn modes(c: &Case) -> String {
    let names: Vec<&str> = c.mode.iter().map(|m| m.name()).collect();
    names.join(" ")
}

/// Corpus cases for a rule: rejects with its reason, and compat accepts (`…C`) whose strict twin rejects with it.
fn rule_cases<'a>(code: &str, cases: &'a [CorpusCase]) -> Vec<&'a CorpusCase> {
    let mut out = Vec::new();
    for c in cases.iter() {
        if let Some(r) = c.case.reason {
            if r.code() == code {
                out.push(c);
            }
        } else if c.case.expect == Expect::Accept && c.case.id.ends_with('C') {
            let twin = &c.case.id[..c.case.id.len() - 1];
            if cases.iter().any(|t| t.case.id == twin && t.case.reason.map(|r| r.code() == code).unwrap_or(false)) {
                out.push(c);
            }
        }
    }
    out
}

fn attacks_for<'a>(code: &str, attacks: &'a [Attack]) -> Vec<&'a Attack> {
    attacks.iter().filter(|a| a.kind != "mutation" && a.rules.iter().any(|r| r == code)).collect()
}

fn sec_for(r: &Rule, mode: Mode) -> Vec<String> {
    let mut v: Vec<String> = r.sec.clone();
    match mode {
        Mode::Strict => v.extend(r.sec_strict.iter().cloned()),
        Mode::Compat => v.extend(r.sec_compat.iter().cloned()),
    }
    v
}

fn export_label(r: &Rule) -> &'static str {
    match r.export.as_str() {
        "secrule" => "SecRule",
        "partial" => "SecRule (approximate)",
        "framing" => "no: needs raw bytes (sanitizer hop)",
        "state" => "no: compares parameters",
        "config" => "no: depends on your profile",
        _ => "no: set the server's limit",
    }
}

// ---- RULES.md ----------------------------------------------------------------------------------------------------

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn layer_title(l: &str) -> &'static str {
    match l {
        "head" => "Head lines and limits",
        "request line" => "Request line",
        "target" => "Request target (path and query)",
        "field line" => "Field lines",
        "host" => "Host",
        _ => "Body and framing",
    }
}

fn rules_md(version: &str, id_base: u64, rules: &[Rule], attacks: &[Attack], cases: &[CorpusCase]) -> String {
    let mut s = String::new();
    s.push_str("<!-- Generated by tools/rules from rules/catalogue.toml, core's reason codes and corpus/. Edit the catalogue, then run `make rules`. -->\n\n");
    s.push_str(&format!("# Exunique rules catalogue (v{})\n\n", version));
    s.push_str("Every rule an HTTP/1.1 request must pass in Exunique's strict profile, the attack each one stops, and the test case that pins it. ");
    s.push_str("It is written for people who build parsers, proxies and firewalls, with or without AI agents, and want to reuse the rules.\n\n");
    s.push_str("**Scope.** These rules close one family of attacks: two programs reading the same request differently (request smuggling, path and parameter confusion, Host and header ambiguity). ");
    s.push_str("They don't detect SQL injection, XSS or other attacks on what the application does with a request; the [coverage table](#attacks-and-coverage) ends with what is outside.\n\n");
    s.push_str("## Three ways to use them\n\n");
    s.push_str("1. **Run Exunique** (the sanitizer hop, the decision service or the library; see README.md). `check()` enforces every rule below, and the proofs show it accepts exactly what they allow (T2, Exactness; SPEC.md §B4).\n");
    s.push_str("2. **Test your own parser** against `rules/rules.json`: each rule lists its corpus cases with the exact request bytes (base64) and, for accepts, the canonical bytes. `safereq corpus` runs the same cases.\n");
    s.push_str(&format!("3. **Load the WAF export** in ModSecurity v3 or Coraza: `rules/modsecurity/exunique-strict.conf` or `exunique-compat.conf`, rule ids {} to {}. ", id_base, id_base + 999));
    s.push_str("It is an approximation without the proof's guarantee: a WAF sees the request after its server has parsed it, so the framing rules (marked below) can't be exported, and some exported ones are looser or stricter than `check()`. ");
    s.push_str("`make -C harness waf` tests it against the corpus.\n\n");

    let exported = rules.iter().filter(|r| r.export == "secrule").count();
    let partial = rules.iter().filter(|r| r.export == "partial").count();
    s.push_str(&format!("{} rules: {} exported as SecRules, {} as approximate SecRules, {} not exportable. {} corpus cases.\n\n", rules.len(), exported, partial, rules.len() - exported - partial, cases.len()));

    s.push_str("## Rules\n\n");
    s.push_str("Each rule is a reason code that `check()` returns with its HTTP status and the byte offset where it stopped. When a request breaks several, the first one met reading left to right wins (SPEC.md §A10). \"Compat\" says how compat mode differs; most rules are the same in both modes.\n\n");
    for layer in LAYERS.iter() {
        s.push_str(&format!("### {}\n\n", layer_title(layer)));
        s.push_str("| Code | Rule | Why | Stops | Corpus | WAF export |\n|---|---|---|---|---|---|\n");
        for r in rules.iter().filter(|r| r.layer == *layer) {
            let mut rule = md_cell(&r.rule);
            if let Some(c) = &r.compat {
                rule.push_str(&format!(" *Compat: {}*", md_cell(c)));
            }
            rule.push_str(&format!(" (§{})", r.section));
            let stops: Vec<String> = attacks_for(&r.code, attacks).iter().map(|a| format!("[{}](#{})", md_cell(&a.name), a.slug)).collect();
            let rc: Vec<String> = rule_cases(&r.code, cases).iter().map(|c| c.case.id.clone()).collect();
            let mut export = export_label(r).to_string();
            if let Some(n) = &r.export_note {
                export.push_str(&format!(". {}", md_cell(n)));
            }
            s.push_str(&format!(
                "| <a id=\"{}\"></a>`{}` {} | {} | {} | {} | {} | {} |\n",
                r.code,
                r.code,
                r.status,
                rule,
                md_cell(&r.why),
                if stops.is_empty() { "-".to_string() } else { stops.join(", ") },
                if rc.is_empty() { "-".to_string() } else { rc.join(" ") },
                export
            ));
        }
        s.push('\n');
    }

    s.push_str("## Attacks and coverage\n\n");
    s.push_str("Published incidents and research classes, newest first, and the rules that refuse the request shape each needs. \"partial\" says what is left in the summary. Harness findings about specific products are not published here; their request shapes are covered by the mutation rows.\n\n");
    let mut dated: Vec<&Attack> = attacks.iter().filter(|a| a.kind == "incident" || a.kind == "class").collect();
    dated.sort_by(|a, b| b.date.cmp(&a.date).then(a.name.cmp(&b.name)));
    attack_table(&mut s, &dated);
    s.push_str("### Harness mutation shapes\n\nThe differential harness (`harness/mutate`) varies every corpus request in these ways; each variation is refused by the rules shown, or stays one reading.\n\n");
    let muts: Vec<&Attack> = attacks.iter().filter(|a| a.kind == "mutation").collect();
    attack_table(&mut s, &muts);
    s.push_str("### Outside these rules\n\n");
    let gaps: Vec<&Attack> = attacks.iter().filter(|a| a.kind == "gap").collect();
    attack_table(&mut s, &gaps);

    s.push_str("## The WAF export\n\n");
    s.push_str("```\nSecRuleEngine On\nInclude rules/modsecurity/exunique-strict.conf\n```\n\n");
    s.push_str("- All rules run in phase 1 (request headers) and deny with the rule's HTTP status. Each carries `tag:'exunique/<code>'` and `msg:'Exunique <code>'`.\n");
    s.push_str(&format!("- Ids are `{} + 10 × n + k`, n being the rule's number in the catalogue; renumber with your engine's tools if they collide with your own.\n", id_base));
    s.push_str("- Limits and the method list use the defaults of SPEC.md §A11. `forwarding_header` is off unless you set `tx.exunique_reject_forwarding=1` before the include; by default strip those fields at the gateway instead.\n");
    s.push_str("- Not exported: ");
    let none: Vec<String> = rules.iter().filter(|r| r.export != "secrule" && r.export != "partial").map(|r| format!("`{}`", r.code)).collect();
    s.push_str(&none.join(", "));
    s.push_str(". Put the sanitizer hop behind the WAF for the framing rules.\n\n");

    s.push_str("## rules.json\n\n");
    s.push_str("`version`, `id_base`, then `rules` (in catalogue order: `code`, `status`, `n`, `section`, `layer`, `rule`, `why`, `compat` or null, `export`, `export_note` or null, `secrules` with `strict` and `compat` arrays of rule texts, `attacks` as slugs, `cases`) and `attacks` (`slug`, `name`, `date`, `kind`, `covered`, `summary`, `refs`, `rules`, `cases`). ");
    s.push_str("A case is `id`, `title`, `path` (its corpus folder), `modes`, `expect`, `reason` or null, `request` (mkreq escapes, as in case.toml), `request_base64`, and for accepts `canonical_base64`.\n");
    s
}

fn attack_table(s: &mut String, list: &[&Attack]) {
    s.push_str("| Attack | Date | Covered | Rules | Corpus | References |\n|---|---|---|---|---|---|\n");
    for a in list.iter() {
        let mut name = format!("<a id=\"{}\"></a>**{}**", a.slug, md_cell(&a.name));
        if let Some(sum) = &a.summary {
            name.push_str(&format!(": {}", md_cell(sum)));
        }
        let rules: Vec<String> = a.rules.iter().map(|r| format!("[`{}`](#{})", r, r)).collect();
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            name,
            a.date.clone().unwrap_or_else(|| "-".to_string()),
            a.covered,
            if rules.is_empty() { "-".to_string() } else { rules.join(" ") },
            if a.cases.is_empty() { "-".to_string() } else { a.cases.join(" ") },
            if a.refs.is_empty() { "-".to_string() } else { md_cell(&a.refs.join("; ")) }
        ));
    }
    s.push('\n');
}

// ---- rules.json --------------------------------------------------------------------------------------------------

enum J {
    S(String),
    N(u64),
    Null,
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

fn js(s: &str) -> J {
    J::S(s.to_string())
}

fn jopt(s: &Option<String>) -> J {
    match s {
        Some(v) => js(v),
        None => J::Null,
    }
}

fn jlist(v: &[String]) -> J {
    J::A(v.iter().map(|x| js(x)).collect())
}

fn quote(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn emit(out: &mut String, j: &J, indent: usize) {
    match j {
        J::S(s) => quote(out, s),
        J::N(n) => out.push_str(&n.to_string()),
        J::Null => out.push_str("null"),
        J::A(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            if items.iter().all(|x| matches!(x, J::S(_) | J::N(_))) {
                out.push('[');
                for (i, x) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    emit(out, x, indent);
                }
                out.push(']');
                return;
            }
            out.push_str("[\n");
            for (i, x) in items.iter().enumerate() {
                out.push_str(&" ".repeat(indent + 2));
                emit(out, x, indent + 2);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&" ".repeat(indent));
            out.push(']');
        }
        J::O(fields) => {
            out.push_str("{\n");
            for (i, (k, v)) in fields.iter().enumerate() {
                out.push_str(&" ".repeat(indent + 2));
                quote(out, k);
                out.push_str(": ");
                emit(out, v, indent + 2);
                if i + 1 < fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&" ".repeat(indent));
            out.push('}');
        }
    }
}

fn case_json(c: &CorpusCase) -> J {
    let mut f: Vec<(&'static str, J)> = vec![
        ("id", js(&c.case.id)),
        ("title", js(&c.case.title)),
        ("path", js(&c.dir)),
        ("modes", js(&modes(&c.case))),
        ("expect", js(if c.case.expect == Expect::Accept { "accept" } else { "reject" })),
        ("reason", match c.case.reason {
            Some(r) => js(r.code()),
            None => J::Null,
        }),
        ("request", js(&c.case.source.clone().unwrap_or_else(|| escape::escape(&c.request)))),
        ("request_base64", js(&base64::encode(&c.request))),
    ];
    if let Some(canon) = &c.canonical {
        f.push(("canonical_base64", js(&base64::encode(canon))));
    }
    J::O(f)
}

fn rules_json(version: &str, id_base: u64, rules: &[Rule], attacks: &[Attack], cases: &[CorpusCase]) -> String {
    let mut rj = Vec::new();
    for r in rules.iter() {
        let stops: Vec<String> = attacks_for(&r.code, attacks).iter().map(|a| a.slug.clone()).collect();
        rj.push(J::O(vec![
            ("code", js(&r.code)),
            ("status", J::N(r.status as u64)),
            ("n", J::N(r.n as u64)),
            ("section", js(&format!("SPEC.md §{}", r.section))),
            ("layer", js(&r.layer)),
            ("rule", js(&r.rule)),
            ("why", js(&r.why)),
            ("compat", jopt(&r.compat)),
            ("export", js(&r.export)),
            ("export_note", jopt(&r.export_note)),
            ("secrules", J::O(vec![
                ("strict", jlist(&render_rules(r, Mode::Strict, id_base, version))),
                ("compat", jlist(&render_rules(r, Mode::Compat, id_base, version))),
            ])),
            ("attacks", jlist(&stops)),
            ("cases", J::A(rule_cases(&r.code, cases).iter().map(|c| case_json(c)).collect())),
        ]));
    }
    let mut aj = Vec::new();
    for a in attacks.iter() {
        aj.push(J::O(vec![
            ("slug", js(&a.slug)),
            ("name", js(&a.name)),
            ("date", jopt(&a.date)),
            ("kind", js(&a.kind)),
            ("covered", js(&a.covered)),
            ("summary", jopt(&a.summary)),
            ("refs", jlist(&a.refs)),
            ("rules", jlist(&a.rules)),
            ("cases", jlist(&a.cases)),
        ]));
    }
    let root = J::O(vec![
        ("generated_by", js("tools/rules from rules/catalogue.toml; do not edit")),
        ("version", js(version)),
        ("id_base", J::N(id_base)),
        ("rules", J::A(rj)),
        ("attacks", J::A(aj)),
    ]);
    let mut out = String::new();
    emit(&mut out, &root, 0);
    out.push('\n');
    out
}

// ---- SecRules ----------------------------------------------------------------------------------------------------

fn fill_status(rules: &mut [Rule]) {
    for r in rules.iter_mut() {
        if let Some(reason) = Reason::from_code(&r.code) {
            r.status = reason.status();
        }
    }
}

/// The rule texts of one rule in one mode, each a complete (possibly chained) SecRule.
fn render_rules(r: &Rule, mode: Mode, id_base: u64, version: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (k, s) in sec_for(r, mode).iter().enumerate() {
        let id = id_base + 10 * (r.n as u64) + k as u64;
        let links: Vec<&str> = s.split(" && ").collect();
        let mut text = String::new();
        for (li, link) in links.iter().enumerate() {
            let (vars, op, tfn) = parse_link(link).unwrap_or_else(|e| die(&e));
            let chain = if li + 1 < links.len() { ",chain" } else { "" };
            if li == 0 {
                text.push_str(&format!(
                    "SecRule {} {} \\\n    \"id:{},phase:1,deny,status:{},log,{},msg:'Exunique {}',tag:'exunique',tag:'exunique/{}',ver:'exunique/{}'{}\"",
                    vars, op, id, r.status, tfn, r.code, r.code, version, chain
                ));
            } else {
                text.push_str(&format!("\n    SecRule {} {} \\\n        \"{}{}\"", vars, op, tfn, chain));
            }
        }
        out.push(text);
    }
    out
}

fn secrules(version: &str, id_base: u64, rules: &[Rule], mode: Mode) -> String {
    let mut s = String::new();
    s.push_str(&format!("# Exunique {} rules for ModSecurity v3 and Coraza, {} mode.\n", version, mode.name()));
    s.push_str("# Generated by tools/rules from rules/catalogue.toml: edit the catalogue, then run `make rules`.\n#\n");
    s.push_str("# An approximation of Exunique's check() without its proof: a WAF sees the request after its server parsed it.\n");
    s.push_str("# Framing rules can't be expressed here; put the Exunique sanitizer hop behind the WAF for those. RULES.md lists\n");
    s.push_str("# where each rule differs from check(). Limits and methods are SPEC.md §A11's defaults.\n#\n");
    s.push_str("# Not exported:\n");
    for r in rules.iter().filter(|r| r.export != "secrule" && r.export != "partial") {
        let why = match r.export.as_str() {
            "framing" => "needs the raw bytes",
            "state" => "compares parameters with each other",
            "config" => "depends on your profile",
            _ => "set the server's own limit",
        };
        s.push_str(&format!("#   {} ({})\n", r.code, why));
    }
    s.push_str("\n# Set tx.exunique_reject_forwarding=1 before this file to refuse client-sent forwarding fields.\n");
    s.push_str(&format!(
        "SecRule &TX:EXUNIQUE_REJECT_FORWARDING \"@eq 0\" \\\n    \"id:{},phase:1,pass,nolog,t:none,setvar:tx.exunique_reject_forwarding=0,ver:'exunique/{}'\"\n",
        id_base, version
    ));
    for r in rules.iter() {
        let texts = render_rules(r, mode, id_base, version);
        if texts.is_empty() {
            continue;
        }
        s.push_str(&format!("\n# {} (SPEC.md §{}): {}\n", r.code, r.section, r.rule));
        if r.export == "partial" {
            if let Some(n) = &r.export_note {
                s.push_str(&format!("# Approximate: {}\n", n));
            }
        }
        for t in texts.iter() {
            s.push_str(t);
            s.push('\n');
        }
    }
    s
}

