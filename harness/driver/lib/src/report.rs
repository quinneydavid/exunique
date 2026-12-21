//! JSON and Markdown report formatting for differential harness runs.

use safereq_support::json::JsonWriter;

use crate::classify::{Class, DiffField};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleSummary {
    Accept,
    Reject { reason: String, status: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    pub id: String,
    pub title: String,
    pub op: Option<String>,
    pub oracle: OracleSummary,
    pub target_status: String,
    pub captures: usize,
    pub class: Class,
    pub differs: Vec<DiffField>,
    pub byte_identical: bool,
    pub forwarded_b64: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetReport {
    pub name: String,
    pub results: Vec<CaseResult>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ClassCounts {
    agree_accept: usize,
    byte_identical: usize,
    agree_reject: usize,
    over_reject: usize,
    over_accept: usize,
    split: usize,
    partial: usize,
    divergent: usize,
}

impl ClassCounts {
    fn record(&mut self, r: &CaseResult) {
        match r.class {
            Class::AgreeAccept => {
                self.agree_accept += 1;
                if r.byte_identical {
                    self.byte_identical += 1;
                }
            }
            Class::AgreeReject => self.agree_reject += 1,
            Class::OverReject => self.over_reject += 1,
            Class::OverAccept => self.over_accept += 1,
            Class::Split => self.split += 1,
            Class::Partial => self.partial += 1,
            Class::Divergent => self.divergent += 1,
        }
    }

    fn total(&self) -> usize {
        self.agree_accept
            + self.agree_reject
            + self.over_reject
            + self.over_accept
            + self.split
            + self.partial
            + self.divergent
    }
}

/// Renders `DIR/<target>.json`.
pub fn format_target_json(results: &[CaseResult]) -> String {
    let mut w = JsonWriter::new();
    w.begin_array();
    for r in results {
        w.begin_object();

        w.key("id");
        w.str(&r.id);

        w.key("title");
        w.str(&r.title);

        if let Some(op) = &r.op {
            w.key("op");
            w.str(op);
        }

        w.key("oracle");
        w.begin_object();
        match &r.oracle {
            OracleSummary::Accept => {
                w.key("verdict");
                w.str("accept");
            }
            OracleSummary::Reject { reason, status } => {
                w.key("verdict");
                w.str("reject");
                w.key("reason");
                w.str(reason);
                w.key("status");
                w.u64(*status as u64);
            }
        }
        w.end_object();

        w.key("target_status");
        w.str(&r.target_status);

        w.key("captures");
        w.u64(r.captures as u64);

        w.key("class");
        w.str(r.class.as_str());

        w.key("differs");
        w.begin_array();
        for d in &r.differs {
            w.str(d.as_str());
        }
        w.end_array();

        w.key("byte_identical");
        w.bool(r.byte_identical);

        if r.class.records_forwarded() {
            w.key("forwarded_b64");
            w.begin_array();
            for b64 in &r.forwarded_b64 {
                w.str(b64);
            }
            w.end_array();
        }

        w.end_object();
    }
    w.end_array();
    let mut s = w.finish();
    s.push('\n');
    s
}

fn push_table_header(out: &mut String, first_col: &str) {
    out.push_str(&format!(
        "| {} | agree-accept | byte_identical | agree-reject | over-reject | over-accept | split | partial | divergent |\n",
        first_col
    ));
    out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
}

fn push_table_row(out: &mut String, label: &str, c: &ClassCounts) {
    out.push_str(&format!(
        "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
        label,
        c.agree_accept,
        c.byte_identical,
        c.agree_reject,
        c.over_reject,
        c.over_accept,
        c.split,
        c.partial,
        c.divergent
    ));
}

/// Renders `DIR/summary.md`: counts per target separately for corpus cases and for mutations,
/// counts per mutation operator, and per-target lists of `over-accept`, `split`, and `divergent`
/// case IDs (with differing fields).
pub fn format_summary_md(reports: &[TargetReport]) -> String {
    let mut out = String::new();
    out.push_str("# SafeReq Differential Harness Summary\n\n");

    let has_mutations = reports
        .iter()
        .any(|rep| rep.results.iter().any(|r| r.op.is_some()));

    out.push_str("## Corpus\n\n");
    push_table_header(&mut out, "target");
    for report in reports {
        let mut counts = ClassCounts::default();
        for r in &report.results {
            if r.op.is_none() {
                counts.record(r);
            }
        }
        push_table_row(&mut out, &report.name, &counts);
    }

    if has_mutations {
        out.push_str("\n## Mutations\n\n");
        push_table_header(&mut out, "target");
        for report in reports {
            let mut counts = ClassCounts::default();
            for r in &report.results {
                if r.op.is_some() {
                    counts.record(r);
                }
            }
            push_table_row(&mut out, &report.name, &counts);
        }

        out.push_str("\n## Mutations by operator\n\n");
        push_table_header(&mut out, "operator");

        // Gather distinct operators in canonical OPERATORS order, followed by any extra sorted.
        let mut op_names: Vec<String> = Vec::new();
        for &known in &mutate::OPERATORS {
            let present = reports.iter().any(|rep| {
                rep.results
                    .iter()
                    .any(|r| r.op.as_deref() == Some(known))
            });
            if present {
                op_names.push(known.to_string());
            }
        }
        let mut extras: Vec<String> = Vec::new();
        for rep in reports {
            for r in &rep.results {
                if let Some(op) = &r.op {
                    if !op_names.iter().any(|k| k == op) && !extras.iter().any(|k| k == op) {
                        extras.push(op.clone());
                    }
                }
            }
        }
        extras.sort();
        op_names.extend(extras);

        for op in &op_names {
            let mut counts = ClassCounts::default();
            for rep in reports {
                for r in &rep.results {
                    if r.op.as_deref() == Some(op.as_str()) {
                        counts.record(r);
                    }
                }
            }
            if counts.total() > 0 {
                push_table_row(&mut out, op, &counts);
            }
        }
    }

    for report in reports {
        out.push_str(&format!("\n## {}\n\n", report.name));
        let mut any = false;
        for r in &report.results {
            match r.class {
                Class::OverAccept => {
                    any = true;
                    out.push_str(&format!("- `{}` (over-accept)\n", r.id));
                }
                Class::Split => {
                    any = true;
                    out.push_str(&format!("- `{}` (split)\n", r.id));
                }
                Class::Partial => {
                    any = true;
                    out.push_str(&format!("- `{}` (partial)\n", r.id));
                }
                Class::Divergent => {
                    any = true;
                    let mut fields = String::new();
                    for (idx, d) in r.differs.iter().enumerate() {
                        if idx > 0 {
                            fields.push_str(", ");
                        }
                        fields.push_str(d.as_str());
                    }
                    out.push_str(&format!("- `{}` (divergent: {})\n", r.id, fields));
                }
                _ => {}
            }
        }
        if !any {
            out.push_str("- (none)\n");
        }
    }

    out
}
