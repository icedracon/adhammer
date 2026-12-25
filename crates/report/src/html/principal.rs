use super::{about::table, e, fold};
use crate::sanitize_svg;
use std::fmt::Write;

// Only consume the small vocabulary produced by graph_bh::to_svg. Never splice arbitrary
// elements, styles or attributes from the supplied SVG into the HTML document.
fn decode(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    tag.split_once(&format!(" {name}=\""))?
        .1
        .split_once('"')
        .map(|(v, _)| v)
}

fn title(body: &str) -> Option<String> {
    Some(decode(
        body.strip_prefix("<title>")?.split_once("</title>")?.0,
    ))
}

pub(super) fn graph(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let svg = sanitize_svg(input);
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for (offset, _) in svg.match_indices('<') {
        let Some((tag, body)) = svg[offset + 1..].split_once('>') else {
            continue;
        };
        if !tag.starts_with("line ") && !tag.starts_with("g ") {
            continue;
        }
        let Some(label) = title(body) else {
            continue;
        };
        if let Some(sid) = attr(tag, "data-sid") {
            let (principal, tier) = label.rsplit_once(" · tier0=").unwrap_or((&label, ""));
            let name = principal.rsplit_once(" · ").map_or(principal, |(n, _)| n);
            nodes.push([name.to_owned(), decode(sid), tier.to_owned()]);
        } else if let (Some(from), Some(to)) = (attr(tag, "data-from"), attr(tag, "data-to")) {
            edges.push([label, decode(from), decode(to)]);
        }
    }
    if nodes.is_empty() && edges.is_empty() {
        return "<p>The graph could not be read. See the audit JSON for its source.</p>".into();
    }
    let mut body = String::new();
    if let Some((footer, _)) = svg
        .split_once(r#"<text class="bh-footer""#)
        .and_then(|(_, s)| s.split_once('>'))
        .and_then(|(_, s)| s.split_once("</text>"))
    {
        write!(
            body,
            r#"<p class="muted bh-caption">{}</p>"#,
            e(&decode(footer))
        )
        .unwrap();
    }
    let label = format!(
        "Principal graph · {}, {}",
        super::number(nodes.len(), "principal"),
        super::number(edges.len(), "link")
    );
    body.push_str(&table(["Principal", "SID", "Tier 0"], nodes));
    body.push_str(&table(["Link", "From SID", "To SID"], edges));
    fold(&label, &body, "principals")
}
