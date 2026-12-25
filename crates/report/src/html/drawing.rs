use super::{e, fold, no_map, number, shorten};
use crate::{fix_words, AttackPath, Finding, Report, Step};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const GLYPHS: &str = r##"<svg width="0" height="0" aria-hidden="true" class="defs">
<defs>
<g id="account"><circle cy="-5" r="3.5"/><path d="M-7 8v-2a7 5 0 0 1 14 0v2Z"/></g>
<g id="group"><use href="#account" x="-3"/><path d="M4-8a3.5 3.5 0 0 1 0 7M6 1q5 1 5 7H7"/></g>
<g id="machine"><rect x="-9" y="-8" width="18" height="6" rx="1"/><rect x="-9" y="2" width="18" height="6" rx="1"/><path d="M3-5h3M3 5h3"/></g>
<rect id="object" x="-7" y="-7" width="14" height="14" rx="2"/>
<path id="target" d="M0-10L8-7V0Q8 6 0 10Q-8 6-8 0V-7Z M0-3v5"/>
<path id="arrow" d="M-32-5l11 5-11 5z"/>
<g id="cut"><rect x="-12" y="-9" width="24" height="18"/><path d="M-10 12L0-12M0 12L10-12"/></g>
</defs></svg>"##;

pub(crate) type Types = BTreeMap<String, &'static str>;

struct Link<'a> {
    step: &'a Step,
    uses: BTreeSet<usize>,
    nearest: usize,
    id: usize,
}

fn key(step: &Step) -> (&str, &str, &str) {
    let from = if step.from_sid.is_empty() {
        &step.from
    } else {
        &step.from_sid
    };
    let to = if step.to_sid.is_empty() {
        &step.to
    } else {
        &step.to_sid
    };
    (from, step.edge, to)
}

fn index_paths(paths: &[AttackPath]) -> (Vec<Vec<usize>>, Vec<Link<'_>>) {
    let mut unique = BTreeMap::new();
    for (i, path) in paths.iter().enumerate() {
        for (distance, step) in path.steps.iter().rev().enumerate() {
            let link = unique.entry(key(step)).or_insert_with(|| Link {
                step,
                uses: BTreeSet::new(),
                nearest: distance,
                id: 0,
            });
            link.uses.insert(i);
            link.nearest = distance.min(link.nearest);
        }
    }
    let mut links: Vec<_> = unique.into_values().collect();
    links.sort_by_key(|link| {
        let s = link.step;
        (
            Reverse(link.uses.len()),
            link.nearest,
            s.edge,
            &s.from,
            &s.to,
            key(s),
        )
    });
    let order: BTreeMap<_, _> = links
        .iter()
        .enumerate()
        .map(|(i, link)| (key(link.step), i))
        .collect();
    let routes = paths
        .iter()
        .map(|p| p.steps.iter().map(|s| order[&key(s)]).collect())
        .collect();
    (routes, links)
}

fn rows_for(routes: &[Vec<usize>]) -> (Vec<&[usize]>, usize) {
    let mut order: Vec<_> = routes
        .iter()
        .filter(|r| !r.is_empty())
        .map(Vec::as_slice)
        .collect();
    order.sort_by_key(|r| (!r.contains(&0), Reverse(r.len())));
    // A path starting midway down a longer route is already drawn.
    let mut rows: Vec<&[usize]> = Vec::new();
    for route in &order {
        if !rows.iter().any(|r| r.ends_with(route)) {
            rows.push(route);
            if rows.len() == 6 {
                break;
            }
        }
    }
    let shown = order
        .iter()
        .filter(|r| rows.iter().any(|row| row.ends_with(r)))
        .count();
    let mut position = BTreeMap::new();
    for row in &rows {
        for &k in row.iter().rev() {
            let next = position.len();
            position.entry(k).or_insert(next);
        }
    }
    rows.sort_by_key(|r| r.iter().rev().map(|k| position[k]).collect::<Vec<_>>());
    (rows, shown)
}

fn names(template: &str, s: &Step) -> String {
    // Interpolate once. A principal can itself contain "{from}" or "{to}".
    let mut result = String::new();
    for part in template.split_inclusive('}') {
        if let Some(before) = part.strip_suffix("{from}") {
            result.push_str(before);
            result.push_str(&s.from);
        } else if let Some(before) = part.strip_suffix("{to}") {
            result.push_str(before);
            result.push_str(&s.to);
        } else {
            result.push_str(part);
        }
    }
    result
}

fn examples(paths: &[AttackPath], ids: impl Iterator<Item = usize>, count: usize) -> String {
    let sample: Vec<_> = ids.take(3).map(|i| &paths[i]).collect();
    if (2..=3).contains(&count) && sample.iter().all(|p| p.target == sample[0].target) {
        let (last, rest) = sample.split_last().unwrap();
        let names = rest
            .iter()
            .map(|p| p.principal.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return e(&format!(
            "From {names} and {} to {}.",
            last.principal, last.target
        ));
    }
    let mut names: Vec<_> = sample
        .iter()
        .map(|p| format!("{} → {}", p.principal, p.target))
        .collect();
    if count > sample.len() {
        names.push(format!("{} more", count - sample.len()));
    }
    e(&names.join(", "))
}

fn first_advice(link: &Link, total: usize) -> String {
    let s = link.step;
    let words = fix_words::link(s.edge);
    let title = names(
        words.as_ref().map_or("Review {from} → {to}.", |w| w.start),
        s,
    );
    let n = link.uses.len();
    let count = if total == 1 {
        "The only listed path uses this link.".into()
    } else if total == n {
        format!("All {total} listed paths use this link.")
    } else {
        format!(
            "{n} of the {total} listed paths {} this link.",
            if n == 1 { "uses" } else { "use" }
        )
    };
    let verb = words.map_or(s.edge, |w| w.verb);
    let relation = if verb.starts_with(char::is_lowercase) {
        format!("{} {verb} {}", s.from, s.to)
    } else {
        format!("{} → {} ({verb})", s.from, s.to)
    };
    format!(
        r#"<h1>{}</h1><p class="lead"><strong>{count}</strong> <span>{}.</span></p>"#,
        e(&title),
        e(&relation)
    )
}

fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    format!(
        "{}{}.",
        first.to_uppercase(),
        chars.as_str().trim_end_matches('.')
    )
}

fn answer(link: &Link, paths: &[AttackPath]) -> String {
    let s = link.step;
    let advice = if let Some(words) = fix_words::link(s.edge) {
        names(words.fix, s)
    } else {
        let mut text = "Check who relies on this link before making changes.".to_string();
        if !s.mitigation.is_empty() {
            text.push(' ');
            text.push_str(&sentence(s.mitigation));
        }
        text
    };
    let id = link.id;
    let state = if id == 0 { " current" } else { "" };
    let back = if id == 0 {
        ""
    } else {
        r#"<button type="button" class="link js back">Back to first link</button>"#
    };
    let left = paths.len() - link.uses.len();
    let remaining = if left == 0 {
        "No other listed paths would remain.".into()
    } else {
        format!(
            "<b>{left} still open</b> · {}",
            examples(
                paths,
                (0..paths.len()).filter(|i| !link.uses.contains(i)),
                left
            )
        )
    };
    format!(
        r#"<div class="answer choice{state}" data-choice="{id}">
    <div><h3>Cut {} → {}</h3>
    <p><b>{} would break</b></p><p>{}</p>
    <p class="muted">{remaining}</p>{back}</div>
    <div><h3>Before removing this link</h3><p>{}</p>
    <p class="muted"><b>{}</b> · {}</p></div></div>"#,
        e(&s.from),
        e(&s.to),
        number(link.uses.len(), "path"),
        examples(paths, link.uses.iter().copied(), link.uses.len()),
        e(&advice),
        e(s.edge),
        e(&sentence(s.impact))
    )
}

fn node(name: &str, kind: &str, x: &str, y: usize, vertical: bool, joined: bool) -> String {
    let loc = if vertical {
        r#"x="34" y="5" text-anchor="start""#
    } else if joined {
        r#"x="-32" y="43" text-anchor="start""#
    } else {
        r#"y="43""#
    };
    let label = if let Some((first, rest)) = name
        .split_once(' ')
        .filter(|_| !vertical && name.chars().count() > 14)
    {
        format!(
            r#"{}<tspan x="{}" dy="16">{}</tspan>"#,
            e(&shorten(first, 13)),
            if joined { -32 } else { 0 },
            e(&shorten(rest, 14))
        )
    } else {
        e(&shorten(name, if vertical { 22 } else { 16 }))
    };
    format!(
        r##"<svg x="{x}" y="{y}" class="node {kind}" aria-hidden="true"><title>{}</title>
    <circle r="21"/><use href="#{kind}"/><text {loc}>{label}</text></svg>"##,
        e(name)
    )
}

fn kind(name: &str, sid: &str, target: bool, types: &Types) -> &'static str {
    if name.ends_with('$') && types.get(sid) != Some(&"account") {
        "machine"
    } else if target {
        "target"
    } else {
        types.get(sid).copied().unwrap_or("object")
    }
}

fn caption(link: &Link, vertical: bool, branch: bool) -> String {
    let text = fix_words::link(link.step.edge).map_or(link.step.edge, |w| w.label);
    let style = if branch { "caption branch" } else { "caption" };
    format!(
        r#"<foreignObject y="{}" width="100%" height="48"><div class="{style}">{}</div></foreignObject>"#,
        if vertical { -46 } else { -64 },
        e(text)
    )
}

fn edge_group(link: &Link, geometry: String, body: String) -> String {
    let s = link.step;
    let label = e(&format!(
        "{} → {}, {}, {}",
        s.from,
        s.to,
        s.edge,
        number(link.uses.len(), "path")
    ));
    let active = if link.id == 0 { " selected" } else { "" };
    format!(
        r#"<svg {geometry} class="edge{active}" data-edge="{}" aria-label="{label}"><title>{label}</title>{body}</svg>"#,
        link.id
    )
}

fn horizontal_edge(link: &Link, x: usize, y: usize, width: usize, branch: bool) -> String {
    let n = link.uses.len();
    let tip = if branch {
        ""
    } else {
        r##"<use href="#arrow" x="100%"/>"##
    };
    let end = if branch { 44 } else { 30 };
    let geometry = format!(r#"x="{x}%" y="{y}" width="{width}%""#);
    let body = format!(
        r##"<line x1="{}" x2="100%" transform="translate(-{end})" stroke-width="{}"/>
    {tip}<use class="slash" x="50%" href="#cut"/>{}
    <text class="volume" x="50%" y="29">{}</text>
    <rect class="focus" x="50%" transform="translate(-28)" y="-15" width="56" height="30" rx="5"/>
    <rect class="hit" x="13%" y="-48" width="74%" height="80" rx="4"/>"##,
        22 + end,
        7.min(1 + 2 * n),
        caption(link, false, branch),
        number(n, "path")
    );
    edge_group(link, geometry, body)
}

fn narrow(row: &[usize], links: &[Link], types: &Types) -> String {
    let mut out = format!(
        r#"<svg class="narrow drawing" width="100%" height="{}" aria-label="Access path">"#,
        54 + 108 * row.len()
    );
    for (i, &k) in row.iter().enumerate() {
        let link = &links[k];
        let s = link.step;
        let y = 27 + i * 108;
        out.push_str(&node(
            &s.from,
            kind(&s.from, &s.from_sid, false, types),
            "26",
            y,
            true,
            false,
        ));
        let n = link.uses.len();
        let body = format!(
            r##"<line y1="-33" y2="24" stroke-width="{}"/>
        <use href="#arrow" transform="translate(0 54) rotate(90)"/><use class="slash" href="#cut" transform="rotate(90)"/>
        {}<text class="volume" x="34" y="17">{}</text>
        <rect class="focus" x="-18" y="-24" width="36" height="48" rx="5"/>
        <rect x="-23" y="-28" width="97%" height="56" class="hit" rx="4"/>"##,
            7.min(1 + n * 2),
            caption(link, true, false),
            number(n, "path")
        );
        out.push_str(&edge_group(link, format!(r#"x="26" y="{}""#, y + 54), body));
    }
    let last = links[*row.last().unwrap()].step;
    out.push_str(&node(
        &last.to,
        kind(&last.to, &last.to_sid, true, types),
        "26",
        27 + row.len() * 108,
        true,
        false,
    ));
    out.push_str("</svg>");
    out
}

fn wide(rows: &[&[usize]], links: &[Link], types: &Types) -> String {
    let mut edges = String::new();
    let mut nodes = String::new();
    let mut seen = BTreeSet::new();
    let target = |row: &[usize]| key(links[*row.last().unwrap()].step).2;
    for first in rows {
        if !seen.insert(target(first)) {
            continue;
        }
        let mut depth = 0;
        let mut spans: BTreeMap<&[usize], (usize, usize)> = BTreeMap::new();
        let mut order = Vec::new();
        // Each shared suffix has one node, centered between its first and last incoming rows.
        for (i, row) in rows
            .iter()
            .enumerate()
            .filter(|(_, row)| target(row) == target(first))
        {
            depth = depth.max(row.len());
            for offset in 0..=row.len() {
                let suffix = &row[offset..];
                spans
                    .entry(suffix)
                    .or_insert_with(|| {
                        order.push(suffix);
                        (i, i)
                    })
                    .1 = i;
            }
        }
        let pitch = 78 / depth;
        let center = |route: &[usize]| {
            let (a, b) = spans[route];
            46 + 53 * (a + b)
        };
        let mut incoming: BTreeMap<&[usize], Vec<usize>> = BTreeMap::new();
        for &route in &order {
            if let Some((_, tail)) = route.split_first() {
                incoming.entry(tail).or_default().push(center(route));
            }
        }
        for route in order {
            let x = 89 - pitch * route.len();
            let y = center(route);
            let starts = incoming.get(route).map_or(&[][..], Vec::as_slice);
            let joined = starts.len() > 1;
            let (name, sid, target) = if let Some(&k) = route.first() {
                (&links[k].step.from, &links[k].step.from_sid, false)
            } else {
                let last = links[*first.last().unwrap()].step;
                (&last.to, &last.to_sid, true)
            };
            nodes.push_str(&node(
                name,
                kind(name, sid, target, types),
                &format!("{x}%"),
                y,
                false,
                joined,
            ));
            if joined {
                let top = *starts.iter().min().unwrap() as isize - y as isize;
                let bottom = *starts.iter().max().unwrap() as isize - y as isize;
                write!(edges,r##"<svg x="{x}%" y="{y}" class="join"><path d="M-44 {top}V{bottom}M-44 0h14"/><use href="#arrow"/></svg>"##).unwrap();
            }
            if let Some((&k, tail)) = route.split_first() {
                edges.push_str(&horizontal_edge(
                    &links[k],
                    x,
                    y,
                    pitch,
                    incoming[tail].len() > 1,
                ));
            }
        }
    }
    format!(
        r#"<svg class="wide drawing" width="100%" height="{}" aria-label="Access paths">{edges}{nodes}</svg>"#,
        rows.len() * 106 + 6
    )
}

pub(super) fn map_section(report: &Report, findings: &[&Finding], types: &Types) -> String {
    let paths = &report.top_paths;
    let (routes, mut links) = index_paths(paths);
    if links.is_empty() || report.coverage.is_empty() {
        return no_map(report, findings);
    }
    let (rows, shown) = rows_for(&routes);
    let visible: BTreeSet<_> = rows.iter().flat_map(|row| row.iter().copied()).collect();
    let mut answers = String::new();
    for (id, &k) in visible.iter().enumerate() {
        links[k].id = id;
        answers.push_str(&answer(&links[k], paths));
    }
    let (wide, layout) = if rows.iter().all(|row| row.len() <= 3) {
        (wide(&rows, &links, types), "")
    } else {
        (String::new(), " stacked")
    };
    let mut tracks = rows.iter().map(|row| narrow(row, &links, types));
    let mut narrow = tracks.next().unwrap();
    let rest = tracks.collect::<String>();
    if rows.len() > 2 {
        narrow.push_str(&fold(
            &format!("Show {} more paths", rows.len() - 1),
            &rest,
            "",
        ));
    } else {
        narrow.push_str(&rest);
    }
    let hint = if shown < paths.len() {
        format!("Drawing shows {shown} of {} paths.", paths.len())
    } else if paths.len() > 1 {
        "Thicker lines carry more paths.".into()
    } else {
        String::new()
    };
    let action = if visible.len() > 1 {
        r#"<span class="js">Select a link to preview a cut. </span>"#
    } else {
        ""
    };
    format!(
        r##"{}
    <div class="map"><div class="mapbar"><h3>Access paths</h3>
    <span class="muted">{action}{hint}</span>
    <a href="#paths">Text view ↓</a></div>{GLYPHS}
    <div class="routes{layout}">{wide}{narrow}</div>
    <div class="answers" aria-live="polite" aria-atomic="true">{answers}</div></div>"##,
        first_advice(&links[0], paths.len())
    )
}
