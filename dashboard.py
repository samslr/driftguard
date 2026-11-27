"""Server-rendered views for the local DriftGuard operations console."""

import html
from pathlib import Path
from urllib.parse import urlencode


TITLE = "Intelligent Software Configuration Drift Detection and Automated Remediation Platform"


def esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def service_url(service_id):
    return "/service?" + urlencode({"id": service_id})


def stamp(value):
    if not value:
        return '<span class="muted">Not scanned yet</span>'
    text = str(value).replace("T", " ").replace("+00:00", " UTC")
    return f'<time datetime="{esc(value)}">{esc(text)}</time>'


def pill(value):
    label = str(value or "Unknown")
    tones = {
        "in sync": "good", "verified": "good", "success": "good", "succeeded": "good",
        "completed": "good", "on": "good", "low": "info", "auto-remediate": "info",
        "medium": "warn", "drift detected": "warn", "drift": "warn",
        "approval required": "warn", "critical": "danger", "high": "danger",
        "error": "danger", "invalid json": "danger", "missing file": "danger",
        "missing": "danger", "invalid": "danger", "partial": "danger", "failed": "danger",
        "rollback recovered": "warn", "recovery failed": "danger",
    }
    tone = tones.get(label.lower(), "neutral")
    return f'<span class="pill {tone}">{esc(label)}</span>'


def hidden(name, value):
    return f'<input type="hidden" name="{esc(name)}" value="{esc(value)}">'


def form(action, token, service="", **fields):
    fields = {"token": token, "service": service, **fields}
    inputs = "".join(hidden(name, value) for name, value in fields.items())
    return f'<form method="post" action="/{action}">{inputs}'


def action(name, label, token, service="", *, primary=False, disabled=False, **fields):
    button_class = "btn primary" if primary else "btn"
    return (form(name, token, service, **fields)
            + f'<button class="{button_class}" type="submit" {"disabled" if disabled else ""}>'
            + esc(label) + "</button></form>")


def table(headings, rows, empty):
    body = "".join(rows)
    if not body:
        return f'<p class="empty">{esc(empty)}</p>'
    head = "".join(f'<th scope="col">{esc(label)}</th>' for label in headings)
    return (f'<div class="table-wrap" tabindex="0"><table><thead><tr>{head}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def head(title, subtitle="", link=""):
    desc = f"<p>{esc(subtitle)}</p>" if subtitle else ""
    return (f'<div class="section-head"><div><h2>{esc(title)}</h2>{desc}</div>'
            f'{link}</div>')


def metric(label, number, note):
    return (f'<div class="metric"><div class="metric-label">{esc(label)}</div>'
            f'<strong>{esc(number)}</strong><span>{esc(note)}</span></div>')


def chart(title, counts, empty, severity=False):
    total = sum(counts.values())
    if not total:
        return head(title) + f'<p class="empty">{esc(empty)}</p>'
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ordered = (sorted(counts.items(), key=lambda pair: severity_order.get(pair[0].lower(), 4))
               if severity else counts.items())
    bars = []
    for label, count in ordered:
        tone = {"critical": "red", "high": "red", "medium": "gold"}.get(label.lower(), "")
        bars.append(f'<div class="bar-row"><span>{esc(label)}</span><strong>{count}</strong>'
                    f'<progress class="{tone}" aria-label="{esc(label)} out of {total}" '
                    f'max="{total}" value="{count}">{count} of {total}</progress></div>')
    return head(title) + '<div class="bars">' + "".join(bars) + "</div>"


def service_list(state):
    incidents = state["incidents"]
    cards = []
    for service in state["services"]:
        sid = service["id"]
        count = sum(incident["service"] == sid for incident in incidents)
        target = esc(service_url(sid))
        cards.append(f'''<article class="service-card">
            <div class="service-line"><span class="file-icon" aria-hidden="true">{{ }}</span>
            {pill(service["status"])}</div>
            <h3><a href="{target}">{esc(service["name"])}</a></h3>
            <code class="filename">{esc(service["filename"])}</code>
            <p class="card-detail">{esc(service["detail"])}</p>
            <dl class="facts"><div><dt>Active baseline</dt><dd>v{esc(service["version"])}</dd></div>
            <div><dt>Open incidents</dt><dd>{count}</dd></div></dl>
            <a class="service-link" href="{target}">Open service <span aria-hidden="true">↗</span></a>
            </article>''')
    return ('<section id="services" aria-labelledby="services-title"><div class="section-head">'
            '<h2 id="services-title">Monitored services</h2></div>'
            '<div class="service-grid">' + "".join(cards) + '</div></section>')


def controls(state, token):
    items = (
        ("scheduler", "Scheduled scans", "Scan all managed services every 15 seconds.",
         "Start scheduler", "Stop scheduler"),
        ("automatic", "Automatic remediation", "Apply and verify settings with an Auto-remediate rule.",
         "Enable auto-remediation", "Disable auto-remediation"),
        ("gateway_health", "Gateway health verification",
         "Check the local gateway before each fix and verify the configuration it loads afterward.",
         "Enable health verification", "Disable health verification"),
    )
    rows = []
    for key, title, description, enable, disable in items:
        enabled = state.get(key, False)
        control = action(key, disable if enabled else enable, token, enabled=int(not enabled))
        rows.append(f'<div class="control-row"><div><h3>{title} {pill("On" if enabled else "Off")}</h3>'
                    f'<p>{description}</p></div>{control}</div>')
    return '<section class="panel">' + head("Automation controls") + "".join(rows) + '</section>'


def recent_scans(records, names):
    rows = (f'<tr><td>{stamp(row["time"])}</td><td>{esc(names.get(row["service"], row["service"]))}</td>'
            f'<td>{esc(row["source"])}</td><td>{pill(row["status"])}</td>'
            f'<td>{esc(row["count"]) if row["count"] is not None else "—"}</td>'
            f'<td>{esc(row["details"])}</td></tr>' for row in records)
    return ('<section class="panel">' + head("Latest scan results")
            + table(("Detected at", "Service", "Trigger", "Result", "Differences", "Details"),
                    rows, "Run a scan to record the first result.") + "</section>")


def operations(records, names, token, service=None):
    def row(op):
        sid = op["service"]
        title = esc(names.get(sid, sid))
        control = ""
        if op["rollback_available"]:
            if service:
                control = action("rollback", "Roll back", token, sid, operation=op["id"])
            else:
                control = f'<a class="text-link" href="{esc(service_url(sid))}#operations">View snapshot</a>'
        return (f'<tr><td>{stamp(op["time"])}</td><td>{title}</td><td>{esc(op["action"])}</td>'
                f'<td>{pill(op["status"])}</td><td>{esc(op["details"])}</td><td>{control}</td></tr>')

    subtitle = "Rollback restores the complete pre-fix file from the selected snapshot." if service else ""
    return ('<section class="panel" id="operations">' + head("Remediation history", subtitle)
            + table(("Time", "Service", "Action", "Outcome", "Verification details", "Snapshot"),
                    (row(op) for op in records), "Completed fixes and rollback attempts will appear here.")
            + "</section>")


def audit_timeline(records, names):
    export = '<a class="btn" href="/audit.csv" download>Export audit CSV</a>'
    items = []
    for event in records:
        service = names.get(event["service"], event["service"])
        scope = f'<span class="scope">{esc(service)}</span>' if service else ""
        items.append(f'<li><div class="event-top"><strong>{esc(event["action"])}</strong>'
                     f'{scope}{stamp(event["time"])}</div><p>{esc(event["details"])}</p></li>')
    events = ('<ol class="timeline">' + "".join(items) + '</ol>' if items
              else '<p class="empty">Scan or update a configuration to record an event.</p>')
    return '<section class="panel" id="audit">' + head("Audit timeline", link=export) + events + "</section>"


def overview(state, token, names):
    incidents = state["incidents"]
    pending = [row for row in incidents if row["policy"] == "Approval required"]
    metrics = (metric("Monitored services", len(names), "Managed JSON files")
               + metric("Open incidents", len(incidents), "Unresolved settings")
               + metric("Pending approvals", len(pending), "Settings requiring review")
               + metric("Recorded scans", state["scan_total"], "Service scan results"))
    pending_rows = (
        f'<tr><td>{esc(names.get(row["service"], row["service"]))}</td>'
        f'<td><code>{esc(row["path"])}</code></td><td>{pill(row["severity"])}</td>'
        f'<td>{stamp(row["detected"])}</td><td><a class="text-link" '
        f'href="{esc(service_url(row["service"]))}#diff">Review setting</a></td></tr>' for row in pending)
    approvals = (head("Pending approvals")
                 + table(("Service", "Setting path", "Severity", "First detected", "Review"),
                         pending_rows, "No settings are waiting for approval."))
    severity_chart = chart("Open incidents by severity", state["severity_counts"],
                           "No open incidents.", severity=True)
    outcome_chart = chart("Operation outcomes", state["outcome_counts"],
                          "Outcomes appear after a remediation or rollback.")
    return (f'<div class="hero"><div><h1>Operations overview</h1>'
            f'<p>Configuration health across your managed services.</p></div>'
            f'{action("scan", "Run scan", token, primary=True)}</div>'
            f'<section class="metrics" aria-label="Workspace metrics">{metrics}</section>'
            + service_list(state) + controls(state, token)
            + f'<div class="split"><section class="panel">{severity_chart}</section>'
              f'<section class="panel">{outcome_chart}</section></div>'
            + f'<section class="panel">{approvals}</section>'
            + recent_scans(state["scans"][:12], names)
            + operations(state["operations"][:12], names, token)
            + audit_timeline(state["audit"][:30], names))


def decision_table(decisions):
    rows = (f'<tr><td><code>{esc(row["path"])}</code><small>{esc(row["kind"])}</small></td>'
            f'<td><code>{esc(row["expected"])}</code></td><td><code>{esc(row["actual"])}</code></td>'
            f'<td>{pill(row["severity"])}</td><td>{pill(row["policy"])}'
            f'<small>{esc(row["reason"])}</small></td><td>{stamp(row.get("detected"))}</td></tr>'
            for row in decisions)
    return table(("Setting path", "Expected", "Actual", "Severity", "Policy decision", "First detected"),
                 rows, "No setting differences are recorded for this service.")


def preview_panel(preview, token):
    changes = preview["changes"]
    rows = (f'<tr><td><code>{esc(row["path"])}</code></td><td>{esc(row["kind"])}</td>'
            f'<td><code>{esc(row["actual"])}</code></td><td><code>{esc(row["expected"])}</code></td>'
            f'<td>{pill(row["policy"])}</td></tr>' for row in changes)
    confirm = action("remediate", "Approve and apply", token, preview["service"],
                     primary=True, disabled=not changes, plan=preview["id"])
    return ('<section class="panel preview" id="preview">'
            + head("Remediation preview",
                   f'Review the proposed changes against approved baseline v{preview["version"]}. '
                   'A dash indicates an absent setting.')
            + table(("Setting path", "Detected change", "Current value", "Proposed value", "Policy"),
                    rows, "No settings are eligible for remediation.")
            + f'<div class="actions">{confirm}<a class="btn" href="{esc(service_url(preview["service"]))}">'
              'Cancel preview</a></div></section>')


def editors(svc, token):
    sid = svc["id"]
    live = (form("live", token, sid, live_hash=svc["live_hash"])
            + '<label for="live">Live configuration</label>'
              '<p>Save a JSON object to the managed file, then run a scan.</p>'
            + f'<textarea id="live" name="config" spellcheck="false" required>{esc(svc["live"])}</textarea>'
              '<button class="btn" type="submit">Save live file</button></form>')
    baseline = (form("baseline", token, sid, baseline_version=svc["version"])
                + f'<label for="baseline">Approved baseline · v{esc(svc["version"])}</label>'
                  '<p>Edit the expected settings and explicitly approve a new version.</p>'
                + f'<textarea id="baseline" name="config" spellcheck="false" required>'
                  f'{esc(svc["baseline"])}</textarea>'
                  '<button class="btn" type="submit">Approve new baseline</button></form>')
    versions = table(("Approved version", "Recorded at"),
                     (f'<tr><td>v{esc(row["version"])}</td><td>{stamp(row["time"])}</td></tr>'
                      for row in svc["versions"]), "No baseline versions are recorded.")
    return ('<details class="panel editors" id="configs"><summary>Configuration files &amp; baselines</summary>'
            f'<div class="editor-grid">{live}{baseline}</div><h3>Baseline versions</h3>{versions}</details>')


def service_view(state, token, svc, preview, names):
    sid = svc["id"]
    file_path = str(Path(state["managed"]) / svc["filename"])
    hero = (f'<div class="hero"><div><a class="back" href="/">← Operations overview</a>'
            f'<h1>{esc(svc["name"])}</h1><p class="path"><code>{esc(file_path)}</code></p></div>'
            + action("scan", "Run service scan", token, sid, primary=True) + '</div>')
    status = (f'<div class="service-summary"><div>{pill(svc["status"])}<p>{esc(svc["detail"])}</p></div>'
              f'<div><span>Active baseline</span><strong>v{esc(svc["version"])}</strong></div>'
              f'<div><span>Latest scan</span><strong>{stamp(svc["last_scan"])}</strong></div></div>')
    if svc.get("hold_detail"):
        status += ('<section class="panel">' + head("Scheduled repair paused", svc["hold_detail"])
                   + '<p>After correcting the failure, select <strong>Run service scan</strong> '
                     'with automatic remediation enabled to retry the eligible settings.</p></section>')
    valid_scan = svc["status"] in {"In sync", "Drift detected"}
    can_fix = svc["status"] == "Drift detected" and any(
        row["policy"] in {"Approval required", "Auto-remediate"} for row in svc["diff"])
    fix = action("preview", "Preview remediation", token, sid, disabled=not can_fix)
    diff_title = "Baseline versus live" if valid_scan else "Last successfully evaluated settings"
    diff_description = ("Differences and rule-based decisions from the latest successful scan."
                        if valid_scan else "These decisions are from an earlier evaluation. "
                        "Resolve the service status above and run a new scan.")
    differences = ('<section class="panel" id="diff">'
                   + head(diff_title, diff_description, fix)
                   + decision_table(svc["diff"]) + '</section>')
    resolved = [row for row in state.get("history", ()) if row["service"] == sid and row["resolved"]]
    resolved_rows = (f'<tr><td><code>{esc(row["path"])}</code><small>{esc(row["kind"])}</small></td>'
                     f'<td><code>{esc(row["expected"])}</code></td><td><code>{esc(row["actual"])}</code></td>'
                     f'<td>{pill(row["severity"])}</td><td>{pill(row["policy"])}'
                     f'<small>{esc(row["reason"])}</small></td><td>{stamp(row["detected"])}</td>'
                     f'<td>{stamp(row["resolved"])}</td></tr>' for row in resolved)
    incident_history = ('<section class="panel">' + head("Recently resolved incidents")
                        + table(("Setting path", "Expected", "Last observed", "Severity", "Policy decision",
                                 "First detected", "Resolved"), resolved_rows,
                                "Resolved settings will appear here after a successful scan or repair.")
                        + '</section>')
    def relevant(key):
        return [row for row in state[key] if row["service"] == sid]
    demo = ""
    if sid == "gateway":
        demo = ('<section class="panel demo">'
                + head("Sample drift", "Load the original four-change scenario into the gateway live file.",
                       action("simulate", "Load demo drift", token, sid)) + '</section>')
    return (hero + status + (preview_panel(preview, token) if preview else "") + differences
            + operations(relevant("operations"), names, token, sid)
            + incident_history + editors(svc, token) + demo + recent_scans(relevant("scans")[:12], names)
            + audit_timeline(relevant("audit")[:30], names))


def render(state, token, service=None, status="", error="", preview=None):
    """Render the overview or one service, with all values escaped at the HTML boundary."""
    services = {row["id"]: row for row in state["services"]}
    names = {sid: row["name"] for sid, row in services.items()}
    if service and service not in services:
        raise ValueError("Unknown service.")
    page = (service_view(state, token, services[service], preview, names)
            if service else overview(state, token, names))
    title = names[service] if service else "Operations overview"
    refresh = '<meta http-equiv="refresh" content="15">' if state["scheduler"] and not service else ""
    notice = ""
    if error or status:
        level = "error" if error else "success"
        role = "alert" if error else "status"
        notice = f'<p class="notice {level}" role="{role}">{esc(error or status)}</p>'
    overview_active = ' aria-current="page"' if not service else ""
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} · DriftGuard | {TITLE}</title>{refresh}<link rel="stylesheet" href="/style.css"></head>
<body><a class="skip" href="#main">Skip to content</a>
<header class="mast"><div class="shell mast-inner"><a class="brand" href="/">
<span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>DriftGuard</a>
<nav aria-label="Main"><a href="/"{overview_active}>Overview</a><a href="/#services">Services</a>
<a href="#audit">Audit</a></nav><span class="local"><i aria-hidden="true"></i>Local workspace</span></div></header>
<main id="main" class="shell">{notice}{page}</main>
<footer><div class="shell"><b>DriftGuard</b><span>{TITLE}</span></div></footer></body></html>'''
