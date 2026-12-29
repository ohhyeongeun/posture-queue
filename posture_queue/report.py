"""Self-contained HTML with local filtering; data is inserted only in escaped text nodes."""

from html import escape
from string import Template

from .patches import STATUS


def table(rows, current=False):
    body = []
    for r in rows:
        p = r["priority"]
        asset = escape(r["asset"])
        rule = escape(r["rule"])
        if r["source"] == "AWS":
            title = escape(r["title"] or r["rule"])
            region = escape(" · ".join(filter(None, (r["region"], r["account"], r["severity"]))))
            resources = "<br>".join(map(escape, r["resources"]))
            issue = (
                f"<strong>{title}</strong><small>{region}</small>"
                f"<details><summary>경보 상세</summary>{rule}<br>{asset}<br>"
                f"{escape(r['updated_at'])}</details>"
            )
            if resources:
                issue += f'<div class="resources">{resources}</div>'
        else:
            issue = f"<strong>{asset}</strong><small>{rule}</small>"
        if "device_id" in r:
            issue += f"<small>{escape(r['platform'])} · {escape(r['device_id'])}</small>"
            if r.get("last_seen"):
                issue += f"<small>마지막 보고 · {escape(r['last_seen'])}</small>"
            if r["linked"]:
                issue += f"<small>Entra 연결 · {escape(r['entra_id'])}</small>"
        status = r.get("status", "미관측")
        if "previous_priority" in r:
            status += f"<small>P{r['previous_priority']} → P{p}</small>"
        body.append(
            f'<tr data-rank="{p}" data-team="{r["team"]}"><td><b class="p{p}">P{p}</b></td>'
            f"<td>{status}</td><td>{r['source']}</td><td>{issue}</td>"
            f"<td>{r['team']}</td><td>{escape(r['action'])}</td></tr>"
        )
    if not body:
        return "<p>해당 항목이 없습니다.</p>"
    table_id = ' id="queue"' if current else ""
    return (
        f"<section><table{table_id}><thead><tr><th>순위</th><th>변화</th><th>영역</th>"
        "<th>대상 및 근거</th><th>담당</th><th>검토 절차</th></tr></thead>"
        "<tbody>" + "".join(body) + "</tbody></table></section>"
    )


def patch_table(items):
    if not items:
        return "<h2>OS 패치 설치 기록</h2><p>선택한 수집 경로에 해당하는 단말이 없습니다.</p>"
    rows = []
    overdue = sum(r["status"] == "overdue" for r in items)
    unknown = sum(r["status"] not in ("within", "overdue") for r in items)
    for item in items:
        source = "Windows Update" if item["source"] == "WUFB" else "Intune macOS"
        date = escape((item["installed_at"] or "—").replace("+00:00", " UTC").replace("T", " ", 1))
        days = item["patch_age_days"]
        age = f"{days}일" if days is not None else "—"
        rows.append(
            f"<tr><td><strong>{escape(item['asset'])}</strong><small>{escape(item['device_id'])}</small></td>"
            f"<td>{source}<small>{escape(item['kb'] or '')}</small></td>"
            f"<td>{date}</td><td>{age}</td><td>{STATUS[item['status']]}</td></tr>"
        )
    return (
        "<h2>OS 패치 설치 기록</h2>"
        f"<p>대상 {len(items)}대　30일 초과 {overdue}대　확인 필요 {unknown}대</p>"
        '<section><table style="table-layout:fixed"><thead><tr><th>단말</th><th>수집 경로</th><th>마지막 설치 시각</th>'
        "<th>경과일</th><th>판정</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></section>"
    )


def render(report):
    queue, absent = report["queue"], report["absent"]
    counts = report["counts"]
    metrics = [
        ("현재 항목", len(queue)),
        ("P0 · 최우선", sum(r["priority"] == 0 for r in queue)),
        ("신규", sum(r["status"] == "신규" for r in queue) if report["compared"] else "—"),
        ("미관측", len(absent) if report["compared"] else "—"),
    ]
    cards = "".join(f"<article>{title}<strong>{n}</strong></article>" for title, n in metrics)
    context = "오프라인 점검표"
    if "aws" in report:
        aws = report["aws"]
        scope = aws["scope"]
        context = f"AWS {scope['account']} · {', '.join(scope['regions'])} · {aws['collected_at']}"
        if "previous_at" in report:
            context += " / 이전 " + report["previous_at"]
    inventory = "　".join(
        f"{name} {counts[k] if counts[k] is not None else '미수집'}"
        for k, name in (
            ("iam", "IAM 콘솔 사용자" if "aws" in report else "계정"),
            ("devices", "단말"),
            ("Findings", "AWS 경보 입력"),
        )
    )
    if "endpoint" in report:
        ep = report["endpoint"]
        info = ep["counts"]
        prefix = context + " / " if "aws" in report else ""
        context = prefix + f"Entra {ep['scope']['tenant']} · {ep['collected_at']}"
        if "previous_at" in ep:
            context += " / 이전 " + ep["previous_at"]
        inventory = inventory.replace("단말 ", "단말 그룹 ")
        for key, name in (
            ("intune", "Intune"),
            ("defender", "Defender"),
            ("matched", "일대일 연결"),
        ):
            if info[key] is not None:
                inventory += f"　{name} {info[key]}"
    missing = (
        (
            "<h2>이번에 관측되지 않은 항목</h2><p>이전 기록입니다. 수집 누락과 실제 조치 여부를 확인하세요.</p>"
            + table(absent)
        )
        if report["compared"]
        else "<p>비교할 이전 점검 기록이 없습니다.</p>"
    )
    if "patches" in report:
        inventory += (
            "　패치 기록 "
            + str(sum(r["status"] in ("within", "overdue") for r in report["patches"]))
            + "/"
            + str(len(report["patches"]))
        )
    return PAGE.substitute(
        context=escape(context),
        inventory=inventory,
        cards=cards,
        queue=table(queue, True),
        missing=(patch_table(report["patches"]) if "patches" in report else "") + missing,
        size=len(queue),
    )


PAGE = Template("""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Posture Queue · 보안 조치 우선순위</title><style>
*{box-sizing:border-box}body{background:#f3f6f9;color:#132a42;font:15px/1.55 system-ui;margin:3% auto;width:94%;max-width:1220px}
header{font-weight:750;letter-spacing:.12em;color:#107365}p,small,summary{color:#486078}
h1{margin-bottom:0}p{margin:6px 0 16px}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px}
article,section,input,select{background:white;border:1px solid #dbe4ee;border-radius:10px;overflow:auto}
article{padding:16px;color:#486078}article strong{display:block;font-size:32px;color:#143950}
article:nth-child(2) strong,.p0{color:#b2213c}h2{margin:28px 0 8px}table{width:100%;min-width:820px;border-collapse:collapse;text-align:left}
td,th{padding:14px;border-bottom:1px solid #e9eef5;overflow-wrap:anywhere;vertical-align:top}
td:nth-child(4){width:42%}td:last-child{width:25%}small{display:block}th{background:#163354;color:white;white-space:nowrap}
b{color:#086960;border:1px solid;border-radius:5px;padding:2px 5px}.p1{color:#a14b00}summary{cursor:pointer}
details,.resources{font:13px/1.5 monospace;margin-top:6px}nav{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0;align-items:center}
input,select{font:inherit;padding:8px;color:inherit}input{flex:1;min-width:140px}output{padding:0 8px}
@media print{nav{display:none}section{overflow:visible}table{min-width:0;font-size:10px}td,th{padding:5px}tr{break-inside:avoid}}
</style></head><body>
<header>POSTURE QUEUE　 /　 SECURITY OPERATIONS</header>
<h1>보안 조치 우선순위</h1><p>$context</p><main>$cards</main><p>$inventory</p>
<h2>현재 검토 항목</h2>
<nav><input id="q" type="search" aria-label="검색" placeholder="리소스, 이름, 경보 ID 검색">
<select id="rank" aria-label="우선순위"><option value="">전체 순위</option><option value="0">P0</option><option value="1">P1</option><option value="2">P2</option><option value="3">P3</option></select>
<select id="team" aria-label="팀"><option value="">전체 팀</option><option>SRE</option><option>Identity</option><option>IT</option></select>
<output id="count">$size / $size</output></nav>
$queue
$missing
<script>
const rows=Array.from(document.querySelectorAll('#queue tbody tr'));
const byId=id=>document.getElementById(id);
function filter(){
  const q=byId('q').value.toLowerCase().trim(), rank=byId('rank').value, team=byId('team').value;
  let visible=0;
  rows.forEach(row=>{
    row.hidden=Boolean((rank && row.dataset.rank!==rank) || (team && row.dataset.team!==team)
       || !row.textContent.toLowerCase().includes(q));
    if(!row.hidden) visible++;
  });
  byId('count').textContent=visible+' / '+rows.length;
}
document.querySelector('nav').addEventListener('input', filter);
</script></body></html>""")
