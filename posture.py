"""Build a local remediation queue from complete point-in-time exports."""
import argparse
import json
import sys
from html import escape
from pathlib import Path


def label(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected a non-empty identifier")
    return value.strip()


def flag(row, key):
    if type(row[key]) is not bool:
        raise ValueError(f"{key} must be boolean")
    return row[key]


def inspect_snapshot(data):
    issues = {}
    seen = set()

    def add(source, asset, rule, priority, team, action):
        key = (source, asset, rule)
        if key not in issues or priority < issues[key]["priority"]:
            issues[key] = dict(source=source, asset=asset, rule=rule,
                               priority=priority, team=team, action=action)

    for source in ("iam", "devices", "Findings"):
        rows = data[source]
        if not isinstance(rows, list):
            raise ValueError(f"{source} must be an array")
        for row in rows:
            if source == "Findings":
                if row.get("RecordState", "ACTIVE") == "ARCHIVED":
                    continue
                if row.get("Workflow", {}).get("Status") in ("RESOLVED", "SUPPRESSED"):
                    continue
                level = label(row["Severity"]["Label"])
                rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 3}
                add("AWS", label(row["ProductArn"]), label(row["Id"]), rank[level],
                    "SRE", "Security Hub에서 경보 근거와 영향 리소스 확인")
                continue
            asset = label(row["id"])
            if (source, asset) in seen:
                raise ValueError(f"duplicate {source} id")
            seen.add((source, asset))
            if source == "iam":
                admin = flag(row, "admin")
                if not flag(row, "mfa"):
                    add("IAM", asset, "MFA", 0 if admin else 1, "Identity", "MFA 등록 및 로그인 검증")
                if not flag(row, "sso"):
                    add("IAM", asset, "SSO", 2, "Identity", "통합 인증 전환 대상 확인")
            else:
                if not flag(row, "edr"):
                    add("DEVICE", asset, "EDR", 1, "IT", "EDR 센서 상태와 마지막 통신 확인")
                days = row["patch_age_days"]
                if type(days) is not int or days < 0:
                    raise ValueError("invalid patch_age_days")
                if days > 30:
                    add("DEVICE", asset, "PATCH", 2, "IT", f"패치 후 {days}일 경과 · 업데이트 검토")
    return issues


def compare(data, previous=None):
    now = inspect_snapshot(data)
    old = inspect_snapshot(previous) if previous is not None else {}
    for key, item in now.items():
        item["status"] = "기준" if previous is None else "지속" if key in old else "신규"
    return dict(queue=sorted(now.values(), key=lambda r: (r["priority"], r["source"], r["asset"], r["rule"])),
                absent=[old[k] for k in sorted(old.keys() - now.keys())],
                counts={k: len(data[k]) for k in ("iam", "devices", "Findings")})


def render(report):
    queue = report["queue"]
    absent = report["absent"]
    counts = report["counts"]
    metrics = [("현재 항목", len(queue)), ("P0 · 최우선", sum(r["priority"] == 0 for r in queue)),
               ("신규", sum(r["status"] == "신규" for r in queue)), ("미관측", len(absent))]
    cards = "".join(f"<div>{title}<strong>{n}</strong></div>" for title, n in metrics)

    def table(rows):
        body = ""
        for r in rows:
            p = r["priority"]
            cells = [r.get("status", "미관측"), r["source"], r["asset"], r["rule"], r["team"], r["action"]]
            body += f'<tr><td><b class="p{p}">P{p}</b></td>' + "".join(
                f"<td>{escape(c)}</td>" for c in cells) + "</tr>"
        return ("<section><table><tr><th>순위<th>변화<th>영역<th>대상 / 제품 ARN<th>규칙 / 경보 ID<th>담당<th>검토 절차</tr>"
                + body + "</table></section>") if body else "<p>해당 항목 없음</p>"

    return f"""<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Posture Queue</title><style>
body{{background:#f4f6fa;color:#142740;font:15px/1.6 system-ui;margin:5% auto;width:92%;max-width:1180px}}
main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:14px}}
div,section{{background:white;border:1px solid #dde4ee;border-radius:12px;overflow:auto}}
div{{padding:18px;color:#486078}}strong{{display:block;font-size:34px;color:#143950}}
h2{{margin-top:36px}}table{{width:100%;min-width:840px;border-collapse:collapse;text-align:left}}
td,th{{padding:14px;border-bottom:1px solid #eff1f5;overflow-wrap:anywhere;max-width:250px}}
th{{background:#163354;color:white;white-space:nowrap}}b{{color:#086960}}.p0{{color:#bc243b}}.p1{{color:#ab5300}}
</style><body><header>POSTURE QUEUE　 /　 SECURITY OPERATIONS</header>
<h1>보안 조치 우선순위</h1><p>계정 {counts['iam']}개　 단말 {counts['devices']}대　 AWS 입력 {counts['Findings']}건</p>
<main>{cards}</main><h2>담당 팀별 검토 항목</h2>{table(queue)}
<h2>이번 점검에서 사라진 항목</h2><p>수집 누락과 실제 조치 여부를 확인하세요. 아래는 이전 점검 기록입니다.</p>
{table(absent)}</body></html>"""


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--fail-on", type=int, choices=range(4))
    args = parser.parse_args()
    try:
        previous = read(args.previous) if args.previous else None
        if args.previous and previous is None:
            raise ValueError("empty baseline")
        report = compare(read(args.snapshot), previous)
        if args.html:
            for path in (args.snapshot, args.previous):
                if path and args.html.exists() and args.html.samefile(path):
                    raise ValueError("output overlaps input")
            args.html.write_text(render(report), encoding="utf-8")
        else:
            print(json.dumps(report, indent=2))
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
        parser.error(str(exc))
    return int(args.fail_on is not None and any(
        r["priority"] <= args.fail_on for r in report["queue"]))


if __name__ == "__main__":
    sys.exit(main())
