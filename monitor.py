"""Review Suricata DNS activity and a tracked list of Vulners CVEs."""

import argparse
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
import pandas as pd
import requests

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
VULNERS_URL = "https://vulners.com/api/v3/search/id/"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")
HTTP_TIMEOUT = (5, 15)


def read_json(path):
    with path.open(encoding="utf-8-sig") as file:
        return json.load(file)


def dns_peaks(path):
    """Count queries by source IP per fixed one-minute UTC window."""
    records = []
    skipped = 0
    with path.open(encoding="utf-8-sig") as lines:
        for line in lines:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("Expected an object")
                if event.get("event_type") != "dns":
                    continue
                dns = event["dns"]
                if not isinstance(dns, dict):
                    raise ValueError("Invalid DNS event")
                if dns.get("type") not in {"query", "request"}:
                    continue
                address = str(ipaddress.ip_address(event["src_ip"]))
                timestamp = pd.Timestamp(event["timestamp"])
                if pd.isna(timestamp) or timestamp.tzinfo is None:
                    raise ValueError("Expected a timestamp with UTC offset")
                records.append((address, timestamp.tz_convert("UTC").floor("min")))
            except (KeyError, TypeError, ValueError, OverflowError):
                skipped += 1

    frame = pd.DataFrame(records, columns=["ip", "minute_utc"])
    windows = frame.groupby(["ip", "minute_utc"]).size().reset_index(name="queries")
    peaks = windows.sort_values(
        ["queries", "ip", "minute_utc"], ascending=[False, True, True]
    ).drop_duplicates("ip")
    return peaks, len(records), skipped


def lookup_vulnerabilities(ids, live):
    if not live:
        return read_json(ROOT / "examples" / "vulners_response.json")
    key = os.environ.get("VULNERS_API_KEY")
    if not key:
        raise ValueError("Для --live задайте VULNERS_API_KEY.")
    response = requests.post(
        VULNERS_URL,
        headers={"X-Api-Key": key},
        json={"id": ids, "fields": ["id", "title", "cvss", "cvss3", "cvss4"]},
        timeout=HTTP_TIMEOUT,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ValueError("Vulners вернул HTTP {}.".format(response.status_code))
    return response.json()


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def cvss_score(document):
    # Prefer a supported modern NVD metric over the generic fallback.
    for field in ("cvss4", "cvss3", "cvss"):
        metric = object_or_empty(document.get(field))
        for wrapper in ("cvssV4", "cvssV3", "cvssData"):
            if wrapper in metric:
                metric = object_or_empty(metric[wrapper])
                break
        score = metric.get("baseScore", metric.get("score"))
        if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
            version = metric.get("version")
            vector = metric.get("vector", metric.get("vectorString", ""))
            if not version and isinstance(vector, str) and vector.startswith("CVSS:"):
                version = vector.split("/", 1)[0].split(":", 1)[1]
            return float(score), version
    return None, None


def analyze_vulnerabilities(payload, ids, threshold):
    if not isinstance(payload, dict) or payload.get("result") != "OK":
        raise ValueError("Vulners не вернул данные со статусом OK.")
    data = object_or_empty(payload.get("data"))
    documents = data.get("documents")
    if not isinstance(documents, dict):
        raise ValueError("В ответе Vulners отсутствует объект data.documents.")
    findings, unresolved = [], []
    for cve in ids:
        document = object_or_empty(documents.get(cve) or documents.get("CVELIST:" + cve))
        score, version = cvss_score(document)
        if score is None:
            reason = "cvss_unavailable" if document else "document_unavailable"
            unresolved.append({"cve": cve, "reason": reason})
        elif score >= threshold:
            findings.append({
                "type": "vulnerability",
                "cve": cve,
                "title": document.get("title"),
                "cvss": score,
                "cvss_version": version,
            })
    return findings, unresolved


def react(findings, telegram):
    for finding in findings:
        if finding["type"] == "dns_burst":
            print("[ИМИТАЦИЯ БЛОКИРОВКИ] {}: {} DNS-запросов за минуту".format(
                finding["ip"], finding["queries"]
            ))
            finding["response"] = "simulated_ip_block"
        else:
            print("[УВЕДОМЛЕНИЕ] {} (CVSS {:.1f}): проверить применимость обновления".format(
                finding["cve"], finding["cvss"]
            ))
            finding["response"] = "console_notification"
    if not telegram or not findings:
        return "disabled" if not telegram else "no_findings"
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print("Для Telegram задайте TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID.", file=sys.stderr)
        return "configuration_error"
    dns = sum(item["type"] == "dns_burst" for item in findings)
    summary = "Мониторинг ИБ: {} DNS-аномалий, {} CVE выше порога. Подробности в локальном отчёте.".format(
        dns, len(findings) - dns
    )
    try:
        response = requests.post(
            "https://api.telegram.org/bot{}/sendMessage".format(token),
            json={"chat_id": chat_id, "text": summary}, timeout=HTTP_TIMEOUT, allow_redirects=False,
        )
        if response.status_code == 200 and object_or_empty(response.json()).get("ok") is True:
            return "sent"
        print("Telegram не подтвердил доставку (HTTP {}).".format(response.status_code), file=sys.stderr)
    except (requests.RequestException, ValueError):
        print("Не удалось отправить уведомление в Telegram.", file=sys.stderr)
    return "delivery_error"


def save_chart(peaks, threshold, output):
    top = peaks.head(5).iloc[::-1]
    fig, axis = plt.subplots(figsize=(8, 4))
    fig.patch.set_facecolor("#FFFFFF")
    axis.set_title("Топ-5 IP по пиковому числу DNS-запросов", loc="left", fontweight="bold", pad=15)
    axis.set_xlabel("Запросы за минуту")
    axis.grid(axis="x", alpha=0.22)
    axis.set_axisbelow(True)
    for spine in ("top", "right", "left"):
        axis.spines[spine].set_visible(False)
    if top.empty:
        axis.text(0.5, 0.55, "В журнале нет DNS-запросов", ha="center", transform=axis.transAxes)
        axis.set_yticks([])
        axis.set_xticks([])
    else:
        counts = top["queries"]
        colors = ["#A95025" if count >= threshold else "#39778A" for count in counts]
        bars = axis.barh(top["ip"], counts, color=colors, height=0.56)
        axis.bar_label(bars, padding=4)
        axis.axvline(threshold, color="#8B432A", linestyle="--", label="Порог ({})".format(threshold))
        axis.set_xlim(0, max(counts.max(), threshold) * 1.22)
        axis.xaxis.get_major_locator().set_params(integer=True)
        axis.legend(loc="lower right", bbox_to_anchor=(1, 1.01), frameon=False)
    fig.tight_layout()
    fig.savefig(output, dpi=160)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, default=ROOT / "examples" / "eve.json")
    parser.add_argument("--cves", type=Path, default=ROOT / "examples" / "cves.txt")
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument("--dns-threshold", type=int, default=10)
    parser.add_argument("--cvss-threshold", type=float, default=7.0)
    parser.add_argument("--live", action="store_true", help="Запросить Vulners API вместо локального примера")
    parser.add_argument("--telegram", action="store_true", help="Отправить сводку в настроенный Telegram-чат")
    args = parser.parse_args()
    if args.dns_threshold < 1 or not 0 <= args.cvss_threshold <= 10:
        parser.error("Нужны порог DNS ≥ 1 и порог CVSS в диапазоне от 0 до 10.")

    try:
        ids = list(dict.fromkeys(line.strip().upper() for line in
                                args.cves.read_text(encoding="utf-8-sig").splitlines() if line.strip()))
        if not 1 <= len(ids) <= 100 or any(not CVE_PATTERN.fullmatch(cve) for cve in ids):
            raise ValueError("Список должен содержать от 1 до 100 корректных CVE.")
        peaks, queries, skipped = dns_peaks(args.logs)
    except (OSError, ValueError) as error:
        print("Ошибка входных данных: {}".format(error), file=sys.stderr)
        return 2

    dns_findings = [
        {"type": "dns_burst", "ip": row.ip, "queries": int(row.queries),
         "minute_utc": row.minute_utc.isoformat()}
        for row in peaks.itertuples(index=False) if row.queries >= args.dns_threshold
    ]
    source_status = {"mode": "api" if args.live else "sample_response", "requested_cves": ids}
    try:
        payload = lookup_vulnerabilities(ids, args.live)
        vulnerabilities, unresolved = analyze_vulnerabilities(payload, ids, args.cvss_threshold)
        source_status.update(status="partial" if unresolved else "ok", unresolved=unresolved)
    except (OSError, ValueError, requests.RequestException) as error:
        detail = "Ошибка запроса к Vulners API." if isinstance(error, requests.RequestException) else str(error)
        print(detail, file=sys.stderr)
        source_status.update(status="error", error=detail)
        vulnerabilities = []

    findings = dns_findings + vulnerabilities
    telegram = react(findings, args.telegram)
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "thresholds": {"dns_queries_per_minute": args.dns_threshold, "cvss": args.cvss_threshold},
        "sources": {
            "suricata": {"file": args.logs.name, "dns_queries": queries, "invalid_records": skipped},
            "vulners": source_status,
        },
        "summary": {"dns_bursts": len(dns_findings), "high_cvss_vulnerabilities": len(vulnerabilities)},
        "telegram": telegram,
        "findings": findings,
    }
    try:
        args.output.mkdir(parents=True, exist_ok=True)
        save_chart(peaks, args.dns_threshold, args.output / "dns_top5.png")
        (args.output / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
    except OSError as error:
        print("Ошибка записи результатов: {}".format(error), file=sys.stderr)
        return 2
    print("Сигналов: {}. Результаты: {}".format(len(findings), args.output))
    return int(source_status["status"] != "ok" or telegram in {"configuration_error", "delivery_error"})


if __name__ == "__main__":
    sys.exit(main())
