"""Review Suricata DNS activity and a tracked list of Vulners CVEs."""

import argparse
import ipaddress
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
import pandas as pd
from dotenv import dotenv_values

from threat_risk import (LEVELS, LEVEL_LABELS, LOG, SourceError, api_json, assess_risk,
                         enrich_dns, notify, respond)

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
VULNERS_URL = "https://vulners.com/api/v3/search/id/"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def read_json(path):
    with path.open(encoding="utf-8-sig") as file:
        return json.load(file)


def dns_peaks(path):
    """Count queries by source IP per fixed one-minute UTC window."""
    records = []
    skipped = 0
    with path.open("rb") as lines:
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line.decode("utf-8-sig"))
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
                LOG.debug("Некорректная запись Suricata, строка %d.", number)

    frame = pd.DataFrame(records, columns=["ip", "minute_utc"])
    windows = frame.groupby(["ip", "minute_utc"]).size().reset_index(name="queries")
    peaks = windows.sort_values(
        ["queries", "ip", "minute_utc"], ascending=[False, True, True]
    ).drop_duplicates("ip")
    return peaks, len(records), skipped


def lookup_vulnerabilities(ids, live, key):
    if not live:
        return read_json(ROOT / "examples" / "vulners_response.json")
    if not key:
        raise SourceError("Для --live задайте VULNERS_API_KEY.", "missing_key")
    return api_json("Vulners", "POST", VULNERS_URL, key,
                    json={"id": ids, "fields": ["id", "title", "cvss", "cvss3", "cvss4", "exploitation"]})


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
            exploitation = object_or_empty(document.get("exploitation")).get("wildExploited")
            findings.append({
                "type": "vulnerability",
                "cve": cve,
                "title": document.get("title"),
                "cvss": score,
                "cvss_version": version,
                "known_exploitation": exploitation if isinstance(exploitation, bool) else None,
            })
    return findings, unresolved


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


def save_risk_chart(counts, path):
    fig, axis = plt.subplots(figsize=(8, 4))
    values = [counts[level] for level in LEVELS]
    bars = axis.bar(LEVEL_LABELS, values, color=["#579082", "#AA772E", "#BA5634", "#852F39"])
    axis.bar_label(bars, padding=4)
    axis.set_title("Распределение угроз по уровням риска", loc="left", fontweight="bold")
    axis.set_ylabel("Число угроз")
    axis.set_ylim(0, max(1.0, max(values) * 1.30 + 0.1))
    axis.yaxis.get_major_locator().set_params(integer=True)
    axis.grid(axis="y", alpha=0.22)
    axis.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def load_config(path):
    defaults = read_json(ROOT / "config.example.json")
    settings = read_json(path)
    if not isinstance(settings, dict):
        raise ValueError("Конфигурация должна быть JSON-объектом.")
    unknown = settings.keys() - defaults.keys()
    if unknown:
        raise ValueError("Неизвестные параметры конфигурации: " + ", ".join(sorted(unknown)))
    if "email" in settings and not isinstance(settings["email"], dict):
        raise ValueError("email должен быть JSON-объектом.")
    effective = dict(defaults, **settings)
    effective["email"] = dict(defaults["email"], **settings.get("email", {}))
    for key in ("logs", "cves", "output"):
        if not isinstance(effective[key], str) or not effective[key].strip():
            raise ValueError(f"{key} должен содержать путь.")
        base = path.parent if key in settings else ROOT
        effective[key] = base / effective[key]
    return effective


def parse_arguments(argv):
    default_config = ROOT / "config.json"
    if not default_config.exists():
        default_config = ROOT / "config.example.json"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=default_config)
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--cves", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--dns-threshold", type=int)
    parser.add_argument("--cvss-threshold", type=float)
    parser.add_argument("--vt-request-limit", type=int)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--live", action="store_true", help="Запросить Vulners API")
    parser.add_argument("--vt-live", action="store_true", help="Проверять публичные IP через VirusTotal")
    notifications = parser.add_mutually_exclusive_group()
    notifications.add_argument("--telegram", action="store_const", const="telegram", dest="channel")
    notifications.add_argument("--email", action="store_const", const="email", dest="channel")
    args = parser.parse_args(argv)
    try:
        settings = load_config(args.config)
        for key in ("logs", "cves", "output", "dns_threshold", "cvss_threshold", "vt_request_limit"):
            value = getattr(args, key)
            if value is not None:
                settings[key] = value
        dns, cvss, limit = (settings[k] for k in ("dns_threshold", "cvss_threshold", "vt_request_limit"))
        if type(dns) is not int or dns < 1:
            raise ValueError("Порог DNS должен быть целым положительным числом.")
        if type(cvss) not in (int, float) or not 0 <= cvss <= 10:
            raise ValueError("Порог CVSS должен быть числом от 0 до 10.")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Лимит VirusTotal должен быть целым числом от 1 до 100.")
        email = settings["email"]
        if type(email["port"]) is not int or not 1 <= email["port"] <= 65535:
            raise ValueError("Порт SMTP должен быть целым числом от 1 до 65535.")
        if any(not isinstance(email[k], str) for k in ("host", "sender", "recipient")):
            raise ValueError("Хост и адреса SMTP должны быть строками.")
        secrets = dict(dotenv_values(args.env_file, interpolate=False)) if args.env_file.exists() else {}
        secrets.update(os.environ)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return args, settings, secrets


def collect_suricata(path, threshold):
    status = {"file": path.name, "dns_queries": 0, "invalid_records": 0}
    try:
        peaks, queries, skipped = dns_peaks(path)
    except (OSError, ValueError) as error:
        LOG.error("Suricata: не удалось прочитать журнал %s (%s).", path.name, type(error).__name__)
        status.update(status="error", reason="log_unreadable")
        return pd.DataFrame(columns=["ip", "minute_utc", "queries"]), [], status
    if skipped:
        LOG.warning("Suricata: пропущено некорректных записей: %d.", skipped)
    status.update(status="partial" if skipped else "ok", dns_queries=queries, invalid_records=skipped)
    findings = [
        {"type": "dns_burst", "ip": row.ip, "queries": int(row.queries),
         "minute_utc": row.minute_utc.isoformat()}
        for row in peaks.itertuples(index=False) if row.queries >= threshold
    ]
    return peaks, findings, status


def collect_vulners(path, live, key, threshold):
    status = {"mode": "api" if live else "sample_response", "requested_cves": []}
    try:
        ids = list(dict.fromkeys(line.strip().upper() for line in
                                path.read_text(encoding="utf-8-sig").splitlines() if line.strip()))
        if not 1 <= len(ids) <= 100 or any(not CVE_PATTERN.fullmatch(cve) for cve in ids):
            raise ValueError("Список должен содержать от 1 до 100 корректных CVE.")
        status["requested_cves"] = ids
        payload = lookup_vulnerabilities(ids, live, key)
        findings, unresolved = analyze_vulnerabilities(payload, ids, threshold)
        status.update(status="partial" if unresolved else "ok", unresolved=unresolved)
        if unresolved:
            LOG.warning("Vulners: нет оценки для %d CVE.", len(unresolved))
        return findings, status
    except (OSError, ValueError) as error:
        LOG.error("Vulners: %s", error)
        status.update(status="error", reason=getattr(error, "reason", "invalid_input"), error=str(error))
        return [], status


def run(args, settings, secrets):
    dnst = settings["dns_threshold"]
    cvs = settings["cvss_threshold"]
    output = settings["output"]
    peaks, dns_findings, suricata = collect_suricata(settings["logs"], dnst)
    cv_findings, vulners = collect_vulners(settings["cves"], args.live, secrets.get("VULNERS_API_KEY"), cvs)
    mode = "api" if args.vt_live else "disabled" if args.live else "fixture"
    if mode == "fixture":
        try:
            fixture = read_json(ROOT / "examples" / "virustotal_response.json")
            if not isinstance(fixture, dict):
                raise ValueError("Ожидается объект JSON.")
        except (OSError, ValueError) as error:
            LOG.error("Не удалось загрузить учебную репутацию: %s", error)
            fixture = None
    else:
        fixture = {}
    vt = enrich_dns(dns_findings, mode if fixture is not None else "disabled", fixture or {},
                    secrets.get("VIRUSTOTAL_API_KEY"), settings["vt_request_limit"])
    if fixture is None:
        vt.update(mode="fixture", status="error", error="fixture_unreadable")

    findings = dns_findings + cv_findings
    for finding in findings:
        assess_risk(finding, dnst)
    notifications = respond(findings)
    delivery = notify(args.channel, notifications, settings["email"], secrets)
    counts = {level: sum(f["risk_level"] == level for f in findings) for level in LEVELS}
    source_states = {"suricata": suricata, "vulners": vulners, "virustotal": vt}
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "thresholds": {"dns_queries_per_minute": dnst, "cvss": cvs},
        "sources": source_states,
        "summary": {"dns_bursts": len(dns_findings), "high_cvss_vulnerabilities": len(cv_findings)},
        "risk_distribution": counts,
        "telegram": delivery if args.channel == "telegram" else "disabled",
        "notifications": {"channel": args.channel, "status": delivery},
        "findings": findings,
    }
    save_chart(peaks, dnst, output / "dns_top5.png")
    save_risk_chart(counts, output / "risk_distribution.png")
    (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
                                        + "\n", encoding="utf-8")
    print(f"Сигналов: {len(findings)}. Результаты: {output}")
    LOG.info("Завершено. Suricata=%s Vulners=%s VirusTotal=%s уведомление=%s",
             suricata["status"], vulners["status"], vt["status"], delivery)
    problems = [f"{name}={source['status']}" for name, source in source_states.items()
                if source["status"] in {"error", "partial"}]
    if delivery in {"configuration_error", "delivery_error"}:
        problems.append(f"notifications={delivery}")
    if problems:
        print(f"Частичный результат ({', '.join(problems)}). Подробности: {output / 'monitor.log'}",
              file=sys.stderr)
    return int(bool(problems))


def main(argv=None):
    args, settings, secrets = parse_arguments(argv)
    handler = None
    try:
        output = settings["output"]
        output.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(output / "monitor.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(message)s"))
        LOG.addHandler(handler)
        LOG.setLevel(logging.INFO)
        LOG.info("Запуск. Vulners live=%s, VirusTotal live=%s", args.live, args.vt_live)
        return run(args, settings, secrets)
    except OSError as error:
        LOG.error("Ошибка записи: %s", error)
        print(f"Ошибка записи: {error}", file=sys.stderr)
        return 2
    finally:
        if handler is not None:
            LOG.removeHandler(handler)
            handler.close()


if __name__ == "__main__":
    sys.exit(main())
