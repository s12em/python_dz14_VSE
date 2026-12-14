"""Defensive IP reputation enrichment and response policy."""

import ipaddress
import logging
import smtplib
import ssl
from email.message import EmailMessage

import requests

LOG = logging.getLogger("monitor")
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
HTTP_TIMEOUT = (5, 15)
LEVELS = ("low", "medium", "high", "critical")
LEVEL_LABELS = ("Низкий", "Средний", "Высокий", "Критический")


class SourceError(ValueError):
    def __init__(self, message, reason="invalid_response"):
        super().__init__(message)
        self.reason = reason


def api_json(source, method, url, key, **kwargs):
    """Report transport and HTTP failures without logging URLs or headers."""
    try:
        response = requests.request(method, url, headers={"x-apikey": key},
                                    timeout=HTTP_TIMEOUT, allow_redirects=False, **kwargs)
    except requests.Timeout as error:
        raise SourceError(f"{source}: истекло время ожидания.", "timeout") from error
    except requests.RequestException as error:
        raise SourceError(f"{source}: сеть или API недоступны.", "unavailable") from error
    if response.status_code == 429:
        raise SourceError(f"{source}: превышен лимит запросов (HTTP 429).", "rate_limited")
    if response.status_code != 200:
        raise SourceError(f"{source}: HTTP {response.status_code}.", f"http_{response.status_code}")
    try:
        payload = response.json()
    except ValueError as error:
        raise SourceError(f"{source}: ответ содержит некорректный JSON.") from error
    if not isinstance(payload, dict):
        raise SourceError(f"{source}: ожидается объект JSON.")
    return payload


def reputation_stats(payload):
    try:
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        counts = {name: stats[name] for name in ("malicious", "suspicious")}
    except (KeyError, TypeError) as error:
        raise SourceError("VirusTotal: статистика репутации отсутствует.") from error
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise SourceError("VirusTotal: некорректные счётчики репутации.")
    return counts


def enrich_dns(findings, mode, fixture, key, limit):
    attempted, matched, unresolved = 0, 0, []
    halted = None
    status = "disabled" if mode == "disabled" else "no_candidates"
    for finding in findings:
        ip = finding["ip"]
        finding["correlation"] = {"key": "src_ip", "value": ip, "virustotal": {"status": "disabled"}}
        evidence = finding["correlation"]["virustotal"]
        if mode == "disabled":
            continue
        if mode == "fixture" and ip not in fixture:
            evidence.update(status="not_in_fixture")
            continue
        if mode == "api" and not is_public_ip(ip):
            evidence.update(status="non_public_ip")
            continue
        if mode == "api" and (halted or not key or attempted >= limit):
            reason = halted or ("missing_key" if not key else "request_budget")
            evidence.update(status=reason)
            unresolved.append({"ip": ip, "reason": reason})
            continue
        attempted += 1
        try:
            payload = (fixture[ip] if mode == "fixture"
                       else api_json("VirusTotal", "GET", VT_URL + ip, key))
            counts = reputation_stats(payload)
            evidence.update(status="matched", **counts)
            matched += 1
        except SourceError as error:
            LOG.warning("%s", error)
            evidence.update(status=error.reason)
            unresolved.append({"ip": ip, "reason": error.reason})
            if error.reason in {"rate_limited", "http_401", "http_403"}:
                halted = error.reason
    if unresolved:
        status = "partial" if matched else "error"
    elif matched:
        status = "ok"
    return {"mode": mode, "status": status, "attempted": attempted, "matched": matched,
            "unresolved": unresolved}


def is_public_ip(ip):
    address = ipaddress.ip_address(ip)
    return address.is_global and not (address.is_multicast or address.is_reserved
                                       or address.is_unspecified or address.is_loopback
                                       or address.is_link_local
                                       or getattr(address, "is_site_local", False))


def assess_risk(finding, dns_threshold):
    if finding["type"] == "dns_burst":
        rep = finding["correlation"]["virustotal"]
        frequency_points = 60 * min(finding["queries"] / (2 * dns_threshold), 1)
        reputation_points = 40 * min((rep.get("malicious", 0) + 0.5 * rep.get("suspicious", 0)) / 5, 1)
        factors = {"frequency_points": round(frequency_points, 1),
                   "reputation_points": round(reputation_points, 1),
                   "reputation_status": rep["status"]}
    else:
        frequency_points = 8.5 * finding["cvss"]
        reputation_points = 15 if finding["known_exploitation"] is True else 0
        factors = {"cvss_points": round(frequency_points, 1),
                   "exploitation_points": reputation_points,
                   "known_exploitation": finding["known_exploitation"]}
    score = round(frequency_points + reputation_points, 1)
    level = LEVELS[sum(score >= boundary for boundary in (40, 60, 80))]
    finding.update(risk_score=score, risk_level=level, risk_factors=factors)


def respond(findings):
    """Return high/critical findings eligible for external notification."""
    notifications = []
    for finding in findings:
        level = finding["risk_level"]
        subject = finding.get("ip") or finding["cve"]
        description = (f"{subject}, {finding['queries']} DNS-запросов/мин"
                       if finding["type"] == "dns_burst"
                       else f"{subject} (CVSS {finding['cvss']:.1f}): проверить применимость обновления")
        summary = f"{description}, риск {level} ({finding['risk_score']:.1f}/100)"
        if level == "low":
            finding["response"] = "log_only"
            LOG.info("Низкий риск: %s", summary)
        elif level == "medium":
            finding["response"] = "console_review"
            LOG.info("Ручная проверка: %s", summary)
            print(f"[ПРОВЕРКА] {summary}")
        else:
            notifications.append(finding)
            if level == "critical" and finding["type"] == "dns_burst":
                finding["response"] = "simulated_ip_block"
                print(f"[ИМИТАЦИЯ БЛОКИРОВКИ] {summary}")
            elif level == "critical":
                finding["response"] = "urgent_console_notification"
                print(f"[СРОЧНОЕ УВЕДОМЛЕНИЕ] {summary}")
            else:
                finding["response"] = "console_notification"
                print(f"[УВЕДОМЛЕНИЕ] {summary}")
            LOG.warning("Реакция %s: %s", finding["response"], summary)
    return notifications


def notify(channel, notifications, settings, secrets):
    if not channel:
        return "disabled"
    if not notifications:
        return "no_findings"
    critical = sum(item["risk_level"] == "critical" for item in notifications)
    summary = (f"Мониторинг ИБ: критических сигналов {critical}, высоких "
               f"{len(notifications) - critical}. Подробности в локальном отчёте.")
    if channel == "telegram":
        token, chat = secrets.get("TELEGRAM_BOT_TOKEN"), secrets.get("TELEGRAM_CHAT_ID")
        if not token or not chat:
            LOG.error("Для Telegram нужны TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID.")
            return "configuration_error"
        try:
            response = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                                     json={"chat_id": chat, "text": summary},
                                     timeout=HTTP_TIMEOUT, allow_redirects=False)
            if response.status_code == 200 and response.json().get("ok") is True:
                return "sent"
        except (requests.RequestException, ValueError, AttributeError):
            pass
    elif channel == "email":
        username, password = secrets.get("SMTP_USERNAME"), secrets.get("SMTP_PASSWORD")
        if not username or not password or not all(settings.get(k) for k in ("host", "sender", "recipient")):
            LOG.error("Для email настройте SMTP в конфигурации и задайте SMTP_USERNAME и SMTP_PASSWORD.")
            return "configuration_error"
        message = EmailMessage()
        try:
            message["Subject"] = "Мониторинг ИБ"
            message["From"] = settings["sender"]
            message["To"] = settings["recipient"]
            message.set_content(summary)
            context = ssl.create_default_context()
            with smtplib.SMTP(settings["host"], settings["port"], timeout=HTTP_TIMEOUT[1]) as smtp:
                smtp.starttls(context=context)
                smtp.login(username, password)
                smtp.send_message(message)
            return "sent"
        except (OSError, smtplib.SMTPException, ValueError):
            pass
    LOG.error("Канал %s не подтвердил доставку.", channel)
    return "delivery_error"
