"""Period-based audit views and knowledge metrics."""

import re
from collections import Counter, defaultdict
from datetime import date, datetime, time, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import func, select

from hub.db import answer_feedback, audit, chunks, documents, sources, versions
from hub.masking import mask, read_config, rules_from, use_rules

REQUESTS = ("search", "answer", "document", "sources")
STOP_WORDS = set(
    "что как где кто когда про это для вопрос какой какие сколько почему или если при "
    "the a an how what where when who is are of to for about and does can".split()
)


def period(start, end):
    today = datetime.now(timezone.utc).date()
    end = end or today
    if not date(2000, 1, 1) <= end <= today:
        raise HTTPException(422, "invalid_date_range")
    start = start or end - timedelta(days=6)
    if not 0 <= (end - start).days < 90:
        raise HTTPException(422, "invalid_date_range")
    return start, end


def period_filter(start, end):
    return (
        audit.c.time >= datetime.combine(start, time.min, timezone.utc),
        audit.c.time < datetime.combine(end + timedelta(days=1), time.min, timezone.utc),
    )


def feedback_join(statement):
    return statement.outerjoin(answer_feedback, answer_feedback.c.audit_id == audit.c.id)


def policy_decision(status, details):
    policy = details.get("policy") or {}
    if policy.get("decision"):
        return policy["decision"], policy.get("reason")
    if status in {"invalid_credentials", "login_required", "invalid_csrf_token", "document_unavailable"}:
        return "deny", status
    return "undetermined", None


def audit_entries(conn, start, end, operation, status, agent, user, offset, limit):
    conditions = list(period_filter(start, end))
    for value, column in (
        (operation, audit.c.operation), (status, audit.c.status), (agent, audit.c.agent), (user, audit.c.user_id),
    ):
        if value:
            conditions.append(column == value)
    total = conn.scalar(select(func.count()).select_from(audit).where(*conditions))
    rows = conn.execute(feedback_join(select(
        audit, answer_feedback.c.helpful, answer_feedback.c.comment,
    )).where(*conditions).order_by(audit.c.time.desc(), audit.c.id.desc()).offset(offset).limit(limit)).mappings()
    _, overrides = read_config(conn)
    entries = []
    with use_rules(rules_from(overrides), "delivery"):
        for row in rows:
            details = dict(row["details"] or {})
            if details.get("query"):
                details["query"] = mask(details["query"])
            feedback = None if row["helpful"] is None else {
                "helpful": row["helpful"], "comment": mask(row["comment"] or ""),
            }
            entries.append({key: value for key, value in row.items() if key not in {"details", "helpful", "comment"}}
                           | {"details": details, "feedback": feedback})
    return {"total": total, "items": entries}


def top(counter, names=None):
    names = names or {}
    return [{"id": key, "name": names.get(key, key), "count": value} for key, value in counter.most_common(10)]


def rate(part, total):
    return round(part * 100 / total, 1) if total else None


def dashboard(conn, start: date, end: date):
    counts, daily, denies, masks = Counter(), defaultdict(Counter), Counter(), Counter()
    agents, users, used_sources, used_docs, topics, unanswered = [Counter() for _ in range(6)]
    score_totals, score_counts = Counter(), Counter()
    total_ms = 0.0
    version_map = dict(conn.execute(select(versions.c.id, versions.c.document_id)).tuples().all())
    _, overrides = read_config(conn)
    rows = conn.execute(feedback_join(select(
        audit.c.time, audit.c.agent, audit.c.user_id, audit.c.operation, audit.c.status,
        audit.c.duration_ms, audit.c.details, answer_feedback.c.helpful,
    )).where(audit.c.operation.in_(REQUESTS), *period_filter(start, end))).mappings()
    with use_rules(rules_from(overrides), "delivery"):
        for row in rows.yield_per(500):
            details = row["details"] or {}
            timestamp = row["time"]
            day = (timestamp.astimezone(timezone.utc) if timestamp.tzinfo else timestamp).date().isoformat()
            counts["requests"] += 1
            daily[day]["requests"] += 1
            if row["agent"]:
                agents[row["agent"]] += 1
            if row["user_id"]:
                users[row["user_id"]] += 1
            if row["duration_ms"] is not None:
                total_ms += row["duration_ms"]
                counts["timed"] += 1
            decision, reason = policy_decision(row["status"], details)
            if decision == "deny":
                denies[reason or "unknown"] += 1
                daily[day]["denied"] += 1
                if reason in {"document_forbidden", "access_changed", "document_unavailable"}:
                    counts["blocked_documents"] += 1
            for event in details.get("masking", []):
                masks[event["rule_id"]] += event.get("count", 1)
            hits = details.get("hits") or []
            source_ids = {item["source_id"] for item in hits if item.get("source_id")}
            doc_ids = {item.get("document_id") or version_map.get(item.get("version_id")) for item in hits}
            if details.get("document_id") and decision != "deny" and row["status"] == "allow":
                doc_ids.add(details["document_id"])
                if details.get("source_id"):
                    source_ids.add(details["source_id"])
            used_sources.update(source_ids)
            used_docs.update(item for item in doc_ids if item)
            for hit in hits:
                if isinstance(hit.get("score"), (float, int)):
                    kind = hit.get("score_type") or "historical"
                    score_totals[kind] += hit["score"]
                    score_counts[kind] += 1
            query = mask(details["query"]) if details.get("query") else ""
            words = re.findall(r"[a-zа-яё][a-zа-яё0-9-]{2,}", re.sub(r"\[[^\]]+\]", " ", query.casefold()))
            topics.update({word: 1 for word in sorted(set(words) - STOP_WORDS)})
            if row["operation"] != "answer" or row["status"] not in {"allow", "insufficient_evidence"}:
                continue
            counts["answers"] += 1
            if details.get("citations"):
                counts["cited"] += 1
            if row["status"] == "insufficient_evidence":
                counts["unanswered"] += 1
                daily[day]["unanswered"] += 1
                if query:
                    unanswered[query] += 1
            if row["helpful"] is not None:
                counts["feedback"] += 1
                counts["helpful"] += int(row["helpful"])

        source_names = {key: mask(name) for key, name in conn.execute(
            select(sources.c.id, sources.c.name).where(sources.c.id.in_(key for key, _ in used_sources.most_common(10)))
        )}
        titles = {key: mask(title) for key, title in conn.execute(
            select(documents.c.id, versions.c.title).join(versions, versions.c.id == documents.c.published_version)
            .where(documents.c.id.in_(key for key, _ in used_docs.most_common(10)))
        )}
    published = select(documents.c.published_version).where(
        documents.c.published_version.is_not(None), documents.c.withdrawn.is_(False),
    )
    document_count = conn.scalar(select(func.count()).select_from(published.subquery()))
    chunk_count = conn.scalar(select(func.count()).select_from(chunks).where(chunks.c.version_id.in_(published)))
    denied = sum(denies.values())
    days = [(start + timedelta(days=i)).isoformat() for i in range((end - start).days + 1)]
    return {
        "period": {"from": start, "to": end},
        "volume": {"requests": counts["requests"], "agents": len(agents), "users": len(users),
                   "documents": document_count, "chunks": chunk_count},
        "security": {"denied": denied, "deny_rate": rate(denied, counts["requests"]),
                     "blocked_documents": counts["blocked_documents"], "masking_matches": sum(masks.values()),
                     "reasons": top(denies), "rules": top(masks)},
        "quality": {"answers": counts["answers"], "cited": counts["cited"], "citation_rate": rate(counts["cited"], counts["answers"]),
                    "unanswered": counts["unanswered"], "unanswered_rate": rate(counts["unanswered"], counts["answers"]),
                    "feedback": counts["feedback"], "helpful": counts["helpful"],
                    "helpful_rate": rate(counts["helpful"], counts["feedback"]),
                    "scores": [{"type": kind, "average": round(score_totals[kind] / count, 4), "count": count}
                               for kind, count in sorted(score_counts.items())],
                    "average_ms": round(total_ms / counts["timed"], 1) if counts["timed"] else None},
        "series": [{"date": day, "requests": daily[day]["requests"], "denied": daily[day]["denied"],
                    "unanswered": daily[day]["unanswered"]} for day in days],
        "top": {"agents": top(agents), "users": top(users), "sources": top(used_sources, source_names),
                "documents": top(used_docs, titles), "topics": top(topics), "unanswered": top(unanswered)},
    }
