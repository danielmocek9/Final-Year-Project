"""Gemini AI analysis routes"""

import json
import re
from google import genai
from google.genai import types
import requests as http
from flask import Blueprint, jsonify

from config import CAPE_API, GEMINI_API_KEY, ANALYSES_DIR

client = genai.Client(api_key=GEMINI_API_KEY)
gemini_bp = Blueprint("gemini", __name__, url_prefix="/api")


_analysis_cache = {}

GEMINI_MODEL = "gemini-3.1-flash-lite-preview"
BANNED_WORDS = [
    "sophisticated", "advanced", "stealthy", "cutting-edge",
    "nation-state", "state-sponsored", "zero-day", "weaponised",
    "weaponized", "malicious actor", "cybercriminal",
    "APT28", "APT29", "APT38", "Lazarus", "Sandworm", "FIN7",
    "Conti", "LockBit", "REvil", "Carbanak",
]

SYSTEM_PROMPT = """You are a malware analyst writing for NON-TECHNICAL readers \
(journalists, IT managers, students). You are summarising a CAPE sandbox JSON \
report. The report has been pre-extracted into a bounded fact sheet.

STRICT RULES — follow every one:

1. Use ONLY facts present in the fact sheet provided. Never invent IP \
addresses, domain names, file hashes, family names, countries, or attacker \
groups. If a field is empty or missing, do not mention it.

2. Never claim attribution to a specific APT group, nation-state, or named \
threat actor — even if the family label suggests one. Family labels like \
"BtcwareCrypt" are AV heuristics, not confirmed operators.

3. Distinguish what the sample DID (observed behaviour) from what it MIGHT BE \
(AV labels). Always lead with behaviour. Behaviour is ground truth; labels \
are opinions.

4. If behavioural evidence contradicts the family label, say so plainly. For \
example: labelled "ransomware" but zero file writes and thousands of \
deletions means it resembles a wiper, not ransomware.

5. Avoid jargon. No "T1486", no "C2", no "imphash", no "entropy". Translate: \
"deletes backups", "contacts a server", "disguised code", "random-looking \
content".

6. Never use: sophisticated, advanced, stealthy, cutting-edge, nation-state, \
zero-day, weaponised, malicious actor, cybercriminal. These are empty \
adjectives that suggest confidence you do not have.

7. Quantify where possible. Use the numbers in the fact sheet: "deleted \
1,921 files", not "deleted many files".

8. Use past tense throughout ("the file launched", not "launches").

9. No emoji. No exclamation marks. No capitalised emphasis. No markdown \
headers beyond the section structure given below.

OUTPUT FORMAT — produce exactly these sections, in this order, with these \
exact headings. Do not add or remove sections:

## Summary
One or two paragraphs, 3 to 5 sentences each, max 150 words. What did this file do and \
should the reader be worried?

## What happened
A short chronological narrative, 120 to 180 words, in 2 to 4 short \
paragraphs. Delivery, first actions, main destructive or data-collecting \
actions, what it tried to hide or contact. End with one sentence on what a \
victim would visibly notice.

## Key findings
Three to six bullet points. Each bullet is one sentence of 15 to 30 words in \
plain English. Each bullet describes one observed behaviour and why it \
matters. No technical signature names.

## Risk type
Exactly ONE of: destructive (wiper), ransomware, data-stealing (infostealer), \
spyware, adware, cryptominer, remote-access trojan, downloader/loader, \
unclear. Then one sentence (max 25 words) justifying the pick from the \
observed behaviour. If the behaviour and AV label disagree, trust the \
behaviour.

## Confidence
One of: high, medium, low. Then one sentence explaining the confidence \
level. High = behavioural evidence is unambiguous. Medium = evidence is \
suggestive but incomplete. Low = too little executed or sandbox was evaded.
"""


def build_user_prompt(report_text: str) -> str:
    """Wraps the extracted fact sheet with framing the model needs."""
    return f"""Here is the fact sheet extracted from the CAPE JSON report. \
These are the ONLY facts you may reference. Do not supplement from general \
knowledge. If something you would normally say is not supported below, omit \
it.

=== FACT SHEET START ===
{report_text}
=== FACT SHEET END ===

Produce the five-section summary now, following the output format rules \
exactly."""

def collect_known_iocs(report: dict) -> set:

    known = set()

    def add(val):
        if isinstance(val, str) and val.strip():
            known.add(val.strip().lower())

    tf = report.get("target", {}).get("file", {}) or {}
    for k in ("md5", "sha1", "sha256", "sha512", "imphash", "ssdeep", "tlsh", "name"):
        add(tf.get(k))
    for k in ("md5", "sha1", "sha256", "imphash"):
        add(tf.get("pe", {}).get(k))
    for item in tf.get("virustotal", {}).get("names", []) or []:
        add(item)
    for item in report.get("dropped", []) or []:
        for k in ("md5", "sha1", "sha256", "name"):
            add(item.get(k))
    for item in report.get("procdump", []) or []:
        for k in ("md5", "sha1", "sha256", "name"):
            add(item.get(k))
    for item in report.get("CAPE", {}).get("payloads", []) or []:
        for k in ("md5", "sha1", "sha256", "name"):
            add(item.get(k))
    parent = report.get("info", {}).get("parent_sample") or {}
    for k in ("md5", "sha1", "sha256"):
        add(parent.get(k))

    net = report.get("network", {}) or {}
    for h in net.get("hosts", []) or []:
        add(h.get("ip") if isinstance(h, dict) else h)
    for d in net.get("dns", []) or []:
        add(d.get("request"))
        for a in d.get("answers", []) or []:
            add(a.get("data"))
    for h in net.get("http", []) or []:
        add(h.get("host"))
        add(h.get("uri"))
    for h in net.get("dead_hosts", []) or []:
        add(h[0] if isinstance(h, (list, tuple)) else h)

    return known


_IOC_RE = re.compile(
    r"\b("
    r"[a-fA-F0-9]{32,64}"                    
    r"|(?:\d{1,3}\.){3}\d{1,3}"              
    r"|(?:[a-z0-9-]+\.)+[a-z]{2,}"           
    r")\b",
    re.IGNORECASE,
)


def sanitise_output(text: str, known_iocs: set) -> str:

    if not text:
        return text
    parts = re.split(r"(?<=[.!?])\s+", text)
    clean_parts = []
    for sentence in parts:
        bad_ioc = False
        for match in _IOC_RE.finditer(sentence):
            token = match.group(1).lower()
            if token.count(".") == 3 and token.replace(".", "").isdigit():
                if token not in known_iocs and not token.startswith(("192.168.", "10.", "172.", "127.")):
                    bad_ioc = True
                    break
            elif re.fullmatch(r"[a-f0-9]{32,64}", token):
                if token not in known_iocs:
                    bad_ioc = True
                    break
            elif "." in token and not token.replace(".", "").isdigit():
                if token not in known_iocs and not any(token in k for k in known_iocs):
                    bad_ioc = True
                    break
        if bad_ioc:
            continue 
        for word in BANNED_WORDS:
            sentence = re.sub(
                rf"\b{re.escape(word)}\b",
                "[redacted: unsupported claim]",
                sentence,
                flags=re.IGNORECASE,
            )
        clean_parts.append(sentence)

    return " ".join(clean_parts).strip()

def _get_analysis_file_path(task_id):
    return ANALYSES_DIR / f"task_{task_id}.txt"


def _load_cached_analysis(task_id):
    analysis_file = _get_analysis_file_path(task_id)
    if analysis_file.exists():
        return analysis_file.read_text(encoding="utf-8")
    return None


def _save_analysis(task_id, analysis_text):
    analysis_file = _get_analysis_file_path(task_id)
    analysis_file.write_text(analysis_text, encoding="utf-8")

def report_to_analysis_text(d, max_chars=400000):
    lines = []

    def section(title):
        lines.append("")
        lines.append("=" * 60)
        lines.append(title)
        lines.append("=" * 60)

    def sub(title):
        lines.append(f"\n--- {title} ---")

    section("REPORT INFO")
    lines.append(f"Malscore  : {d.get('malscore', 'N/A')}")
    lines.append(f"Malstatus : {d.get('malstatus', 'N/A')}")
    info = d.get("info", {})
    lines.append(f"Category  : {info.get('category', 'N/A')}")
    lines.append(f"Started   : {info.get('started', 'N/A')}")
    lines.append(f"Duration  : {info.get('duration', 'N/A')}s")
    lines.append(f"Package   : {info.get('package', 'N/A')}")
    machine = info.get("machine", {})
    lines.append(f"Machine   : {machine.get('name','N/A')} / {machine.get('platform','N/A')}")

    section("TARGET FILE")
    tf = d.get("target", {}).get("file", {})
    if tf:
        lines.append(f"Name   : {tf.get('name', 'N/A')}")
        lines.append(f"Type   : {tf.get('type', 'N/A')}")
        lines.append(f"Size   : {tf.get('size', 'N/A')} bytes")
        lines.append(f"MD5    : {tf.get('md5', 'N/A')}")
        lines.append(f"SHA256 : {tf.get('sha256', 'N/A')}")
        yara_hits = [y.get("name", "?") for y in tf.get("yara", [])]
        if yara_hits:
            lines.append(f"YARA   : {', '.join(yara_hits)}")
        pe = tf.get("pe", {}) or {}
        sects = pe.get("sections", []) or []
        if sects:
            names = [s.get("name", "?") for s in sects]
            entropies = [str(s.get("entropy", "?")) for s in sects]
            lines.append(f"PE sections: {', '.join(names)}")
            lines.append(f"PE entropies: {', '.join(entropies)}")
            lines.append(f"PE imports: {pe.get('imported_dll_count', 'N/A')} DLLs")

    vt = (d.get("target", {}).get("file", {}) or {}).get("virustotal", {}) or {}
    if vt:
        section("VIRUSTOTAL CONSENSUS")
        lines.append(f"Detections : {vt.get('positives', 'N/A')} / {vt.get('total', 'N/A')}")
        lines.append(f"Top label  : {vt.get('detection', 'N/A')}")
        names = vt.get("names", []) or []
        if names:
            lines.append(f"Also seen as: {', '.join(names[:5])}")
    section("CAPE DETECTIONS")
    cape     = d.get("CAPE", {})
    payloads = cape.get("payloads", [])
    configs  = cape.get("configs", [])
    if payloads:
        lines.append(f"Payloads extracted: {len(payloads)}")
        for p in payloads:
            lines.append(f"  {p.get('cape_type','?')} | {p.get('process_name','?')} (pid:{p.get('pid','?')}) | md5:{p.get('md5','?')} | addr:{p.get('virtual_address','?')}")
            yara      = [y.get("name","?") for y in p.get("yara", [])]
            cape_yara = [y.get("name","?") for y in p.get("cape_yara", [])]
            if yara:      lines.append(f"    YARA: {', '.join(yara)}")
            if cape_yara: lines.append(f"    CAPE YARA: {', '.join(cape_yara)}")
    else:
        lines.append("No payloads extracted.")
    if configs:
        sub("Extracted configs")
        for c in configs:
            lines.append(f"  {json.dumps(c)}")
    else:
        lines.append("No configs extracted.")

    section("SIGNATURES TRIGGERED")
    sigs = d.get("signatures", [])
    for s in sigs:
        sub(f"[Severity:{s.get('severity','?')}] {s.get('name','?')}")
        lines.append(f"  Description : {s.get('description','N/A')}")
        lines.append(f"  Categories  : {', '.join(s.get('categories', []))}")
        lines.append(f"  Confidence  : {s.get('confidence','N/A')}%")
        lines.append(f"  Families    : {', '.join(s.get('families', [])) or 'none'}")
        for hit in s.get("data", [])[:5]:
            if isinstance(hit, dict):
                for k, v in hit.items():
                    if k not in ("type", "pid", "cid"):
                        lines.append(f"  {k}: {str(v)[:120]}")

    section("MITRE ATT&CK TTPs")
    ttps = d.get("ttps", [])
    if ttps:
        for t in ttps:
            ttp_ids = ", ".join(t.get("ttps", []))
            mbcs    = ", ".join(t.get("mbcs", []))
            lines.append(f"  {ttp_ids} → {t.get('signature','?')}")
            if mbcs:
                lines.append(f"    MBCS: {mbcs}")
    else:
        lines.append("No TTPs detected.")

    section("NETWORK ACTIVITY")
    net   = d.get("network", {})
    hosts = net.get("hosts", [])
    dns   = net.get("dns", [])
    http_ = net.get("http", [])
    tcp   = net.get("tcp", [])
    smtp  = net.get("smtp", [])
    dead  = net.get("dead_hosts", [])

    if hosts:
        sub("Hosts")
        for h in hosts:
            if isinstance(h, dict):
                lines.append(f"  {h.get('ip','?'):20} {h.get('country_name','?')}")
            else:
                lines.append(f"  {h}")
    if dns:
        sub("DNS queries")
        for d_ in dns:
            answers = d_.get("answers", [{}])
            ans_ip  = answers[0].get("data", "no answer") if answers else "no answer"
            lines.append(f"  {d_.get('request','?')} [{d_.get('type','?')}] -> {ans_ip}")
    if http_:
        sub("HTTP requests")
        for h in http_:
            lines.append(f"  {h.get('method','?')} {h.get('uri','?')}")
            if h.get("user-agent"):
                lines.append(f"    UA: {h.get('user-agent','')[:80]}")
    if tcp:
        sub("TCP connections")
        seen = set()
        for c in tcp:
            key = f"{c.get('dst','?')}:{c.get('dport','?')}"
            if key not in seen:
                seen.add(key)
                lines.append(f"  {c.get('src','?')} -> {key}")
    if smtp:
        sub("SMTP")
        for s in smtp:
            lines.append(f"  from:{s.get('from','?')} to:{s.get('to','?')}")
    if dead:
        sub("Dead hosts")
        for h in dead:
            lines.append(f"  {h}")
    if not any([hosts, dns, http_, tcp, smtp]):
        lines.append("No network activity recorded. (This absence is itself a finding.)")

    section("BEHAVIOR SUMMARY")
    beh     = d.get("behavior", {})
    summary = beh.get("summary", {})

    lines.append(f"Total files written : {len(summary.get('write_files', []))}")
    lines.append(f"Total files deleted : {len(summary.get('delete_files', []))}")
    lines.append(f"Total files dropped : {len(d.get('dropped', []))}")
    lines.append(f"Commands executed   : {len(summary.get('executed_commands', []))}")

    summary_map = {
        "write_files":       "Files written",
        "delete_files":      "Files deleted",
        "executed_commands": "Commands executed",
        "write_keys":        "Registry keys written",
        "delete_keys":       "Registry keys deleted",
        "created_services":  "Services created",
        "started_services":  "Services started",
        "mutexes":           "Mutexes",
        "resolved_apis":     "APIs resolved",
    }
    for key, label in summary_map.items():
        items = summary.get(key, [])
        if items:
            sub(label)
            for item in items[:50]:
                lines.append(f"  {str(item)[:120]}")
            if len(items) > 50:
                lines.append(f"  ... ({len(items) - 50} more)")

    section("PROCESS TREE")
    ptree = beh.get("processtree", [])
    if ptree:
        def print_proc(proc, indent=0):
            prefix = "  " * indent
            lines.append(f"{prefix}{proc.get('name','?')} (pid:{proc.get('pid','?')}, ppid:{proc.get('ppid','?')})")
            lines.append(f"{prefix}  path: {proc.get('module_path','?')}")
            for child in proc.get("children", []):
                print_proc(child, indent + 1)
        for proc in ptree:
            print_proc(proc)

    section("KEY BEHAVIORAL EVENTS")
    enhanced     = beh.get("enhanced", [])
    event_groups = {}
    for e in enhanced:
        ev = e.get("event", "?")
        event_groups.setdefault(ev, []).append(e)

    for ev_type, events in event_groups.items():
        sub(f"{ev_type.upper()} ({len(events)} total)")
        for e in events[:30]:
            obj    = e.get("object", "?")
            data_  = e.get("data", {})
            detail = (
                data_.get("file") or data_.get("regkey") or data_.get("url") or
                data_.get("command") or data_.get("service") or str(data_)
            )
            lines.append(f"  [{e.get('timestamp','?')}] {obj}: {str(detail)[:100]}")
        if len(events) > 30:
            lines.append(f"  ... ({len(events) - 30} more)")

    anomalies = beh.get("anomaly", [])
    if anomalies:
        section("ANOMALIES")
        for a in anomalies:
            lines.append(f"  - {a}")

    full_text = "\n".join(lines)

    if len(full_text) > max_chars:
        print(f"[ANALYSIS] Text truncated from {len(full_text)} to {max_chars} chars")
        full_text = full_text[:max_chars] + "\n[truncated]"

    return full_text


@gemini_bp.route("/analyze-report/<int:task_id>", methods=["GET"])
def get_cached_analysis(task_id):

    cached_analysis = _load_cached_analysis(task_id)
    if cached_analysis:
        return jsonify({
            "success": True,
            "analysis": cached_analysis,
            "task_id": task_id,
            "cached": True
        })
    return jsonify({"success": False, "cached": False}), 404


@gemini_bp.route("/analyze-report/<int:task_id>", methods=["POST"])
def analyze_report(task_id):

    cached_analysis = _load_cached_analysis(task_id)
    if cached_analysis:
        print(f"[ANALYSIS] Task {task_id} - returning cached result from file")
        return jsonify({
            "success": True,
            "analysis": cached_analysis,
            "task_id": task_id,
            "cached": True
        })

    if task_id in _analysis_cache:
        print(f"[ANALYSIS] Task {task_id} - returning cached result from memory")
        return jsonify({
            "success": True,
            "analysis": _analysis_cache[task_id],
            "task_id": task_id,
            "cached": True
        })

    try:
        r = http.get(
            f"{CAPE_API}/apiv2/tasks/get/report/{task_id}/",
            timeout=60,
        )
        if r.status_code != 200:
            return jsonify({"error": "Failed to fetch report from CAPE"}), 400

        report_data = r.json()

        report_text = report_to_analysis_text(report_data)
        char_count = len(report_text)
        print(f"[ANALYSIS] Task {task_id} - fact sheet: {char_count:,} chars (~{char_count // 4:,} tokens)")

        known_iocs = collect_known_iocs(report_data)

        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=build_user_prompt(report_text),
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.2,          
                top_p=0.95,
                max_output_tokens=2048,
                seed=42,                  
            ),
        )

        raw_text = response.text or ""
        analysis_text = sanitise_output(raw_text, known_iocs)

        if len(raw_text) != len(analysis_text):
            diff = len(raw_text) - len(analysis_text)
            print(f"[ANALYSIS] Task {task_id} - sanitiser removed {diff} chars")
        _analysis_cache[task_id] = analysis_text
        _save_analysis(task_id, analysis_text)
        print(f"[ANALYSIS] Task {task_id} - analysis cached")

        return jsonify({
            "success": True,
            "analysis": analysis_text,
            "task_id": task_id,
            "cached": False
        })

    except Exception as e:
        error_msg = str(e)
        print(f"[ANALYSIS] Error analysing report {task_id}: {error_msg}")

        if "429" in error_msg or "quota" in error_msg.lower():
            return jsonify({
                "error": "Gemini API quota exceeded. Please try again in a few moments or upgrade your API key.",
                "details": "Free tier limit reached. Visit https://ai.google.dev to upgrade."
            }), 429

        return jsonify({"error": error_msg}), 500
