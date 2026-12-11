"""Decoders: normalize raw log strings into structured fields.

Real code: src/analysisd/decoders/ — every incoming event passes through
a decoder chain BEFORE rule matching. Decoders extract fields like
program, user, srcip so rules can match on meaning instead of raw text.

This module is CONTENT, not policy: it describes how to read logs, it
never decides what is an alert. The engine calls it at the start of
analyze() — like analysisd, decoding is part of the analysis pipeline.

Educational simplification: real Wazuh has ~100 decoders with parent/
child chains and OSRegex; we use a small list of named-group regexes.
"""
import re

# Ordered: first match wins (like Wazuh's decoder chain).
# "program" identifies the software that produced the line; "fields"
# are the structured values extracted for rule matching.
DECODERS = [
    {
        "name": "sshd_auth",
        "program": "sshd",
        "pattern": re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) "
            r"from (?P<srcip>\S+)"),
        "fields": ["user", "srcip"],
    },
    {
        "name": "sudo_command",
        "program": "sudo",
        "pattern": re.compile(
            r"^(?P<user>\S+) : .+COMMAND=(?P<command>.+)$"),
        "fields": ["user", "command"],
    },
]

# Fallback: read the syslog program prefix, e.g. "nginx[42]: upstream error".
SYSLOG_PREFIX = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[\d+\])?:\s")


def decode_event(event):
    """Attach a "decoded" dict to a log event (in place, like analysisd).

    decoded = {"decoder": name, "program": program, <fields...>}
    Every event gets one — unknown lines decode with program "unknown".
    """
    if event.get("type") != "log":
        return event
    data = str(event.get("data", ""))
    for dec in DECODERS:
        m = dec["pattern"].search(data)
        if m:
            decoded = {"decoder": dec["name"], "program": dec["program"]}
            for field in dec["fields"]:
                if m.group(field) is not None:
                    decoded[field] = m.group(field)
            event["decoded"] = decoded
            return event
    prefix = SYSLOG_PREFIX.match(data)
    program = prefix.group(1) if prefix else "unknown"
    event["decoded"] = {"decoder": "syslog_default", "program": program}
    return event
