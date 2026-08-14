"""messaging-blast-radius — a membrane pack for the Lasso MCP Gateway.

Guardrail plugin that caps the blast radius of agent-originated outbound
messages (SMS / chat / text tools):
  1. Recipient-count cap per call (default 1 — bulk requires explicit config).
  2. Destination allowlist (optional): exact numbers or prefixes (e.g. "+1").
     Server-side config; chat-side prompt injection cannot loosen it.
  3. Write rate limit (token bucket, default 10 message-class calls per hour).

Honest scope: this governs the agent path through THIS gateway. Carrier-level
fraud (SMS pumping economics, number reputation) is account/carrier-side —
pair with provider-side controls. A seatbelt for the seat you are sitting in.

Interface verified against lasso-security/mcp-gateway source, 2026-08-14.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Optional

try:
    from mcp_gateway.plugins.base import GuardrailPlugin, PluginContext
    from mcp_gateway.plugins.manager import register_plugin
except ImportError:
    GuardrailPlugin = object  # type: ignore

    def register_plugin(cls):  # type: ignore
        return cls

logger = logging.getLogger(__name__)

DEFAULT_MSG_TOOL_RE = r"(?=.*(sms|message|text))(?=.*(send|create))|^send_sms$|^messages_create$"


def _walk(obj: Any):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _extract_destinations(arguments: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for k, v in _walk(arguments):
        if str(k).lower() not in {"to", "destination", "destinations", "recipients", "phone", "numbers"}:
            continue
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            out.extend(x for x in v if isinstance(x, str))
    return out


def _dest_allowed(dest: str, allowlist: List[str]) -> bool:
    d = re.sub(r"[\s()-]", "", dest)
    for entry in allowlist:
        e = re.sub(r"[\s()-]", "", entry)
        if e.endswith("*"):
            if d.startswith(e[:-1]):
                return True
        elif d == e:
            return True
    return False


@register_plugin
class MessagingBlastRadiusGuardrail(GuardrailPlugin):  # type: ignore[misc]
    plugin_type = "guardrail"
    plugin_name = "messaging-blast-radius"

    def load(self, config: Optional[Dict[str, Any]] = None) -> None:
        cfg = config or {}
        self.msg_tool_re = re.compile(
            cfg.get("message_tool_pattern", DEFAULT_MSG_TOOL_RE), re.IGNORECASE
        )
        self.dest_allowlist: List[str] = list(cfg.get("destination_allowlist", []))
        self.max_destinations = int(cfg.get("max_destinations_per_call", 1))
        self.max_writes_per_hour = int(cfg.get("max_writes_per_hour", 10))
        self._window: List[float] = []
        logger.info(
            "messaging-blast-radius loaded: allowlist=%d, max_dest=%d, rate=%d/hr",
            len(self.dest_allowlist), self.max_destinations, self.max_writes_per_hour,
        )

    def _is_msg_tool(self, context: "PluginContext") -> bool:
        return (
            context.capability_type == "tool"
            and bool(self.msg_tool_re.search(context.capability_name or ""))
        )

    def _rate_ok(self, now: Optional[float] = None) -> bool:
        now = now if now is not None else time.time()
        self._window = [t for t in self._window if now - t < 3600.0]
        if len(self._window) >= self.max_writes_per_hour:
            return False
        self._window.append(now)
        return True

    def process_request(self, context: "PluginContext") -> Optional[Dict[str, Any]]:
        if not self._is_msg_tool(context):
            return context.arguments
        args = context.arguments or {}

        destinations = _extract_destinations(args)
        if len(destinations) > self.max_destinations:
            logger.warning(
                "messaging-blast-radius BLOCK: %d destinations > cap %d",
                len(destinations), self.max_destinations,
            )
            return None

        if self.dest_allowlist:
            for dest in destinations:
                if not _dest_allowed(dest, self.dest_allowlist):
                    logger.warning("messaging-blast-radius BLOCK: destination off allowlist")
                    return None

        if not self._rate_ok():
            logger.warning("messaging-blast-radius BLOCK: rate limit exceeded")
            return None

        return args

    def process_response(self, context: "PluginContext") -> Any:
        return context.response
