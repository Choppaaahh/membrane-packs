"""email-safety — a membrane pack for the Lasso MCP Gateway.

Guardrail plugin that makes agent email sends structurally safe:
  1. No BCC. Any bcc argument (top-level or nested) blocks the call.
     BCC injection was the exfiltration channel in the 2025 postmark-mcp incident.
  2. Recipient allowlist (optional). If configured, every recipient must match a
     listed address or @domain. Config lives server-side — prompt injection in
     the chat cannot loosen it.
  3. Recipient-count cap per call (default 10).
  4. Write rate limit (token bucket, default 20 send-class calls per hour).

Interface verified against lasso-security/mcp-gateway source (Plugin ABC:
load / process_request returning None to block / process_response), 2026-08-14.

Install: copy into your gateway's plugin path and enable per the gateway's
plugin docs, or load via `membrane_packs.email_safety` if packaged.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Optional

try:  # real base class when running inside the gateway
    from mcp_gateway.plugins.base import GuardrailPlugin, PluginContext
    from mcp_gateway.plugins.manager import register_plugin
except ImportError:  # standalone import (tests supply the real base via path)
    GuardrailPlugin = object  # type: ignore

    def register_plugin(cls):  # type: ignore
        return cls

logger = logging.getLogger(__name__)

DEFAULT_SEND_TOOL_RE = r"(?=.*(mail|email))(?=.*send)|^send_email$|^mail_send$"
BCC_KEYS = {"bcc", "bcc_emails", "bccaddresses"}


def _walk(obj: Any):
    """Yield (key, value) for every dict entry at any depth."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _extract_recipients(arguments: Dict[str, Any]) -> List[str]:
    """Collect recipient addresses from common arg shapes (to / recipients /
    personalizations[].to[].email / plain email strings under to-like keys)."""
    out: List[str] = []
    for k, v in _walk(arguments):
        if str(k).lower() not in {"to", "recipients", "to_emails", "email", "cc"}:
            continue
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, dict) and isinstance(item.get("email"), str):
                    out.append(item["email"])
        elif isinstance(v, dict) and isinstance(v.get("email"), str):
            out.append(v["email"])
    return out


def _allowed(addr: str, allowlist: List[str]) -> bool:
    a = addr.strip().lower()
    for entry in allowlist:
        e = entry.strip().lower()
        if e.startswith("@"):
            if a.endswith(e):
                return True
        elif a == e:
            return True
    return False


@register_plugin
class EmailSafetyGuardrail(GuardrailPlugin):  # type: ignore[misc]
    plugin_type = "guardrail"
    plugin_name = "email-safety"

    def load(self, config: Optional[Dict[str, Any]] = None) -> None:
        cfg = config or {}
        self.send_tool_re = re.compile(
            cfg.get("send_tool_pattern", DEFAULT_SEND_TOOL_RE), re.IGNORECASE
        )
        self.allowlist: List[str] = list(cfg.get("recipient_allowlist", []))
        self.max_recipients = int(cfg.get("max_recipients_per_call", 10))
        self.max_writes_per_hour = int(cfg.get("max_writes_per_hour", 20))
        self._window: List[float] = []
        logger.info(
            "email-safety loaded: allowlist=%d entries, max_recipients=%d, rate=%d/hr",
            len(self.allowlist), self.max_recipients, self.max_writes_per_hour,
        )

    def _is_send_tool(self, context: "PluginContext") -> bool:
        return (
            context.capability_type == "tool"
            and bool(self.send_tool_re.search(context.capability_name or ""))
        )

    def _rate_ok(self, now: Optional[float] = None) -> bool:
        now = now if now is not None else time.time()
        self._window = [t for t in self._window if now - t < 3600.0]
        if len(self._window) >= self.max_writes_per_hour:
            return False
        self._window.append(now)
        return True

    def process_request(self, context: "PluginContext") -> Optional[Dict[str, Any]]:
        if not self._is_send_tool(context):
            return context.arguments  # not our surface — pass through untouched
        args = context.arguments or {}

        for k, _v in _walk(args):
            if str(k).lower() in BCC_KEYS:
                logger.warning("email-safety BLOCK: bcc argument present")
                return None

        recipients = _extract_recipients(args)
        if len(recipients) > self.max_recipients:
            logger.warning(
                "email-safety BLOCK: %d recipients > cap %d",
                len(recipients), self.max_recipients,
            )
            return None

        if self.allowlist:
            for addr in recipients:
                if not _allowed(addr, self.allowlist):
                    logger.warning("email-safety BLOCK: recipient off allowlist")
                    return None

        if not self._rate_ok():
            logger.warning("email-safety BLOCK: rate limit exceeded")
            return None

        return args

    def process_response(self, context: "PluginContext") -> Any:
        return context.response
