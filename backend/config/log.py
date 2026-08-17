"""
Structured (JSON) logging for the crawler (Phase 10).

One JSON object per line so a log platform (CloudWatch, Loki, ELK, …) can index
fields and alert on them without regex-scraping. Any keyword passed via
`logger.warning("event_name", extra={...})` becomes a top-level field, so the
message is the EVENT NAME and the extras are structured context — see
docs/observability.md for the alertable events.
"""

import json
import logging

# Attributes the stdlib puts on every LogRecord — everything else on the record
# was passed by us via `extra=` and should be surfaced as a structured field.
_RESERVED = set(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__
) | {"message", "asctime", "taskName"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)
