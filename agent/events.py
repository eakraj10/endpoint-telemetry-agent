"""
Event schema. Shared between agent and collector to avoid duplication.

We model events as dicts (not dataclasses) because they come from osquery
as JSON and going through dataclass serialization for every event would
add overhead with no real benefit. We do define the expected fields here
so reviewers (and you) know what the contract is.

Three event types:

  process_events:
    {
      "type": "process",
      "ts": float,
      "host": str,
      "pid": int,
      "ppid": int,
      "name": str,         # e.g. "bash"
      "path": str,         # e.g. "/bin/bash"
      "cmdline": str,
      "parent_name": str,  # e.g. "Microsoft Word"
      "user": str,
    }

  file_events:
    {
      "type": "file",
      "ts": float,
      "host": str,
      "action": str,       # "created" | "modified" | "deleted"
      "path": str,
      "user": str,
    }

  network_events:
    {
      "type": "network",
      "ts": float,
      "host": str,
      "pid": int,
      "process_name": str,
      "remote_ip": str,
      "remote_port": int,
      "action": str,       # "connect" | "listen"
    }
"""

EVENT_TYPES = ("process", "file", "network")
