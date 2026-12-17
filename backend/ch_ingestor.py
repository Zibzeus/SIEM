#!/usr/bin/env python3
"""DEPRECATED: Python ClickHouse ingestor replaced by Rust rastro-ingestor + NATS JetStream."""
import sys


def main() -> int:
    print(
        "[DEPRECATED] backend/ch_ingestor.py has been retired.\n"
        "Use the Rust JetStream ingestor binary (/opt/rastrosoc/bin/rastro-ingestor, "
        "built from rust/rastro-ingestor/) with NATS JetStream (deploy/nats/nats-server.conf).",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
