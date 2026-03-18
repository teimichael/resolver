#!/bin/sh

FILENAME="$1"
TIMEOUT="$2"
BIN="$3"
MAIN="$4"

if [ -n "$BIN" ] && [ -f "$BIN/solc" ]; then
    export PATH="$BIN:$PATH"
    chmod +x "$BIN/solc"
fi

if [ "$TIMEOUT" -gt 0 ]; then
    timeout $TIMEOUT python -m resolver.compiler --check "$FILENAME"
else
    python -m resolver.compiler --check "$FILENAME"
fi
