# ADR 0030: Bound daemon connection and unlock lifetime

Status: Proposed

The prior idle timer was suspended by any accepted connection. Keep the
no-connection timer, but bound authenticated transport reads and writes by the
configured idle interval and cap concurrent connections at 64, including
handshakes. A separate absolute timer starts at unlock and expires after at
most 24 hours; it is not renewed by clients. The existing cancellation,
close, join and lock path remains the sole shutdown path. A helper or an
in-flight authorized operation cannot be recalled after its external effect.

Acceptance: a silent peer and blocked writer expire, admission refuses excess
connections and recovers slots, and actively connected peers cannot prevent
absolute expiry. Preserve existing revocation, shutdown, platform and race
tests. The connection cap may reject a new lock connection while saturated;
the absolute timer and owner process signals remain available.
