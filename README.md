# SigmaOS-audit-manager

Security audit event logging for SigmaOS with integrity chaining.

## Features

- **Event Categories**: Authentication, authorization, file access, config, network, process, crypto
- **Outcomes**: Success, failure, denied
- **Integrity Chain**: Each event hash-chained to the previous (tamper-evident)
- **Chain Verification**: Verify integrity from any point forward
- **Details**: Arbitrary key/value metadata per event
- **Retention**: Configurable max events with pruning
- **Statistics**: Outcome and category counts
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/audit-manager.json`

## CLI

```
sigmaos-audit-manager record <id> <category> <action> <subject> <outcome> [target] [origin]
sigmaos-audit-manager get <id>
sigmaos-audit-manager list [category]
sigmaos-audit-manager by-subject <subject>
sigmaos-audit-manager by-outcome <outcome>
sigmaos-audit-manager verify
sigmaos-audit-manager stats
sigmaos-audit-manager max-events <n>
sigmaos-audit-manager path
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-system-logger](https://github.com/AaryanSinghChauhan09/SigmaOS-system-logger) — System logger for SigmaOS
- [SigmaOS-security-scanner](https://github.com/AaryanSinghChauhan09/SigmaOS-security-scanner) — Security vulnerability scanning
- [SigmaOS-privilege-manager](https://github.com/AaryanSinghChauhan09/SigmaOS-privilege-manager) — SigmaOS privilege manager for sudo/doas-like privilege escalation
