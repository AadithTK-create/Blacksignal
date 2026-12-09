# BLACKSIGNAL — Portfolio description

## Project summary

Built BLACKSIGNAL, a modular, self-hosted SOC monitoring and incident investigation platform using FastAPI, asynchronous PyMongo, MongoDB, and a Next.js/TypeScript dashboard. It normalizes selected Windows, Sysmon, and Linux authentication telemetry; applies explainable rules; correlates evidence-backed alerts into incidents; and supports analyst assignment, investigation notes, risk assessment, local threat-intelligence lookups, and PDF reporting.

## Technical highlights

- Implemented HttpOnly cookie sessions, PBKDF2 password hashing, role-based access, collector API-key protection, rate limits, and audit records.
- Built bounded event ingestion with UTC normalization, source evidence retention, retry deduplication, and collector health reporting.
- Added deterministic authentication, Windows security-change, controlled-lab Sysmon, and local-indicator detections with ATT&CK references where supported.
- Built a real-data dashboard and searchable event explorer with explicit simulated-data labeling.
- Added opt-in, evidence-minimized AI investigation guidance that does not change alert verdicts or incident state.
- Created Docker Compose files with MongoDB authentication, a least-privilege application database account, non-root application containers, and loopback-only service ports.
- Added Python unit and isolated API integration checks plus frontend API-client tests.

## CV bullet

Designed and implemented BLACKSIGNAL, a full-stack defensive monitoring platform with authenticated telemetry ingestion, modular detection and incident correlation, risk scoring, an analyst workflow dashboard, PDF reporting, and secure container configuration using FastAPI, MongoDB, Next.js, TypeScript, and PowerShell/Python collectors.

## Scope note

BLACKSIGNAL is a portfolio and learning project, not a production enterprise SIEM. It covers selected telemetry and a small rule catalog; remote deployment, provider credentials, and real endpoint collection require environment-specific setup and authorization.
