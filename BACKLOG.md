# Wiretap backlog

Keep each PR focused, reviewable and covered by tests. Use synthetic capture fixtures for tests that do not require local capture privileges.

| Ticket | Goal |
| --- | --- |
| WT-001 | Repo scaffold, BACKLOG.md, Linux + Windows CI, and raw socket capture loop (done, #1) |
| WT-002 | Interface picker and bounded live packet view (done, #3) |
| WT-003 | Plain-English packet summaries: DNS, HTTP, TCP, UDP, ICMP/ping and TLS SNI (done, #4) |
| WT-004 | Live filter by protocol, IP, or port (done, #5) |
| WT-005 | Follow a conversation (done, #6) |
| WT-006 | Packet layers and raw hex bytes view |
| WT-007 | Save and open Wireshark-readable .pcap files |
| WT-008 | Top bandwidth users (done, #7) |
| WT-009 | Beginner-friendly TUI polish, help, and onboarding (explicit --intro, ? help screen, per-view key bars) |
| WT-010 | Release v1.0.0 (held until WT-012 passes review and CI) |
| WT-011 | Corrective UI: modal help overlay, fitted bottom key bars, detail width, synthetic-terminal tests (done, #15) |
| WT-012 | Correct detail-view quit handling, narrow-terminal layouts, and synthetic-terminal coverage (done, #16) |
