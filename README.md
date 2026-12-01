# Challenge-3-Evaluation-Session-Troubles
Black-box security assessment of a local NoteKeep application, focusing on session handling, access control, and security vulnerabilities.
# Session Troubles — Security Assessment

A black-box security assessment of the local **NoteKeep** training application.

## Scope
- **Target:** `127.0.0.1:8000`
- **Environment:** Kali Linux VM (VMware Workstation)
- **Date:** 22 November 2026

## Tools Used
- Ping
- RustScan
- HyperDirb
- curl
- Firefox Developer Tools
- Base64 and MD5

## Key Findings
- Predictable session cookie allowing Admin area access.
- Internal session design information exposed in HTML comments.
- Security weaknesses related to session integrity and access control.

## Report and Evidence

See the [Full Assessment Report](Session_Troubles_Client_Report.md) for detailed methodology, findings, evidence, and security recommendations.

Screenshots are available in the `images/` directory.

## Disclaimer
This assessment was performed against a local training application for educational purposes. No external systems were tested.
