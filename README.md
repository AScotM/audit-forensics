# audit-forensics

Read-only Linux audit log analysis using the Go standard library. Target: Go 1.27. Compatible source verified with Go 1.23.2.

```sh
go build -o audit-forensics main.go
sudo ./audit-forensics --summary
sudo ./audit-forensics --severity high --sort severity
sudo ./audit-forensics --input '/var/log/audit/audit.log*' --events --format json --output report.json
sudo ./audit-forensics --journal --summary
GO111MODULE=off go test -v
```

All 408 original rule IDs are retained. Severity is heuristic, not proof of compromise. Event risk scores represent maximum matched severity, not calibrated probabilities. Filters select whole events. The default 250000-record safety limit fails explicitly rather than silently truncating. This is a batch analyzer, not a constant-memory streaming correlator. Baselines created before the evidence-aware signature change should be regenerated. Reports may contain sensitive audit data even without raw records; protect them accordingly. Journal access depends on permissions and available audit messages. Live distribution testing is still required.
