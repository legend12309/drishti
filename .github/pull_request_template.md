## Summary
Describe what this PR changes and why.

## Checklist
- [ ] `pytest tests/ -q` passes locally
- [ ] `cd frontend && npm run build` completes with 0 errors
- [ ] No `.env`, API keys, secrets, or database dumps are included
- [ ] Any new outbound network calls enforce `validate_destination_ip()` and domain scope checks
