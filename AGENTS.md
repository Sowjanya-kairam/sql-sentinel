# Repository guidelines

SQL Sentinel analyzes SQL Server contract changes in C# applications using direct ADO.NET. Use the pinned synthetic OrderFlow revisions and the qualified toolchain documented in the RC1 replay guide at `docs/release/RC1.md`.

- Preserve candidate source, locks, trust allowlists and report identities. Record exact inputs, commands and observed outcomes. Keep original evidence separate from corrections and approvals.
- Keep findings deterministic, include verified source provenance and label certainty and severity separately. Use **Unresolved** when evidence needed for a check is unavailable.
- Use synthetic fixtures. Protect credentials, confidential source, reviewer data and held-out labels. External project evaluation requires explicit approval and enforceable isolation.
- Keep database access, migrations, publishing, submission and deployment subject to human approval. The analyzer provides advisory results.
