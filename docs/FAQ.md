# FAQ

**Why not run `npx agent-guard`?**  
The npm package name `agent-guard` belongs to an unrelated project. Use `npx github:KRISHNA-MANOHAR123/diffguard-ai` until a unique package name is published.

**Does Agent Guard replace Gitleaks?**  
No. Agent Guard includes redacted secret rules as a zero-dependency backstop, but its primary focus is catching unsafe AI-generated diffs, weakened tests, and scope drift.

**Does it block an agent from running a shell command?**  
The CLI diff scanner inspects changes *after* they are written. Execution-time blocking requires the host agent to call `authorizeOperation()` before dispatching a tool.
