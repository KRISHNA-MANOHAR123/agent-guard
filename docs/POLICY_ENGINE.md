# Policy-as-Code Engine (`PolicyV1`)

Validate any policy file locally:

```sh
agent-guard policy validate --config .agent-guard-policy.json
```

## Schema Example

```json
{
  "version": 1,
  "profile": "balanced",
  "policies": {
    "protectedPaths": [".agent-guard.json", ".github/workflows/**", ".env*"],
    "allowedPaths": ["src/**", "tests/**"],
    "requireApproval": ["package.json", "package-lock.json"]
  },
  "enforcement": {
    "secrets": "block",
    "protectedPaths": "block",
    "dependencyChanges": "approval",
    "testIntegrity": "review"
  },
  "limits": {
    "maxFiles": 25,
    "maxLines": 800
  }
}
```

## Precedence

1. Explicit `deniedPaths` / `scope/config-tamper` always win.
2. Explicit `requireApproval` / `requireApprovalPaths`.
3. Explicit `allowedPaths`.
4. Profile defaults (`strict`, `balanced`, `minimal`).

No arbitrary code is ever executed from policy configuration.
