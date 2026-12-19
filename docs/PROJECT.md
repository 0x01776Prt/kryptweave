# Project onboarding and policy (v0.11)

Use this experimental scanner on trusted, stable source directories. It is not a complete security audit. No web server or external AI service is involved.

From the installed KryptWeave checkout, run `./kryptweave menu /path/to/project`. Choose **14** to preview a project policy, and type `CREATE POLICY` to create it. Choose **15** to check it and **16** for CI instructions. Option **2** remains an ordinary read-only scan (high threshold), independent of the policy. Option **9** exports the ordinary review in full JSON; `protect` emits the policy-specific JSON to stdout. Existing project configuration is never overwritten by init.

```sh
# Preview, then explicitly create a policy in the selected project.
./kryptweave init /path/to/project --profile=standard
./kryptweave init /path/to/project --profile=standard --apply
./kryptweave policy /path/to/project
./kryptweave protect /path/to/project
./kryptweave ci /path/to/project
```

| Profile | Fail on | Require native PQ in CLI runtime |
| --- | --- | --- |
| standard | high | no |
| strict | medium or high | no |
| pq | high | yes |

All profiles fail on known incomplete scans or when no supported source file was analyzed. The `pq` profile checks local provider availability, not PQ adoption by the scanned application. No profile asserts that a project is secure. The scanner's existing exclusions and heuristic limitations apply.

Policy file `kryptweave.policy.json` has schema `kw-policy-v1`. It contains `failOn` (`high`, `medium` or `info`) and `requireNativePQ` (boolean); no secrets or executable configuration. Missing, malformed or linked files are refused. You can review and edit the policy in your own project version control. Protect the policy and CI files with review requirements if using them as a CI gate; a contributor can otherwise edit them. Do not use on hostile or concurrently modified directories. Init creates only this file; it does not install SDK dependencies, alter source, change keys or run application code.

## Portable local npm package for CI

KryptWeave has not been published and remains private in npm metadata. On a trusted source checkout with installed dependencies, `npm pack --ignore-scripts` creates a local tarball. Copy the reviewed `kryptweave-0.14.0.tgz` to a consumer project's `vendor/` directory. In that project's root, explicitly install it (dev tooling only):

```sh
npm install --save-dev --ignore-scripts ./vendor/kryptweave-0.14.0.tgz
node ./node_modules/kryptweave/bin/kryptweave.mjs init . --apply
node ./node_modules/kryptweave/bin/kryptweave.mjs protect .
```

Review and commit the policy, package manifest, lockfile and tarball (or supply the identical tarball through a trusted artifact mechanism) before running in CI. For the CI step, use `npm ci --ignore-scripts` followed by `node ./node_modules/kryptweave/bin/kryptweave.mjs protect .`. Ensure the runtime has the required Node/PQ capabilities. Exit 0 means the policy gate passed; 2 means gate failed; 1 is an operation/configuration error. No workflow file is generated or activated automatically. These steps do not require executing the target application's code. For application SDK runtime use, install as a normal dependency rather than a dev-only dependency, and do not use experimental cryptography with production secrets.
