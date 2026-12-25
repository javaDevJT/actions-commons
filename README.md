# actions-commons

Reusable GitHub Actions workflows and step actions for building, testing, scanning, and publishing software. A caller owns its triggers, repository trust policy, runner labels, job and artifact identities, and release authority. Commons supplies reusable mechanics.

## Choose an integration

Use a `workflow_call` job at `javaDevJT/actions-commons/.github/workflows/<workflow>.yml@main` for a compatible standalone check. Use a step action at `javaDevJT/actions-commons/actions/<action>@main` when the caller needs to keep its existing job name, permissions, or execution context. Some repositories require pinned actions. Follow the caller's existing policy.

Use `actions/build-image` inside existing image jobs to run the shared Buildx implementation. The caller supplies its Dockerfile, build inputs, cache, exporter, and registry authority. The action returns the BuildKit image ID, digest, and metadata to the same job. Use `actions/scan-trivy` for caller-approved Trivy policies on source, archives, and registry subjects.

Use `actions/hassfest-remote` when Hassfest must run through the caller's private BuildKit builder. The caller checks out its trusted adapter and registers its problem matcher; the action invokes the adapter's context preparer and pinned validator using a minimized workspace context and local result export.

Use `actions/build-image-cli` when publication or recovery consumes BuildKit's local metadata file and plaintext build log. Set up the caller's builder first. The action preserves a failed build's exit status when saving diagnostics.

Pass a trusted caller-owned `runner_label` to each reusable workflow. The workflow has no runner default. A caller can define the label in its own repository Actions variables and pass that value after its event and actor gate. Commons' own checks read `COMMONS_RUNNER_LABEL`. Image canaries additionally read `COMMONS_IMAGE_RUNNER_LABEL` and `COMMONS_BUILDKIT_PROFILE`.

Compose the source and toolchain checks your project needs, then make candidate production depend on all required checks. Separate runners or container test targets can be used for application-specific browser, database, and integration checks. A read-only caller can finish after building and scanning an offline candidate.

Set `upload_candidate: false` in `build-scan-oci.yml` when no downstream job needs to download the verified archive. The build, all platform scans, evidence outputs, and bounded failure diagnostics still run. The artifact ID and digest outputs are empty in this mode.

Set `scan_oci_layout: true` for images with layers too large for Grype's OCI archive reader. The workflow scans the BuildKit OCI directory for every declared platform with the same severity gate, then packages that layout for archive-based evidence and optional artifact upload.

Candidate image scans divide the verifier's 32 MiB report budget across the declared platforms, with room left for the report envelope. A candidate with one platform can retain a larger scanner report within that same total limit.

Use `scan-source.yml` for a Gitleaks gate and `audit-semgrep.yml` for a read-only Semgrep audit, including Dependabot runs. Set `fail_on_findings` when Semgrep findings must block candidate production. Call `publish-semgrep-sarif.yml` from an authorized job with `security-events: write` to submit an audit to GitHub Code Scanning. It accepts same-repository pull requests to the default branch and trusted default-branch events. Both paths remove their local scanner and report files after use.

Call `actions/gitleaks` with `findings_gate: step` inside an existing required secrets check. Choose the policy profile that matches the caller's history, event range and trusted exclusions. The Bandit and govulncheck actions run the caller's pinned version using its existing language runtime.

Quarterback's trusted build uses `actions/scan-quarterback-gitleaks` with its checksum-verified private-tools binary, source policy, and raw report destination. Its existing report sanitizer still controls the retained evidence.

Use `actions/container-security` with `phase: scan` to preserve an existing Syft SBOM, required Grype gate and minimized security artifact in the caller job. Select the fixed tool bundle that matches the caller's evidence contract. The `prepare` and `publish` phases accept the caller's destination and previously scanned digest. The caller authorizes publication and controls when that phase can run.

Use `artifact-cleanup.yml` with `actions: read` to observe eligible artifacts from a completed run and attempt. An authorized cleanup job may call `delete-temporary-artifacts.yml` with `actions: write`. Both use the same bounded selection and preserve candidate, security and receipt evidence.

## Release candidate contract

1. Use the appropriate build/scan workflow to produce a GitHub Actions artifact. Require successful named test and scan jobs for the intended source before candidate construction, and keep the caller's event and actor conditions.
2. In an eligible publish job, download the successful producer's exact artifact ID into a component directory. Use a common root for a multi-image release. Always bind the download to the expected source workflow run and attempt.
3. Pass the complete expected release set to `verify-candidate` or `publish-verified-image`. Each entry gives a component, fully qualified GHCR package name, expected runtime platforms, and, for publication, explicit release aliases. Example entry:

```json
{
  "component": "api",
  "image": "ghcr.io/example/example-api",
  "platforms": ["linux/amd64"],
  "aliases": ["main"]
}
```

Schema v1 binds the repository ID, source SHA, workflow run, attempt, component, repository-owned image, exact platforms, and the successful Grype report checksum. An offline candidate supplies `candidate.tar` and its checksum. A registry candidate supplies a scanned immutable digest. Each component uses `evidence.json` and `grype.json`. The publisher checks the complete release set before staging or writing aliases. It checks the branch head and verifies the staged and promoted registry subjects. Release alias writes are individual registry operations. Preserve the write journal for reconciliation if a later write fails.

Every declared runtime platform must have a successful report in `grype.json`, under `reports` keyed by platform. For a publisher the runner needs Python and Skopeo. Skopeo can retry a registry copy up to three times for transient failures and preserves digests on each attempt. Supply a named GitHub read token and a package-write credential for the GHCR destination. Set the permissions at the caller job. For a `workflow_run` publisher, provide the configured upstream workflow ID and keep the source checks in the caller. The publisher verifies artifacts against that upstream push's run ID and attempt. The standalone `verify-candidate` action verifies artifacts from the current run and attempt.

Use `build-receipt` only after successful verified publication to emit the digest marker expected by compatible receipt readers. Callers decide which events can submit or sign receipts and retain their exact required job and step identities.

## Develop and verify

Run `python3 -m unittest discover -s tests/contracts -v` and validate the workflow YAML with the `Contracts` job's actionlint command. GitHub documents the resolved `job.workflow_repository` and `job.workflow_sha` properties that the pinned linter predates. Select pinned third-party action commits and exercise a compatible caller with the candidate revision before merging changes that affect its workflows.

Renovate opens dependency update PRs and pins GitHub Actions references to commit SHAs. Renovate pushes run **Contracts**. The protected branch requires a passing check on an up-to-date head before auto-merge.

Renovate tracks the Trivy default, Syft and Grype CLI pins, and the Semgrep package separately from their installer actions. The Gitleaks and ShellCheck release locks pair each version with the upstream SHA-256 hashes for Linux x64 and ARM64. A release needs both hashes to qualify for an update. Each action verifies its downloaded archive against the committed hash before extracting it.

The version-named container-security profiles keep their downloader and uploader action pins. Renovate continues to update the CLI versions those downloaders install. Caller-supplied versions and Quarterback's qualified Gitleaks installer follow their caller's update policy.
