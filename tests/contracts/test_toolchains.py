"""Contract checks for the read-only toolchain and framework profiles."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / "actions"


class ToolchainContracts(unittest.TestCase):
    def read(self, relative_path: str) -> str:
        return (ROOT / relative_path).read_text(encoding="utf-8")

    def test_external_action_refs_are_full_commit_pins(self) -> None:
        sources = [*WORKFLOWS.glob("*.yml"), *ACTIONS.rglob("action.yml")]
        for source in sources:
            with self.subTest(path=source.relative_to(ROOT)):
                content = source.read_text(encoding="utf-8")
                for action_ref in re.findall(r"^\s*uses:\s*([^\s#]+)", content, re.MULTILINE):
                    if action_ref.startswith("./"):
                        continue
                    self.assertRegex(
                        action_ref,
                        r"^[^@]+@[0-9a-f]{40}$",
                        f"external action is not pinned to a full commit SHA: {action_ref}",
                    )

    def test_reusable_workflows_are_read_only_and_require_private_runner(self) -> None:
        names = (
            "verify-python.yml",
            "verify-node.yml",
            "verify-go.yml",
            "verify-maven.yml",
            "hacs.yml",
            "hassfest.yml",
        )
        for name in names:
            with self.subTest(workflow=name):
                content = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertRegex(content, r"runner_label:[\s\S]*?required:\s*true[\s\S]*?type:\s*string")
                self.assertIn("runs-on: ${{ inputs.runner_label }}", content)
                self.assertRegex(content, r"permissions:\s*\n\s+contents:\s*read")
                self.assertNotRegex(content, r"(?m)^\s+[a-z-]+:\s*write\s*$")
                self.assertIn("repository: ${{ github.repository }}", content)
                self.assertIn("ref: ${{ inputs.source_sha }}", content)
                self.assertIn("persist-credentials: false", content)

    def test_toolchain_workflows_pin_both_checkouts_to_their_sources(self) -> None:
        for name in ("verify-python.yml", "verify-node.yml", "verify-go.yml", "verify-maven.yml"):
            with self.subTest(workflow=name):
                content = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertIn("repository: ${{ job.workflow_repository }}", content)
                self.assertIn("ref: ${{ job.workflow_sha }}", content)
                self.assertIn("path: actions-commons", content)
                self.assertRegex(content, r"uses: \./actions-commons/actions/setup-(python|node|go|jdk)")

    def test_locked_install_commands_and_fixed_validation_profiles(self) -> None:
        python_action = self.read("actions/setup-python/action.yml")
        node_action = self.read("actions/setup-node/action.yml")
        go_workflow = self.read(".github/workflows/verify-go.yml")
        maven_workflow = self.read(".github/workflows/verify-maven.yml")

        self.assertIn("--require-hashes", python_action)
        self.assertIn("uv sync --locked", python_action)
        self.assertIn("npm ci", node_action)
        self.assertIn("pnpm install --frozen-lockfile", node_action)
        self.assertIn("go-version-file:", self.read("actions/setup-go/action.yml"))
        self.assertIn("run: go test ./...", go_workflow)
        self.assertIn("run: go vet ./...", go_workflow)
        self.assertIn("run: ./mvnw -B -ntp verify", maven_workflow)

    def test_setup_only_mode_keeps_runtimes_and_caches_but_gates_install_and_node_profiles(self) -> None:
        for name in ("setup-python", "setup-node"):
            with self.subTest(action=name):
                content = (ACTIONS / name / "action.yml").read_text(encoding="utf-8")
                self.assertIn("install_dependencies:", content)
                self.assertIn("default: 'true'", content)
                self.assertIn("true|false", content)
                self.assertIn("inputs.install_dependencies == 'true'", content)
        node_action = self.read("actions/setup-node/action.yml")
        self.assertIn("cache: ${{ inputs.package_manager }}", node_action)
        self.assertIn("Run Node tests", node_action)
        self.assertIn("inputs.install_dependencies == 'true' &&", node_action)

    def test_node_cache_can_be_disabled_without_floating_or_auto_cache(self) -> None:
        content = self.read("actions/setup-node/action.yml")
        self.assertIn("cache_dependencies:", content)
        self.assertIn("default: 'true'", content)
        self.assertIn("inputs.cache_dependencies == 'false'", content)
        self.assertIn("Set up Node without package-manager caching", content)
        self.assertGreaterEqual(content.count("package-manager-cache: false"), 2)

    def test_hacs_and_hassfest_use_observed_full_pins(self) -> None:
        hacs = self.read(".github/workflows/hacs.yml")
        hassfest = self.read(".github/workflows/hassfest.yml")
        self.assertIn("hacs/action@1ebf01c408f29afcb6406bd431bc98fd8cbb15aa", hacs)
        self.assertIn("ghcr.io/hacs/action:main", hacs)
        self.assertIn("digest-pinned HACS adapters should retain those until runtime parity is proven", hacs)
        self.assertIn("home-assistant/actions/hassfest@9e9565e68f5a70d874202871f4c4064d23814235", hassfest)
        self.assertIn("untagged ghcr.io/home-assistant/hassfest image", hassfest)
        self.assertIn("digest-pinned Hassfest adapters should retain those until runtime parity is proven", hassfest)

    def test_shellcheck_download_is_pinned_and_checksum_verified(self) -> None:
        content = self.read("actions/validate-shell/action.yml")
        lock = self.read("actions/validate-shell/shellcheck.lock").strip()
        self.assertRegex(lock, r"^koalaman/shellcheck v\d+\.\d+\.\d+ [a-f0-9]{64}:[a-f0-9]{64}$")
        self.assertIn('read -r package version checksums extra < "$GITHUB_ACTION_PATH/shellcheck.lock"', content)
        self.assertIn("asset_sha256=${checksums%%:*}", content)
        self.assertIn("asset_sha256=${checksums#*:}", content)
        self.assertIn("sha256sum --check --status", content)
        self.assertRegex(content, r"uses: hadolint/hadolint-action@[a-f0-9]{40}")

    def test_gitleaks_download_is_pinned_and_checksum_verified(self) -> None:
        content = self.read("actions/gitleaks/action.yml")
        lock = self.read("actions/gitleaks/release.lock").strip()
        self.assertRegex(lock, r"^gitleaks/gitleaks v\d+\.\d+\.\d+ [a-f0-9]{64}:[a-f0-9]{64}$")
        self.assertIn('read -r package version checksums extra < "$GITHUB_ACTION_PATH/release.lock"', content)
        self.assertIn("checksum=${checksums%%:*}", content)
        self.assertIn("checksum=${checksums#*:}", content)
        self.assertIn("sha256sum --check --status", content)


if __name__ == "__main__":
    unittest.main()
