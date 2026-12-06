"""Check a bot PR's event identity and git diff without executing its source."""

import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(payload, repo_id, bot_id, allowed, diff):
    require(re.fullmatch(r"[1-9][0-9]*", bot_id), "Expected a configured numeric bot ID")
    require(isinstance(allowed, list) and 0 < len(allowed) <= 64, "Expected a bounded path allowlist")
    for name in allowed:
        require(isinstance(name, str) and 0 < len(name) <= 256 and
                not any(ord(character) < 32 for character in name)
                and not name.startswith("/") and str(PurePosixPath(name)) == name
                and "." not in name.split("/") and ".." not in name.split("/"),
                "Expected explicit normalized relative paths")
    pr = payload["pull_request"]
    require(str(pr["user"]["id"]) == bot_id and pr["user"]["type"] == "Bot",
            "Pull request author is outside the configured bot identity")
    require(str(pr["head"]["repo"]["id"]) == str(pr["base"]["repo"]["id"]) == repo_id,
            "Dependency verification requires a same-repository pull request")
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    require(re.fullmatch(r"[0-9a-f]{40}", base) and re.fullmatch(r"[0-9a-f]{40}", head),
            "Missing exact base/head commit identity")
    changes = diff(base, head).decode("utf-8").split("\0")
    require(changes.pop() == "" and len(changes) % 2 == 0 and changes,
            "Expected at least one changed path")
    for status, filename in zip(changes[::2], changes[1::2]):
        require(status == "M" and filename in allowed,
                "Dependency update contains a change outside the approved modifications")
    return head


def main():
    require(os.environ["GITHUB_EVENT_NAME"] in {"pull_request", "pull_request_target"},
            "Expected a pull request event")
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    allowed = json.loads(os.environ["COMMONS_ALLOWED_PATHS"])
    checkout = Path(os.environ["COMMONS_CHECKOUT"]).resolve(strict=True)

    def diff(base, head):
        return subprocess.check_output(
            ["git", "-C", str(checkout), "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
             "--name-status", "-z", base + "..." + head, "--"],
            timeout=30,
        )

    sha = verify(payload, os.environ["GITHUB_REPOSITORY_ID"], os.environ["COMMONS_BOT_ID"], allowed, diff)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"head-sha={sha}\n")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Dependency scope check stopped: {error}") from None
