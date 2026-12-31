"""Find text that must not be in a public repository: personal folders and links to agent sessions.

It reads the files of HEAD, and the author and the message of the commits in the range (default: the last commit).
"""
import re
import subprocess
import sys

RULES = {
    "a personal folder": re.compile(r"/(?:home|Users)/(?!runner\b|user\b|you\b|me\b|app\b|example\b)[a-z][\w.-]*"),
    "a link to an agent session": re.compile(r"claude\.ai/(?:code|chat)/"),
}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout.decode(errors="replace")


def main(revs):
    found = []
    for path in filter(None, git("ls-tree", "-r", "-z", "--name-only", "HEAD").split("\0")):
        text = subprocess.run(["git", "cat-file", "blob", f"HEAD:{path}"], capture_output=True).stdout.decode(errors="replace")
        found += [f"{path}: {name}" for name, rule in RULES.items() if rule.search(text)]
    for commit in filter(None, git("log", "-z", "--format=%h %an <%ae> %B", *revs).split("\0")):
        found += [f"commit {commit.split()[0]}: {name}" for name, rule in RULES.items() if rule.search(commit)]
    print("\n".join(found) or "ok")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["-1"]))
