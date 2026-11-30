#!/usr/bin/env python3
"""Check the author and committer identities of the commits since the last release tag (A1.12).

Every commit in ``<since>..<to>`` (default: the newest released tag vX.Y.Z, exactly that format, reachable from
--to .. --to; a given --since must be an ancestor of --to) must be authored by
an allowed identity: the automation account or the maintainer, each by its GitHub no-reply address. The committer
may also be GitHub itself (merges and edits made on github.com). Identities are compared by e-mail address;
the name is shown in the report. --allow adds an address for one run.
Until the freeze the check reports (rc 0), with --enforce a foreign identity gives rc 1; rc 2 = bad input.
"""
import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from git_tree import VERSION, git, version_key  # noqa: E402

AUTHORS = {
    "311136425+radek-hermes@users.noreply.github.com": "radek-hermes (automation)",
    "325383355+radek-cerny-soukr@users.noreply.github.com": "maintainer",
}
COMMITTERS = dict(AUTHORS, **{"noreply@github.com": "GitHub web flow"})
FIELDS = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%s%x1e"
# The maintainer merged PR #16 with this historical automation address in both Git identity fields.
HISTORICAL_AUTOMATION_COMMIT = "85a0fb3897a3ca22dba7b5affe6f016f7e14bf09"
HISTORICAL_AUTOMATION_MAIL = "radek-hermes@users.noreply.github.com"


def last_tag(root, to):
    """Newest release tag vX.Y.Z reachable from `to`; candidate tags such as v1.0.14-rc1 do not count."""
    tags = [name for name in git(root, "tag", "--merged", to, "--list", "v*").split()
            if VERSION.match(name[1:])]
    if not tags:
        raise ValueError("no release tag vX.Y.Z is reachable from %s; give --since" % to)
    return max(tags, key=lambda name: version_key(name[1:]))


def check_since(root, since, to):
    """A given base must be an ancestor of the target, else the range would hide commits."""
    for ref in (since, to):
        git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
    if subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", since, to]).returncode != 0:
        raise ValueError("--since %s is not an ancestor of %s" % (since, to))


def commits(root, since, to):
    records = git(root, "log", "--format=" + FIELDS, "%s..%s" % (since, to)).split("\x1e")
    found = []
    for record in records:
        record = record.strip("\n")
        if record:
            sha, author, author_mail, committer, committer_mail, subject = record.split("\x1f")
            found.append({"sha": sha, "author": (author, author_mail), "committer": (committer, committer_mail),
                          "subject": subject})
    return found


def check(found, extra=()):
    authors = set(AUTHORS) | set(extra)
    committers = set(COMMITTERS) | set(extra)
    rows = []
    for commit in found:
        for role, allowed in (("author", authors), ("committer", committers)):
            name, mail = commit[role]
            historical_identity = (commit["sha"] == HISTORICAL_AUTOMATION_COMMIT
                                   and mail.lower() == HISTORICAL_AUTOMATION_MAIL)
            if mail.lower() not in allowed and not historical_identity:
                rows.append(("FAIL", "%s %s %s <%s> is not an allowed identity: %s" % (
                    commit["sha"][:12], role, name, mail, commit["subject"][:80])))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".", help="Git repository")
    parser.add_argument("--since", help="default: the newest release tag vX.Y.Z reachable from --to")
    parser.add_argument("--to", default="HEAD")
    parser.add_argument("--allow", action="append", default=[], metavar="EMAIL", help="also allow this address")
    parser.add_argument("--enforce", action="store_true", help="blocking mode: rc 1 on FAIL")
    args = parser.parse_args(argv)
    try:
        since = args.since or last_tag(args.root, args.to)
        check_since(args.root, since, args.to)
        found = commits(args.root, since, args.to)
        rows = check(found, [mail.lower() for mail in args.allow])
    except ValueError as error:
        print("commit_authors=ERROR %s" % error)
        return 2
    for status, detail in rows:
        print("commit_authors: %s %s" % (status, detail))
    failed = bool(rows)
    print("commit_authors=%s range=%s..%s commits=%d mode=%s" % (
        "FAIL" if failed else "PASS", since, args.to, len(found), "enforce" if args.enforce else "report"))
    return 1 if failed and args.enforce else 0


if __name__ == "__main__":
    sys.exit(main())
