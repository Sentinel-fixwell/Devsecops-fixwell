package lib.github

# GitHub context helpers

# Check if branch is protected (main, release, hotfix)
is_protected_branch {
  branch := input.branch
  startswith(branch, "main")
  startswith(branch, "release/")
  startswith(branch, "hotfix/")
}

# Check if branch is development (dso, dev, feature, test, chore)
is_dev_branch {
  branch := input.branch
  startswith(branch, "dso-")
  startswith(branch, "dev/")
  startswith(branch, "feature/")
  startswith(branch, "test/")
  startswith(branch, "chore/")
}

# Check if branch is production
is_production_branch {
  branch := input.branch
  startswith(branch, "production/")
  startswith(branch, "prod/")
}

# Check if commit is signed
commit_signed(commit) {
  commit.verification.verified == true
}

# Check if all commits in PR are signed
all_commits_signed {
  all_commits := [c | c := input.commits[_]]
  count(all_commits) > 0
  all(commit_signed, all_commits)
}

# Get PR author
pr_author {
  input.github.actor
}

# Check if PR has required approvals
has_required_approvals {
  # This would need GitHub API call - placeholder
  true
}

# Get repository owner
repo_owner {
  split(input.github.repository, "/")[0]
}

# Check if actor is code owner
is_code_owner {
  actor := input.github.actor
  # In practice, check against CODEOWNERS file
  actor == "enofei"
}